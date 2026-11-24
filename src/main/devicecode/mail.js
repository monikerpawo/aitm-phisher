'use strict';

// In-app mail reading.
//
// Two very different APIs behind one normalised shape. Both return enough to
// render a list (subject / from / when) and a body on click. Provider error
// bodies are surfaced rather than swallowed, because the interesting failures
// here are "token expired" and "no mail scope", and both are actionable.

const { getProvider } = require('./providers');
const { getJson } = require('./http');

function classifyHttp(status, json) {
  if (status === 401) {
    return {
      code: 'token_expired',
      title: 'Access token rejected',
      detail: 'Refresh the session and try again.',
      action: 'refresh'
    };
  }
  if (status === 403) {
    return {
      code: 'insufficient_scope',
      title: 'Token lacks the mail scope',
      detail: (json && (json.error && (json.error.message || json.error)) ) ||
        'The granted scopes do not cover mail. Re-run the capture with mail scopes.',
      action: 'rescope'
    };
  }
  if (status === 429) {
    return { code: 'throttled', title: 'Rate limited by the provider', detail: 'Try again shortly.', action: 'retry' };
  }
  return {
    code: `http_${status}`,
    title: `Provider returned ${status}`,
    detail: (json && (json.error && (json.error.message || json.error))) || 'No detail',
    action: 'none'
  };
}

function fromGraphList(json) {
  return ((json && json.value) || []).map((m) => ({
    id: m.id,
    subject: m.subject || '(no subject)',
    from: (m.from && m.from.emailAddress && (m.from.emailAddress.name || m.from.emailAddress.address)) || '',
    fromAddress: (m.from && m.from.emailAddress && m.from.emailAddress.address) || '',
    receivedAt: m.receivedDateTime || null,
    preview: m.bodyPreview || ''
  }));
}

function gmailHeader(payload, name) {
  const headers = (payload && payload.headers) || [];
  const hit = headers.find((h) => String(h.name).toLowerCase() === name.toLowerCase());
  return hit ? hit.value : '';
}

function decodeB64Url(data) {
  if (!data) return '';
  try {
    return Buffer.from(String(data).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
  } catch (err) {
    return '';
  }
}

// Walk the MIME tree for the first part of a preferred type.
function gmailBody(payload) {
  if (!payload) return { text: '', html: '' };
  const out = { text: '', html: '' };
  const walk = (part) => {
    if (!part) return;
    const mime = String(part.mimeType || '');
    if (part.body && part.body.data) {
      const decoded = decodeB64Url(part.body.data);
      if (mime === 'text/html' && !out.html) out.html = decoded;
      else if (mime === 'text/plain' && !out.text) out.text = decoded;
    }
    for (const child of part.parts || []) walk(child);
  };
  walk(payload);
  return out;
}

class MailReader {
  constructor(options = {}) {
    this.log = options.log || (() => {});
    this.limit = options.limit || 25;
  }

  async list({ provider: providerName, accessToken, limit }) {
    const provider = getProvider(providerName);
    const url = provider.id === 'google'
      ? `${provider.mailApi.listUrl.replace(/maxResults=\d+/, `maxResults=${limit || this.limit}`)}`
      : provider.mailApi.listUrl;

    const res = await getJson(url, { token: accessToken });
    if (res.status >= 400) {
      const error = classifyHttp(res.status, res.json);
      this.log('mail:list-error', { provider: provider.id, status: res.status, code: error.code });
      return { ok: false, error, raw: res.raw };
    }

    if (provider.id === 'google') {
      // Gmail list returns only ids; metadata needs a second call per id.
      const ids = ((res.json && res.json.messages) || []).slice(0, limit || this.limit);
      const results = await Promise.all(ids.map((m) => this.gmailMeta(provider, accessToken, m.id)));
      const items = results.filter((r) => r.ok).map((r) => r.item);
      return { ok: true, items, partial: results.length - items.length };
    }

    return { ok: true, items: fromGraphList(res.json) };
  }

  async gmailMeta(provider, accessToken, id) {
    const url = `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(id)}?format=metadata` +
      '&metadataHeaders=Subject&metadataHeaders=From&metadataHeaders=Date';
    const res = await getJson(url, { token: accessToken });
    if (res.status >= 400) return { ok: false };
    const j = res.json || {};
    return {
      ok: true,
      item: {
        id,
        subject: gmailHeader(j.payload, 'Subject') || '(no subject)',
        from: gmailHeader(j.payload, 'From') || '',
        fromAddress: '',
        receivedAt: j.internalDate ? new Date(Number(j.internalDate)).toISOString() : null,
        preview: j.snippet || ''
      }
    };
  }

  async body({ provider: providerName, accessToken, id }) {
    const provider = getProvider(providerName);
    const res = await getJson(provider.mailApi.messageUrl(id), { token: accessToken });
    if (res.status >= 400) return { ok: false, error: classifyHttp(res.status, res.json) };

    if (provider.id === 'google') {
      const j = res.json || {};
      const parts = gmailBody(j.payload);
      return {
        ok: true,
        message: {
          id,
          subject: gmailHeader(j.payload, 'Subject') || '(no subject)',
          from: gmailHeader(j.payload, 'From') || '',
          receivedAt: j.internalDate ? new Date(Number(j.internalDate)).toISOString() : null,
          text: parts.text,
          html: parts.html,
          preview: j.snippet || ''
        }
      };
    }

    const m = res.json || {};
    const contentType = m.body && m.body.contentType ? String(m.body.contentType) : 'text';
    const content = (m.body && m.body.content) || '';
    return {
      ok: true,
      message: {
        id,
        subject: m.subject || '(no subject)',
        from: (m.from && m.from.emailAddress && (m.from.emailAddress.name || m.from.emailAddress.address)) || '',
        receivedAt: m.receivedDateTime || null,
        text: contentType === 'html' ? '' : content,
        html: contentType === 'html' ? content : '',
        preview: m.bodyPreview || ''
      }
    };
  }
}

module.exports = { MailReader, decodeB64Url, gmailBody };
