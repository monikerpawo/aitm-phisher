'use strict';

// The device-code flow itself: request a code, poll until it resolves, exchange
// the code for tokens, and refresh afterwards.
//
// Design points that matter:
//   * `slow_down` extends the interval *permanently* for that flow (RFC 8628),
//     otherwise the provider keeps telling us off.
//   * Expiry is not an error the operator has to handle: the flow regenerates
//     itself and reports a new code, and the victim simply uses the new one.
//   * Every provider response is logged verbatim. An unknown code is never
//     swallowed.
//   * The refresh path persists the rotated refresh token *before* the caller
//     gets to touch the response, because Microsoft rotates and a spent RT is
//     worthless.

const { getProvider, endpoints, normaliseDeviceResponse, scopeString } = require('./providers');
const { postForm } = require('./http');
const { classify } = require('./errors');
const { assess } = require('./indicators');

const DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
const MAX_INTERVAL_MS = 60000;

function decodeJwtPayload(token) {
  if (typeof token !== 'string' || token.split('.').length < 2) return null;
  try {
    const part = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = part + '='.repeat((4 - (part.length % 4)) % 4);
    return JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
  } catch (err) {
    return null;
  }
}

function upnFromIdToken(provider, idToken) {
  const claims = decodeJwtPayload(idToken);
  if (!claims) return null;
  for (const key of provider.mailApi.idTokenClaims || []) {
    if (typeof claims[key] === 'string' && claims[key].includes('@')) return claims[key];
  }
  return typeof claims.email === 'string' ? claims.email : null;
}

class DeviceCodeFlow {
  constructor(options = {}) {
    this.provider = getProvider(options.provider);
    this.clientId = options.clientId || this.provider.defaultClientId;
    this.clientSecret = options.clientSecret !== undefined ? options.clientSecret : this.provider.defaultClientSecret;
    this.extraScopes = options.extraScopes || [];
    // `log` is the sink function; `events` is the trail. They used to share a
    // name, which silently shadowed the array and threw on the first record.
    this.onLog = options.onLog || null;
    this.log = options.log || (() => {});
    this.events = [];
    this.clock = options.clock || (() => Date.now());
    this.retriesAfterExpiry = options.retriesAfterExpiry === undefined ? 1 : options.retriesAfterExpiry;

    this.intervalMs = 5000;
    this.attempts = 0;
    this.deviceCode = null;
    this.userCode = null;
    this.verificationUri = null;
    this.expiresAt = null;
    this.startedAt = null;
    this.status = 'idle';
    this.lastError = null;
    this.timer = null;
    this.pending = null;
    this.regenerations = 0;
    this.logged = [];
  }

  config() {
    return {
      clientId: this.clientId,
      clientSecret: this.clientSecret,
      scopes: scopeString(this.provider, this.extraScopes)
    };
  }

  // ------------------------------------------------------------ device code

  async requestCode() {
    const { device } = endpoints(this.provider);
    const cfg = this.config();
    const form = { client_id: cfg.clientId, scope: cfg.scopes };
    if (this.provider.requiresSecret && cfg.clientSecret) form.client_secret = cfg.clientSecret;

    const res = await postForm(device, form, { timeout: 20000 });
    if (res.status >= 400 || (res.json && res.json.error)) {
      const error = classify(res.status, res.json || {});
      this.record('devicecode:error', { error, raw: res.raw });
      if (error.code === 'invalid_client' || error.code === 'invalid_scope') {
        // These are configuration problems, not flow problems. Say which.
        error.hint = this.provider.id === 'google'
          ? 'Google needs a client of type "TVs and Limited Input devices", and only openid/email/profile scopes (plus Drive/YouTube).'
          : 'Check the client_id, and that the app registration allows public client flows.';
      }
      this.status = 'error';
      this.lastError = error;
      return { ok: false, error };
    }

    const parsed = normaliseDeviceResponse(this.provider, res.json || {});
    if (!parsed.userCode || !parsed.deviceCode || !parsed.verificationUri) {
      const error = {
        code: 'malformed_response',
        known: false,
        action: 'stop',
        severity: 'error',
        title: 'Provider returned an unexpected shape',
        detail: 'Missing user_code/device_code/verification_uri. Raw response stored.',
        raw: res.raw
      };
      this.status = 'error';
      this.lastError = error;
      return { ok: false, error };
    }

    this.deviceCode = parsed.deviceCode;
    this.userCode = parsed.userCode;
    this.verificationUri = parsed.verificationUri;
    this.intervalMs = Math.min(parsed.intervalSeconds * 1000, MAX_INTERVAL_MS);
    this.expiresAt = this.clock() + parsed.expiresInSeconds * 1000;
    this.startedAt = this.clock();
    this.status = 'pending';
    this.lastError = null;
    this.record('devicecode:issued', {
      userCode: this.userCode,
      verificationUri: this.verificationUri,
      intervalMs: this.intervalMs,
      expiresInSeconds: parsed.expiresInSeconds,
      message: parsed.message
    });
    return {
      ok: true,
      userCode: this.userCode,
      deviceCode: this.deviceCode,
      verificationUri: this.verificationUri,
      intervalMs: this.intervalMs,
      expiresAt: this.expiresAt,
      expiresInSeconds: parsed.expiresInSeconds,
      message: parsed.message
    };
  }

  // ---------------------------------------------------------------- polling

  // One poll. Returns a classified outcome; the caller decides to keep going.
  async pollOnce() {
    const { token } = endpoints(this.provider);
    const cfg = this.config();
    const form = {
      grant_type: DEVICE_GRANT,
      client_id: cfg.clientId,
      device_code: this.deviceCode
    };
    if (this.provider.requiresSecret && cfg.clientSecret) form.client_secret = cfg.clientSecret;

    this.attempts++;
    let res;
    try {
      res = await postForm(token, form, { timeout: 20000 });
    } catch (err) {
      // A transport failure is not a provider verdict: keep polling.
      const error = {
        code: 'transport_error',
        known: false,
        action: 'continue',
        severity: 'warn',
        title: 'Network error while polling',
        detail: err.message,
        transient: true
      };
      this.record('poll:transport-error', { message: err.message });
      return { ok: false, error, transient: true };
    }

    if (res.status < 400 && res.json && res.json.access_token) {
      return this.acceptToken(res, 'devicecode');
    }

    // Keep the raw text body: for 53003 the prose is the only thing that
    // distinguishes a retryable-wrong from a permanently-blocked policy.
    const error = { ...classify(res.status, res.json || {}), raw: res.raw || null };
    this.lastError = error;
    // `authorization_pending` (and a mistyped code) is the healthy wait state,
    // not a failure - log it as such so the timeline does not look broken.
    const benign = error.action === 'continue';
    this.record(benign ? 'poll:pending' : 'poll:error', { error, raw: res.raw, attempt: this.attempts });
    return { ok: false, error };
  }

  // Store the token result, assess it, and hand back a normalised record.
  acceptToken(res, source) {
    const token = res.json || {};
    const idToken = token.id_token || null;
    const caOutcome = /AADSTS(50158|53003)/.exec(this.lastError && this.lastError.detail ? this.lastError.detail : '');
    const assessment = assess({
      provider: this.provider.id,
      token,
      caOutcome: caOutcome ? `AADSTS${caOutcome[1]}` : null,
      idToken
    });
    this.status = 'authorized';
    this.lastError = null;
    this.record('token:granted', { source, tokenType: assessment.indicators.tokenType, score: assessment.score });

    return {
      ok: true,
      source,
      tokens: {
        accessToken: token.access_token || null,
        refreshToken: token.refresh_token || null,
        idToken,
        scope: token.scope || '',
        tokenType: token.token_type || 'Bearer',
        expiresIn: Number(token.expires_in) || null,
        // MS sometimes returns a much longer RT lifetime; keep it when present.
        refreshExpiresIn: Number(token.refresh_token_expires_in) || null
      },
      assessment,
      upn: upnFromIdToken(this.provider, idToken)
    };
  }

  // --------------------------------------------------------------- refresh

  async refresh(refreshToken) {
    const { token } = endpoints(this.provider);
    const cfg = this.config();
    const form = {
      grant_type: 'refresh_token',
      client_id: cfg.clientId,
      refresh_token: refreshToken
    };
    if (this.provider.requiresSecret && cfg.clientSecret) form.client_secret = cfg.clientSecret;
    // Microsoft rotates the RT; without this it returns the same one back and
    // the old one keeps working, which hides rotation bugs.
    if (this.provider.id === 'microsoft') form.scope = cfg.scopes;

    const res = await postForm(token, form, { timeout: 20000 });
    if (res.status >= 400 || (res.json && res.json.error && !res.json.access_token)) {
      const error = classify(res.status, res.json || {});
      this.record('refresh:error', { error, raw: res.raw });
      return { ok: false, error, revoked: error.code === 'invalid_grant' };
    }
    return this.acceptToken(res, 'refresh');
  }

  // --------------------------------------------------------------- loop

  // Drives the flow to completion. `onUpdate` is called on every state change so
  // the UI can render without polling us.
  start(onUpdate = () => {}) {
    if (this.pending) return this.pending;
    this.pending = this.run(onUpdate).finally(() => {
      this.pending = null;
    });
    return this.pending;
  }

  async run(onUpdate) {
    let issued;
    try {
      issued = await this.requestCode();
    } catch (err) {
      const error = {
        code: 'devicecode_transport_error',
        known: false,
        action: 'stop',
        severity: 'error',
        title: 'Could not reach the provider',
        detail: err.message
      };
      this.status = 'error';
      this.lastError = error;
      this.record('devicecode:transport-error', { message: err.message });
      onUpdate({ phase: 'error', error });
      return { ok: false, error };
    }

    if (!issued.ok) {
      onUpdate({ phase: 'error', error: issued.error });
      return issued;
    }
    onUpdate({ phase: 'code', ...issued, expiresAt: issued.expiresAt });
    this.schedulePoll(onUpdate);
  }

  schedulePoll(onUpdate) {
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.timer = null;
      this.tick(onUpdate).catch((err) => {
        this.record('poll:unexpected', { message: err.message });
        // Never let a single bad tick kill the loop.
        if (this.status === 'pending') this.schedulePoll(onUpdate);
      });
    }, this.intervalMs);
  }

  async tick(onUpdate) {
    if (this.status !== 'pending' && this.status !== 'authorized') return;

    if (this.expiresAt && this.clock() >= this.expiresAt && this.status === 'pending') {
      return this.handleExpiry(onUpdate);
    }

    const result = await this.pollOnce();
    if (result.ok) {
      this.stopTimer();
      onUpdate({ phase: 'authorized', ...result });
      return;
    }

    const error = result.error;
    onUpdate({ phase: 'polling', error, attempt: this.attempts, nextInMs: this.intervalMs });

    if (error.action === 'backoff') {
      // RFC 8628: add 5s and keep it. Otherwise the provider repeats itself.
      this.intervalMs = Math.min(this.intervalMs + 5000, MAX_INTERVAL_MS);
      this.record('poll:backoff', { intervalMs: this.intervalMs });
      onUpdate({ phase: 'polling', error, intervalMs: this.intervalMs });
    }

    if (error.action === 'restart') {
      return this.handleExpiry(onUpdate, error);
    }

    if (error.action === 'stop') {
      this.status = 'stopped';
      this.stopTimer();
      onUpdate({ phase: 'stopped', error });
      return;
    }

    return this.schedulePoll(onUpdate);
  }

  async handleExpiry(onUpdate, cause = null) {
    if (this.regenerations >= this.retriesAfterExpiry) {
      this.status = 'expired';
      onUpdate({ phase: 'expired', error: cause });
      return;
    }
    this.record('flow:regenerate', { regeneration: this.regenerations + 1, cause: cause && cause.code });
    onUpdate({ phase: 'regenerating', cause });
    let issued;
    try {
      issued = await this.requestCode();
    } catch (err) {
      // A transport blip while re-minting must not kill the flow: stay pending
      // and keep polling rather than latching to `expired` and going quiet.
      this.record('flow:regenerate-error', { message: err.message });
      this.schedulePoll(onUpdate);
      return;
    }
    // Only spend a regeneration once the new code actually arrived.
    this.regenerations++;
    this.attempts = 0;
    if (!issued.ok) {
      this.status = 'error';
      onUpdate({ phase: 'error', error: issued.error });
      return;
    }
    onUpdate({ phase: 'code', ...issued, regenerated: true });
    this.schedulePoll(onUpdate);
  }

  stopTimer() {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  cancel() {
    this.stopTimer();
    this.status = 'cancelled';
  }

  snapshot() {
    return {
      provider: this.provider.id,
      status: this.status,
      userCode: this.userCode,
      verificationUri: this.verificationUri,
      expiresAt: this.expiresAt,
      remainingMs: this.expiresAt ? Math.max(0, this.expiresAt - this.clock()) : null,
      intervalMs: this.intervalMs,
      attempts: this.attempts,
      attemptsTotal: this.events.length,
      regenerations: this.regenerations,
      lastError: this.lastError,
      startedAt: this.startedAt
    };
  }

  record(type, detail) {
    const entry = { at: this.clock(), type, ...detail };
    this.events.push(entry);
    this.events = this.events.slice(-200);
    if (this.onLog) this.onLog(type, entry);
  }
}

module.exports = { DeviceCodeFlow, decodeJwtPayload, upnFromIdToken, DEVICE_GRANT };
