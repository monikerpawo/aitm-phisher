'use strict';

// The lure: a single self-contained HTML file.
//
// No server, no assets, no CDN. It shows the provider wordmark as text, the
// code huge and monospace with a copy button, the verification URL as a short
// link, a live countdown, and a "still waiting" spinner. When the token lands,
// whoever is running the engagement can just tell the victim they are done —
// the page is intentionally not polled, because it has no idea whether the code
// was used.
//
// Persisted to `lures/dc-<provider>-<token>.html` so it can be emailed, hosted
// on any static file server, or opened from disk.

const fs = require('fs');
const path = require('path');
const { getProvider, shortLink } = require('./providers');

function esc(s) {
  return String(s === undefined || s === null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function render({ provider: providerName, userCode, verificationUri, expiresAt, issuedAt, label, canvasUrl, blocked, victimCopy }) {
  const provider = getProvider(providerName);
  const seconds = Math.max(0, Math.round(((expiresAt || 0) - (issuedAt || Date.now())) / 1000));
  const short = shortLink(verificationUri);
  const title = label ? `${provider.label} — ${label}` : `${provider.label} device sign-in`;
  const blockedBanner = blocked ? `
  <div class="blocked">
    <strong>This sign-in can't complete here</strong>
    <p>${esc(victimCopy || 'Use the link below to sign in instead.')}</p>
  </div>` : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>
  :root { color-scheme: light; --accent: ${esc(provider.accent)}; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; display: grid; place-items: center;
    font: 16px/1.55 "Segoe UI", system-ui, -apple-system, sans-serif;
    background: #f3f5f8; color: #1b1f24; padding: 24px;
  }
  main { width: 100%; max-width: 30rem; background: #fff; border-radius: 14px; padding: 32px 30px;
         box-shadow: 0 12px 40px rgba(20,26,38,.10); }
  .brand { font-size: 20px; font-weight: 600; letter-spacing: -.01em; color: var(--accent); margin-bottom: 4px; }
  h1 { font-size: 17px; font-weight: 500; margin: 0 0 20px; color: #4a5361; }
  ol { margin: 0 0 22px; padding-left: 1.15rem; color: #4a5361; font-size: 14.5px; }
  li { margin-bottom: 6px; }
  .code {
    font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
    font-size: 38px; font-weight: 600; letter-spacing: .06em; text-align: center;
    padding: 18px 10px; border-radius: 10px; background: #f7f9fc; border: 1px dashed #d3dae4;
    user-select: all; word-break: break-all;
  }
  .row { display: flex; gap: 8px; margin: 12px 0 20px; }
  button {
    font: inherit; font-size: 14px; padding: 9px 14px; border-radius: 8px; cursor: pointer;
    border: 1px solid #d3dae4; background: #fff; color: #1b1f24; flex: 0 0 auto;
  }
  button:hover { background: #f7f9fc; }
  a.go {
    flex: 1 1 auto; text-align: center; text-decoration: none; padding: 9px 14px; border-radius: 8px;
    background: var(--accent); color: #fff; font-size: 14px; font-weight: 500;
  }
  a.go:hover { filter: brightness(1.06); }
  .meta { display: flex; justify-content: space-between; align-items: center; font-size: 13px; color: #6b7480;
          border-top: 1px solid #eef1f5; padding-top: 14px; }
  .spin { display: inline-block; width: 13px; height: 13px; margin-right: 7px; vertical-align: -2px;
          border: 2px solid #d3dae4; border-top-color: var(--accent); border-radius: 50%;
          animation: r .9s linear infinite; }
  @keyframes r { to { transform: rotate(360deg); } }
  .countdown b { font-family: ui-monospace, Consolas, monospace; color: #1b1f24; }
  .expired { color: #b3261e; }
  .blocked { background: #fff7ed; border: 1px solid #fed7aa; border-radius: 10px; padding: 12px 14px; margin: 0 0 18px; }
  .blocked strong { display: block; color: #9a3412; font-size: 14px; margin-bottom: 3px; }
  .blocked p { margin: 0; color: #7c2d12; font-size: 13.5px; }
  footer { margin-top: 16px; font-size: 12px; color: #98a1ad; text-align: center; }
</style>
</head>
<body>
<main>
  <div class="brand">${esc(provider.logoText)}</div>
  <h1>${esc(label || 'Sign in on this device')}</h1>
${blockedBanner}

  <ol>${provider.instructions.map((line) => `<li>${esc(line)}</li>`).join('')}</ol>

  <div class="code" id="code">${esc(userCode)}</div>

  <div class="row">
    <button id="copy" type="button">Copy code</button>
    <a class="go" href="${esc(verificationUri)}" target="_blank" rel="noopener">Open ${esc(short)}</a>
  </div>

  <div class="meta">
    <span>${blocked ? 'Blocked by policy &mdash; use the link' : '<span class="spin"></span>Still waiting for approval'}</span>
    <span class="countdown" id="countdown">expires in <b>--:--</b></span>
  </div>

  <footer>${esc(short)} &mdash; code shown to you only</footer>
</main>
<script>
(function () {
  var ends = Date.now() + ${seconds} * 1000;
  var el = document.getElementById('countdown');
  var code = document.getElementById('code');
  function tick() {
    var left = Math.max(0, ends - Date.now());
    var s = Math.floor(left / 1000);
    var mm = String(Math.floor(s / 60)).padStart(2, '0');
    var ss = String(s % 60).padStart(2, '0');
    el.innerHTML = left > 0 ? 'expires in <b>' + mm + ':' + ss + '</b>' : 'code expired';
    if (left <= 0) el.classList.add('expired');
  }
  tick();
  setInterval(tick, 1000);

  var btn = document.getElementById('copy');
  btn.addEventListener('click', function () {
    var text = code.textContent.trim();
    var done = function () {
      var old = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(function () { btn.textContent = old; }, 1400);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, done);
    } else {
      var ta = document.createElement('textarea');
      ta.value = text; document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); } catch (e) {}
      document.body.removeChild(ta); done();
    }
  });
})();
</script>
</body>
</html>
`;
}

class LureWriter {
  constructor(options = {}) {
    this.dir = options.dir;
    this.log = options.log || (() => {});
  }

  write(spec) {
    const html = render(spec);
    if (!this.dir) return { path: null, html, bytes: Buffer.byteLength(html) };
    fs.mkdirSync(this.dir, { recursive: true });
    const token = spec.userCode ? spec.userCode.replace(/[^A-Za-z0-9]/g, '') : Date.now().toString(36);
    const file = path.join(this.dir, `dc-${spec.provider}-${token}.html`);
    fs.writeFileSync(file, html, 'utf8');
    this.log('lure:written', { path: file, bytes: Buffer.byteLength(html) });
    return { path: file, html, bytes: Buffer.byteLength(html) };
  }
}

module.exports = { render, LureWriter };
