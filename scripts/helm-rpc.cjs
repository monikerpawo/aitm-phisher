'use strict';

// Drive the local Helm panel (which SSHes to the production VPS) over its
// WebSocket RPC. Lets a coding session run commands on the VPS without any
// terminal of its own.
//
//   node scripts/helm-rpc.cjs profiles.list
//   node scripts/helm-rpc.cjs run "uptime && docker compose ps"
//   node scripts/helm-rpc.cjs exec.run '{"connId":"...","cmd":"ls"}'
//
// Helm listens on 127.0.0.1:7790 (override with HELM_PORT) with the access token
// in ~/.helm/.token. Requires the Helm desktop app to be running.

const os = require('os');
const path = require('path');
const fs = require('fs');
const net = require('net');

const HELM_DIR = process.env.HELM_DIR || [
  path.join(os.homedir(), 'OneDrive', 'Desktop', 'Helm'),
  path.join(os.homedir(), 'Desktop', 'Helm')
].find((d) => fs.existsSync(path.join(d, 'node_modules', 'ws'))) || path.join(os.homedir(), 'Desktop', 'Helm');

const { WebSocket } = require(path.join(HELM_DIR, 'node_modules', 'ws'));
const TOKEN = fs.readFileSync(path.join(os.homedir(), '.helm', '.token'), 'utf8').trim();
const PORT = Number(process.env.HELM_PORT) || 7790;

function rpc(method, params = {}, timeoutMs = 120000) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${PORT}/ws?token=${TOKEN}`, { origin: `http://127.0.0.1:${PORT}` });
    const timer = setTimeout(() => { ws.terminate(); reject(new Error('timeout')); }, timeoutMs);
    ws.on('open', () => ws.send(JSON.stringify({ type: 'rpc', id: 1, method, params })));
    ws.on('message', (raw) => {
      let m; try { m = JSON.parse(raw.toString()); } catch { return; }
      if (m.type === 'res' && m.id === 1) {
        clearTimeout(timer); ws.close();
        if (m.error) reject(new Error(`${m.error.code || 'ERR'}: ${m.error.message}`));
        else resolve(m.result);
      }
    });
    ws.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

// Connect (or reuse) the configured server profile. Retries a stale session.
async function ensureConnected() {
  for (let i = 0; i < 3; i++) {
    try {
      const conns = await rpc('conn.list');
      if (conns.length) return conns[0];
    } catch (e) { /* fall through */ }
    try {
      const profiles = await rpc('profiles.list');
      const p = profiles.find((x) => x.name === (process.env.HELM_PROFILE || 'ubuntu-utah-1gb')) || profiles[0];
      if (!p) throw new Error('no Helm profile configured');
      return await rpc('conn.connect', { profileId: p.id, remember: false }, 60000);
    } catch (e) {
      if (i === 2) throw e;
      await new Promise((r) => setTimeout(r, 1500));
    }
  }
}

(async () => {
  const [method, ...rest] = process.argv.slice(2);
  if (!method) { console.log(JSON.stringify(await rpc('app.info'), null, 1)); return; }
  if (method === 'connect') { console.log(JSON.stringify(await ensureConnected(), null, 1)); return; }
  if (method === 'run' || method === 'exec') {
    const conn = await ensureConnected();
    const cmd = rest.join(' ');
    const r = await rpc('exec.run', { connId: conn.connId || conn.id, cmd });
    process.stdout.write(r && r.out != null ? r.out : JSON.stringify(r, null, 1));
    if (r && r.code != null && r.code !== 0) process.exitCode = r.code;
    return;
  }
  console.log(JSON.stringify(await rpc(method, rest[0] ? JSON.parse(rest[0]) : {}), null, 1));
})().catch((e) => { console.error('ERROR', e.message); process.exit(1); });
