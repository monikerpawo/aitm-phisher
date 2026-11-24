'use strict';

// SQLite store: WAL journal, append-only captures, derived session index.
//
// `captures` is insert-only (D6): an export always reflects the moment of
// capture, never a later mutation. Session rows are a cheap projection so the
// UI can list/last-seen without a group-by on every render.
//
// If the native binding is unavailable (ABI mismatch in a packaged build, asar
// unpacking oddity), we degrade to an in-memory store with the same surface
// plus a JSONL journal on disk, so the app never hard-crashes (D9).

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function uuid() {
  return crypto.randomUUID();
}

const SCHEMA = `
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sessions (
  id            TEXT PRIMARY KEY,
  phishlet      TEXT NOT NULL,
  host          TEXT NOT NULL,
  first_seen    INTEGER NOT NULL,
  last_seen     INTEGER NOT NULL,
  ip            TEXT,
  user_agent    TEXT,
  referer       TEXT,
  creds_count   INTEGER NOT NULL DEFAULT 0,
  cookie_count  INTEGER NOT NULL DEFAULT 0,
  status        TEXT NOT NULL DEFAULT 'open'
);
CREATE INDEX IF NOT EXISTS idx_sessions_last_seen ON sessions (last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_phishlet ON sessions (phishlet, last_seen DESC);

CREATE TABLE IF NOT EXISTS captures (
  id            TEXT PRIMARY KEY,
  session_id    TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
  at            INTEGER NOT NULL,
  kind          TEXT NOT NULL,
  name          TEXT NOT NULL,
  value         TEXT,
  source        TEXT,
  url           TEXT,
  method        TEXT,
  phishlet      TEXT
);
CREATE INDEX IF NOT EXISTS idx_captures_session ON captures (session_id, at);
CREATE INDEX IF NOT EXISTS idx_captures_kind ON captures (kind, at DESC);

CREATE TABLE IF NOT EXISTS snapshots (
  id            TEXT PRIMARY KEY,
  session_id    TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
  at            INTEGER NOT NULL,
  reason        TEXT NOT NULL,
  cookies_json  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_session ON snapshots (session_id, at DESC);

CREATE TABLE IF NOT EXISTS request_log (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id    TEXT,
  at            INTEGER NOT NULL,
  method        TEXT,
  host          TEXT,
  url           TEXT,
  status        INTEGER,
  upstream      TEXT,
  bytes         INTEGER,
  ms            INTEGER,
  phishlet      TEXT,
  note          TEXT
);
CREATE INDEX IF NOT EXISTS idx_request_log_at ON request_log (at DESC);

CREATE TABLE IF NOT EXISTS meta (
  key           TEXT PRIMARY KEY,
  value         TEXT
);
`;

class SqliteStore {
  constructor(file) {
    this.file = file;
    this.kind = 'sqlite';
    const Database = require('better-sqlite3');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    this.db = new Database(file);
    this.db.pragma('journal_mode = WAL');
    this.db.exec(SCHEMA);
    this.prepare();
  }

  prepare() {
    const db = this.db;
    this.stmt = {
      upsertSession: db.prepare(`
        INSERT INTO sessions (id, phishlet, host, first_seen, last_seen, ip, user_agent, referer)
        VALUES (@id, @phishlet, @host, @at, @at, @ip, @ua, @referer)
        ON CONFLICT (id) DO UPDATE SET
          last_seen = excluded.last_seen,
          ip = COALESCE(excluded.ip, sessions.ip),
          user_agent = COALESCE(excluded.user_agent, sessions.user_agent),
          referer = COALESCE(excluded.referer, sessions.referer)
      `),
      bumpCounts: db.prepare(`
        UPDATE sessions SET
          creds_count = (SELECT COUNT(*) FROM captures WHERE session_id = sessions.id AND kind = 'credential'),
          cookie_count = (SELECT COUNT(*) FROM captures WHERE session_id = sessions.id AND kind = 'cookie'),
          last_seen = @at
        WHERE id = @id
      `),
      setStatus: db.prepare('UPDATE sessions SET status = @status, last_seen = @at WHERE id = @id'),
      insertCapture: db.prepare(`
        INSERT INTO captures (id, session_id, at, kind, name, value, source, url, method, phishlet)
        VALUES (@id, @session_id, @at, @kind, @name, @value, @source, @url, @method, @phishlet)
      `),
      insertSnapshot: db.prepare(`
        INSERT INTO snapshots (id, session_id, at, reason, cookies_json)
        VALUES (@id, @session_id, @at, @reason, @cookies_json)
      `),
      insertLog: db.prepare(`
        INSERT INTO request_log (session_id, at, method, host, url, status, upstream, bytes, ms, phishlet, note)
        VALUES (@session_id, @at, @method, @host, @url, @status, @upstream, @bytes, @ms, @phishlet, @note)
      `),
      listSessions: db.prepare(`
        SELECT * FROM sessions ORDER BY last_seen DESC LIMIT @limit OFFSET @offset
      `),
      getSession: db.prepare('SELECT * FROM sessions WHERE id = ?'),
      listCaptures: db.prepare('SELECT * FROM captures WHERE session_id = ? ORDER BY at ASC'),
      listSnapshots: db.prepare('SELECT * FROM snapshots WHERE session_id = ? ORDER BY at DESC'),
      latestSnapshot: db.prepare('SELECT * FROM snapshots WHERE session_id = ? ORDER BY at DESC LIMIT 1'),
      listLog: db.prepare('SELECT * FROM request_log ORDER BY at DESC LIMIT ?'),
      countSessions: db.prepare('SELECT COUNT(*) AS n FROM sessions'),
      credentialsFor: db.prepare(`
        SELECT * FROM captures WHERE session_id = ? AND kind = 'credential' ORDER BY at ASC
      `),
      deleteSession: db.prepare('DELETE FROM sessions WHERE id = ?'),
      setMeta: db.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value'),
      getMeta: db.prepare('SELECT value FROM meta WHERE key = ?')
    };
  }

  ensureSession({ sessionId, phishlet, host, at, ip, ua, referer }) {
    this.stmt.upsertSession.run({
      id: sessionId,
      phishlet: phishlet || 'unknown',
      host: host || '',
      at: at || Date.now(),
      ip: ip || null,
      ua: ua || null,
      referer: referer || null
    });
  }

  addCapture(c) {
    const row = {
      id: c.id || uuid(),
      session_id: c.sessionId,
      at: c.at || Date.now(),
      kind: c.kind,
      name: c.name,
      value: c.value === undefined || c.value === null ? null : String(c.value),
      source: c.source || '',
      url: c.url || '',
      method: c.method || '',
      phishlet: c.phishlet || ''
    };
    this.stmt.insertCapture.run(row);
    this.stmt.bumpCounts.run({ id: c.sessionId, at: row.at });
    return row;
  }

  addSnapshot({ sessionId, at, reason, cookies }) {
    const row = {
      id: uuid(),
      session_id: sessionId,
      at: at || Date.now(),
      reason: reason || 'capture',
      cookies_json: JSON.stringify(cookies || [])
    };
    this.stmt.insertSnapshot.run(row);
    return { ...row, cookies: cookies || [] };
  }

  logRequest(entry) {
    this.stmt.insertLog.run({
      session_id: entry.sessionId || null,
      at: entry.at || Date.now(),
      method: entry.method || '',
      host: entry.host || '',
      url: entry.url || '',
      status: entry.status || 0,
      upstream: entry.upstream || '',
      bytes: entry.bytes || 0,
      ms: entry.ms || 0,
      phishlet: entry.phishlet || '',
      note: entry.note || ''
    });
    // Trim the tail so the DB does not grow without bound on a long campaign.
    try {
      this.db.prepare('DELETE FROM request_log WHERE id <= (SELECT MAX(id) FROM request_log) - 20000').run();
    } catch (err) {
      // Pruning is best-effort.
    }
  }

  listSessions({ limit = 200, offset = 0 } = {}) {
    return this.stmt.listSessions.all({ limit, offset });
  }

  getSession(id) {
    const session = this.stmt.getSession.get(id);
    if (!session) return null;
    return {
      ...session,
      captures: this.stmt.listCaptures.all(id),
      snapshots: this.stmt.listSnapshots.all(id).map((s) => ({
        id: s.id, at: s.at, reason: s.reason, cookies: JSON.parse(s.cookies_json)
      }))
    };
  }

  latestCookies(sessionId) {
    const snap = this.stmt.latestSnapshot.get(sessionId);
    if (!snap) return null;
    return { at: snap.at, reason: snap.reason, cookies: JSON.parse(snap.cookies_json) };
  }

  markCaptured(sessionId, at) {
    this.stmt.setStatus.run({ id: sessionId, status: 'captured', at: at || Date.now() });
  }

  markOpen(sessionId, at) {
    this.stmt.setStatus.run({ id: sessionId, status: 'open', at: at || Date.now() });
  }

  requestLog(limit = 200) {
    return this.stmt.listLog.all(limit);
  }

  count() {
    return this.stmt.countSessions.get().n;
  }

  setMeta(key, value) {
    this.stmt.setMeta.run(key, JSON.stringify(value));
  }

  getMeta(key, fallback = null) {
    const row = this.stmt.getMeta.get(key);
    if (!row) return fallback;
    try {
      return JSON.parse(row.value);
    } catch (err) {
      return fallback;
    }
  }

  deleteSession(id) {
    this.stmt.deleteSession.run(id);
  }

  close() {
    try {
      this.db.close();
    } catch (err) {
      // already closed
    }
  }
}

// In-memory + JSONL fallback with the same public surface. Deliberately not a
// SQL engine: it exists so a missing native binding never bricks the app.
class MemoryStore {
  constructor(file) {
    this.file = file;
    this.kind = 'memory';
    this.sessions = new Map();
    this.captures = [];
    this.snapshots = [];
    this.log = [];
    this.meta = new Map();
    if (file) {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      this.journal = `${file}.jsonl`;
      this.restore();
    }
  }

  restore() {
    if (!this.journal || !fs.existsSync(this.journal)) return;
    for (const line of fs.readFileSync(this.journal, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try {
        const e = JSON.parse(line);
        if (e.type === 'session') this.sessions.set(e.data.id, e.data);
        if (e.type === 'capture') this.captures.push(e.data);
        if (e.type === 'snapshot') this.snapshots.push(e.data);
        if (e.type === 'log') this.log.push(e.data);
        if (e.type === 'meta') this.meta.set(e.data.key, e.data.value);
      } catch (err) {
        // Torn line from a crash: skip it.
      }
    }
  }

  append(entry) {
    if (!this.journal) return;
    try {
      fs.appendFileSync(this.journal, `${JSON.stringify(entry)}\n`);
    } catch (err) {
      // Journal is best-effort.
    }
  }

  ensureSession({ sessionId, phishlet, host, at, ip, ua, referer }) {
    const now = at || Date.now();
    const prev = this.sessions.get(sessionId);
    const row = prev
      ? { ...prev, last_seen: now, ip: ip || prev.ip, user_agent: ua || prev.user_agent, referer: referer || prev.referer }
      : {
        id: sessionId, phishlet: phishlet || 'unknown', host: host || '',
        first_seen: now, last_seen: now, ip: ip || null, user_agent: ua || null,
        referer: referer || null, creds_count: 0, cookie_count: 0, status: 'open'
      };
    this.sessions.set(sessionId, row);
    this.append({ type: 'session', data: row });
  }

  addCapture(c) {
    const row = {
      id: c.id || uuid(),
      session_id: c.sessionId,
      at: c.at || Date.now(),
      kind: c.kind,
      name: c.name,
      value: c.value === undefined || c.value === null ? null : String(c.value),
      source: c.source || '',
      url: c.url || '',
      method: c.method || '',
      phishlet: c.phishlet || ''
    };
    this.captures.push(row);
    this.append({ type: 'capture', data: row });
    const s = this.sessions.get(row.session_id);
    if (s) {
      s.creds_count = this.captures.filter((x) => x.session_id === s.id && x.kind === 'credential').length;
      s.cookie_count = this.captures.filter((x) => x.session_id === s.id && x.kind === 'cookie').length;
      s.last_seen = row.at;
    }
    return row;
  }

  addSnapshot({ sessionId, at, reason, cookies }) {
    const row = { id: uuid(), session_id: sessionId, at: at || Date.now(), reason: reason || 'capture', cookies: cookies || [] };
    this.snapshots.push(row);
    this.append({ type: 'snapshot', data: row });
    return row;
  }

  logRequest(entry) {
    const row = { ...entry, at: entry.at || Date.now() };
    this.log.push(row);
    this.append({ type: 'log', data: row });
    if (this.log.length > 20000) this.log.splice(0, this.log.length - 20000);
  }

  listSessions({ limit = 200, offset = 0 } = {}) {
    return [...this.sessions.values()]
      .sort((a, b) => b.last_seen - a.last_seen)
      .slice(offset, offset + limit);
  }

  getSession(id) {
    const session = this.sessions.get(id);
    if (!session) return null;
    return {
      ...session,
      captures: this.captures.filter((c) => c.session_id === id).sort((a, b) => a.at - b.at),
      snapshots: this.snapshots.filter((s) => s.session_id === id).sort((a, b) => b.at - a.at)
    };
  }

  latestCookies(sessionId) {
    const snaps = this.snapshots.filter((s) => s.session_id === sessionId).sort((a, b) => b.at - a.at);
    if (snaps.length === 0) return null;
    return { at: snaps[0].at, reason: snaps[0].reason, cookies: snaps[0].cookies };
  }

  markCaptured(sessionId, at) {
    const s = this.sessions.get(sessionId);
    if (s) {
      s.status = 'captured';
      s.last_seen = at || Date.now();
    }
  }

  markOpen(sessionId, at) {
    const s = this.sessions.get(sessionId);
    if (s) {
      s.status = 'open';
      s.last_seen = at || Date.now();
    }
  }

  requestLog(limit = 200) {
    return this.log.slice(-limit).reverse();
  }

  count() {
    return this.sessions.size;
  }

  setMeta(key, value) {
    this.meta.set(key, value);
    this.append({ type: 'meta', data: { key, value } });
  }

  getMeta(key, fallback = null) {
    return this.meta.has(key) ? this.meta.get(key) : fallback;
  }

  deleteSession(id) {
    this.sessions.delete(id);
  }

  close() {}
}

function openDb(file) {
  try {
    return new SqliteStore(file);
  } catch (err) {
    const store = new MemoryStore(file);
    store.fallbackReason = err.message;
    return store;
  }
}

module.exports = { openDb, SqliteStore, MemoryStore, SCHEMA, uuid };
