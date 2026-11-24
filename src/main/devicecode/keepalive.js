'use strict';

// Keepalive: one timer per session, refreshing 5 minutes before expiry.
//
// Rules that matter:
//   * Microsoft rotates the refresh token on every refresh, so the new one is
//     persisted by the caller *before* anything else touches the response.
//   * `invalid_grant` is terminal: mark the session revoked and stop retrying.
//     Retrying a dead RT just fills the log.
//   * A keepalive failure must never crash the module, so every tick is wrapped.

const LEAD_MS = 5 * 60 * 1000;
const MIN_DELAY_MS = 15 * 1000;
const MAX_DELAY_MS = 60 * 60 * 1000;
const BACKOFF_MS = [60_000, 5 * 60_000, 15 * 60_000, 60 * 60_000];

class Keepalive {
  constructor(options = {}) {
    this.clock = options.clock || (() => Date.now());
    this.log = options.log || (() => {});
    // refresh(sessionId) -> { ok, error?: {code}, revoked?: bool }
    this.refresh = options.refresh;
    this.timers = new Map();
    this.failures = new Map();
    this.leadMs = options.leadMs || LEAD_MS;
    this.running = false;
  }

  delayFor(expiresAt) {
    if (!expiresAt) return this.leadMs;
    const wait = expiresAt - this.clock() - this.leadMs;
    return Math.min(Math.max(wait, MIN_DELAY_MS), MAX_DELAY_MS);
  }

  schedule(sessionId, expiresAt) {
    this.cancel(sessionId);
    const delay = this.delayFor(expiresAt);
    const timer = setTimeout(() => {
      this.timers.delete(sessionId);
      this.tick(sessionId).catch((err) => {
        this.log('keepalive:crash', { sessionId, message: err.message });
      });
    }, delay);
    // Do not hold the process open on a keepalive timer.
    if (timer.unref) timer.unref();
    this.timers.set(sessionId, timer);
    this.log('keepalive:scheduled', { sessionId, inMs: delay, expiresAt });
    return delay;
  }

  async tick(sessionId) {
    let result;
    try {
      result = await this.refresh(sessionId);
    } catch (err) {
      // A thrown refresh is a transient failure, not a verdict.
      return this.retry(sessionId, { code: 'transport_error', message: err.message });
    }

    if (result && result.ok) {
      this.failures.delete(sessionId);
      this.log('keepalive:refreshed', { sessionId, expiresAt: result.expiresAt || null });
      this.schedule(sessionId, result.expiresAt);
      return result;
    }

    const error = (result && result.error) || { code: 'unknown' };
    if (error.code === 'invalid_grant' || (result && result.revoked)) {
      this.log('keepalive:revoked', { sessionId, code: error.code });
      this.cancel(sessionId);
      return { ok: false, revoked: true, error };
    }
    return this.retry(sessionId, error);
  }

  retry(sessionId, error) {
    const failures = (this.failures.get(sessionId) || 0) + 1;
    this.failures.set(sessionId, failures);
    const delay = BACKOFF_MS[Math.min(failures - 1, BACKOFF_MS.length - 1)];
    this.log('keepalive:retry', { sessionId, failures, inMs: delay, code: error && error.code });
    this.cancel(sessionId);
    const timer = setTimeout(() => {
      this.timers.delete(sessionId);
      this.tick(sessionId).catch((err) => this.log('keepalive:crash', { sessionId, message: err.message }));
    }, delay);
    if (timer.unref) timer.unref();
    this.timers.set(sessionId, timer);
    return { ok: false, retrying: true, error };
  }

  cancel(sessionId) {
    const timer = this.timers.get(sessionId);
    if (timer) {
      clearTimeout(timer);
      this.timers.delete(sessionId);
    }
  }

  cancelAll() {
    for (const id of [...this.timers.keys()]) this.cancel(id);
  }

  active() {
    return [...this.timers.keys()];
  }

  describe() {
    return {
      tracked: this.timers.size,
      failing: [...this.failures.entries()].map(([id, n]) => ({ id, failures: n })),
      leadMs: this.leadMs
    };
  }
}

module.exports = { Keepalive, LEAD_MS, BACKOFF_MS };
