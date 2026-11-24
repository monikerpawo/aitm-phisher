'use strict';

// BotGuard interstitial handling (Google).
//
// Google's sign-in page mounts BotGuard: a challenge frame is loaded from an
// asset host (`www.gstatic.com/bots/bframe.html`, `/recaptcha/api2/bframe`)
// and the page will not release the credential form until that frame has
// answered over postMessage. Through a proxy there are two ways this stalls:
//
//   1. The frame is fetched after the page and the user submits before it
//      resolves, so the submit races an unfinished challenge.
//   2. An origin literal slips past the rewriter, the handshake never
//      completes, and the page sits on a spinner forever.
//
// This module addresses (1) directly: it latches per session when the
// interstitial is seen, and *holds* the auth request until the frame reports
// resolved (or a timeout expires, so a broken Google day never deadlocks a
// campaign). (2) is handled in the phishlet's inject_js, which relays
// postMessage between frames and beacons `seen`/`resolved` back here.
//
// Every hold is logged with its reason and how long it waited, because a hold
// that always times out is the signal that the frame is broken.

const DEFAULT_TIMEOUT_MS = 2000;
const POLL_MS = 40;

// Paths that *are* the challenge, not a page that contains it.
const CHALLENGE_PATH = /(?:^|\/)(?:bframe|api2\/bframe|api2\/anchor|botguard|bg\/[a-z0-9]+\.js)/i;
// Broader markers: anything recaptcha/botguard-ish counts as the interstitial
// having been requested.
const INTERSTITIAL_PATH = /(?:bframe|recaptcha|botguard|gstatic\.com\/bots|\/js\/bg\/)/i;

class BotGuard {
  constructor(options = {}) {
    this.clock = options.clock || (() => Date.now());
    this.log = options.log || (() => {});
    this.timeoutMs = options.timeoutMs || DEFAULT_TIMEOUT_MS;
    this.sessions = new Map();
    this.maxSessions = options.maxSessions || 2000;
    this.stats = { seen: 0, resolved: 0, holds: 0, timeouts: 0 };
  }

  isInterstitialPath(path) {
    return INTERSTITIAL_PATH.test(String(path || ''));
  }

  isChallengePath(path) {
    return CHALLENGE_PATH.test(String(path || ''));
  }

  entry(sessionId) {
    let e = this.sessions.get(sessionId);
    if (!e) {
      e = {
        sessionId,
        seenAt: null,
        challengeAt: null,
        resolvedAt: null,
        frameUrl: null,
        holds: 0,
        lastHostTriedAt: null
      };
      this.sessions.set(sessionId, e);
      if (this.sessions.size > this.maxSessions) {
        // Cheap eviction: drop the oldest inserted key.
        const first = this.sessions.keys().next();
        if (!first.done) this.sessions.delete(first.value);
      }
    }
    return e;
  }

  // A page (or the phishlet's beacon) reported that BotGuard is on this page.
  seen(sessionId, detail = {}) {
    if (!sessionId) return null;
    const e = this.entry(sessionId);
    if (!e.seenAt) {
      e.seenAt = this.clock();
      this.stats.seen++;
      this.log('botguard', { phase: 'seen', sessionId, path: detail.path || '', host: detail.host || '' });
    }
    return e;
  }

  // The challenge frame itself was requested. Reaching it is not the same as it
  // resolving, so this only records the timestamp (and counts as resolved for
  // same-origin frames that never beacon).
  challengeFrame(sessionId, detail = {}) {
    if (!sessionId) return null;
    const e = this.entry(sessionId);
    this.seen(sessionId, detail);
    e.challengeAt = this.clock();
    e.frameUrl = detail.path || e.frameUrl;
    return e;
  }

  // The page reported the frame answered.
  resolved(sessionId, detail = {}) {
    if (!sessionId) return null;
    const e = this.entry(sessionId);
    if (!e.resolvedAt) {
      e.resolvedAt = this.clock();
      this.stats.resolved++;
      this.log('botguard', {
        phase: 'resolved',
        sessionId,
        waitedMs: e.seenAt ? e.resolvedAt - e.seenAt : 0,
        path: detail.path || ''
      });
    }
    return e;
  }

  state(sessionId) {
    const e = this.sessions.get(sessionId);
    if (!e) return { seen: false, resolved: false };
    return {
      seen: Boolean(e.seenAt),
      resolved: Boolean(e.resolvedAt),
      seenAt: e.seenAt,
      resolvedAt: e.resolvedAt
    };
  }

  // Hold only when we know a challenge is outstanding. A fast, frame-free page
  // (most logins) must pay nothing.
  shouldHold(sessionId) {
    const e = this.sessions.get(sessionId);
    if (!e || !e.seenAt || e.resolvedAt) return false;
    // A frame that never even got requested within a beat is not worth waiting
    // on: the page simply has no BotGuard this time.
    return true;
  }

  // Resolve once the frame reports in, or after `timeoutMs`. Never rejects.
  wait(sessionId, options = {}) {
    const timeoutMs = options.timeoutMs || this.timeoutMs;
    const deadline = this.clock() + timeoutMs;
    if (!this.shouldHold(sessionId)) {
      return Promise.resolve({ held: false, resolved: this.state(sessionId).resolved, waitedMs: 0 });
    }

    const started = this.clock();
    const e = this.entry(sessionId);
    e.holds++;
    this.stats.holds++;

    return new Promise((resolve) => {
      const poll = () => {
        const entry = this.sessions.get(sessionId);
        const done = !entry || entry.resolvedAt;
        const now = this.clock();
        if (done || now >= deadline) {
          const waitedMs = this.clock() - started;
          if (!done) this.stats.timeouts++;
          this.log('botguard', {
            phase: done ? 'released' : 'timeout',
            sessionId,
            waitedMs,
            reason: done
              ? 'challenge frame resolved'
              : `challenge frame did not resolve within ${timeoutMs}ms`
          });
          return resolve({ held: true, resolved: Boolean(done), waitedMs });
        }
        setTimeout(poll, POLL_MS);
      };
      poll();
    });
  }

  forget(sessionId) {
    this.sessions.delete(sessionId);
  }

  report() {
    return { ...this.stats, sessions: this.sessions.size };
  }
}

module.exports = { BotGuard, CHALLENGE_PATH, INTERSTITIAL_PATH, DEFAULT_TIMEOUT_MS };
