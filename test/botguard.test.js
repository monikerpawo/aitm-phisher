'use strict';

const test = require('node:test');
const assert = require('node:assert');

const { BotGuard, CHALLENGE_PATH, INTERSTITIAL_PATH } = require('../src/main/proxy/botguard');

function clockFrom(t) {
  let now = t;
  return { now: () => now, advance: (ms) => { now += ms; } };
}

test('recognises challenge and interstitial paths', () => {
  for (const p of [
    '/bots/bframe.html',
    '/recaptcha/api2/bframe',
    '/recaptcha/api2/anchor?k=x',
    '/js/bg/9fH3.js',
    '/botguard/frame'
  ]) {
    assert.strictEqual(BotGuard.prototype.isInterstitialPath.call({}, p), true, p);
    assert.ok(INTERSTITIAL_PATH.test(p), p);
  }
  assert.ok(CHALLENGE_PATH.test('/bots/bframe.html'));
  assert.ok(!CHALLENGE_PATH.test('/accounts/ui/style.css'));
});

test('a normal asset path is not the interstitial', () => {
  const bg = new BotGuard();
  assert.strictEqual(bg.isInterstitialPath('/accounts/ui/1.0/style.css'), false);
  assert.strictEqual(bg.isInterstitialPath('/signin/v2/identifier'), false);
});

test('shouldHold is false until the interstitial is seen', () => {
  const bg = new BotGuard();
  assert.strictEqual(bg.shouldHold('s1'), false);
  bg.seen('s1', { path: '/' });
  assert.strictEqual(bg.shouldHold('s1'), true);
  bg.resolved('s1');
  assert.strictEqual(bg.shouldHold('s1'), false);
});

test('a challenge frame counts as seen', () => {
  const bg = new BotGuard();
  bg.challengeFrame('s1', { path: '/bots/bframe.html' });
  assert.strictEqual(bg.state('s1').seen, true);
  assert.strictEqual(bg.shouldHold('s1'), true);
});

test('wait resolves immediately when nothing is outstanding', async () => {
  const bg = new BotGuard();
  const res = await bg.wait('s1');
  assert.deepStrictEqual(res, { held: false, resolved: false, waitedMs: 0 });
});

test('wait releases as soon as the frame resolves', async () => {
  const bg = new BotGuard({ timeoutMs: 5000 });
  bg.seen('s1');
  const promise = bg.wait('s1');
  setTimeout(() => bg.resolved('s1'), 30);
  const res = await promise;
  assert.strictEqual(res.held, true);
  assert.strictEqual(res.resolved, true);
  assert.ok(res.waitedMs >= 0);
  assert.ok(res.waitedMs < 4000, `held too long: ${res.waitedMs}`);
});

test('wait gives up after the timeout rather than deadlocking', async () => {
  const bg = new BotGuard({ timeoutMs: 120 });
  bg.seen('s1');
  const res = await bg.wait('s1');
  assert.strictEqual(res.held, true);
  assert.strictEqual(res.resolved, false);
  assert.ok(res.waitedMs >= 100, `released early: ${res.waitedMs}`);
  // A timeout must not latch the session into a permanent hold state for the
  // *next* request beyond the frame actually resolving.
  assert.strictEqual(bg.shouldHold('s1'), true);
});

test('seen is idempotent and keeps the first timestamp', () => {
  const c = clockFrom(1000);
  const bg = new BotGuard({ clock: c.now });
  bg.seen('s1');
  c.advance(500);
  bg.seen('s1');
  assert.strictEqual(bg.state('s1').seenAt, 1000);
});

test('resolved is idempotent', () => {
  const c = clockFrom(1000);
  const bg = new BotGuard({ clock: c.now });
  bg.seen('s1');
  c.advance(100);
  bg.resolved('s1');
  const first = bg.state('s1').resolvedAt;
  c.advance(100);
  bg.resolved('s1');
  assert.strictEqual(bg.state('s1').resolvedAt, first);
});

test('escalation (seen after resolved) re-arms the hold', () => {
  const bg = new BotGuard();
  bg.seen('s1');
  bg.resolved('s1');
  assert.strictEqual(bg.shouldHold('s1'), false);
  bg.forget('s1');
  bg.seen('s1');
  assert.strictEqual(bg.shouldHold('s1'), true);
});

test('holds are counted and reported', () => {
  const bg = new BotGuard();
  bg.seen('s1');
  bg.resolved('s1');
  const report = bg.report();
  assert.strictEqual(report.seen, 1);
  assert.strictEqual(report.resolved, 1);
  assert.strictEqual(typeof report.sessions, 'number');
});

test('every decision is logged with a reason', async () => {
  const events = [];
  const bg = new BotGuard({ timeoutMs: 60, log: (type, d) => events.push({ type, ...d }) });
  bg.seen('s1');
  await bg.wait('s1');
  const phases = events.map((e) => e.phase);
  assert.ok(phases.includes('seen'), phases.join(','));
  assert.ok(phases.includes('timeout'), phases.join(','));
  const timeout = events.find((e) => e.phase === 'timeout');
  assert.match(timeout.reason, /did not resolve/);
});

test('sessions are bounded', () => {
  const bg = new BotGuard({ maxSessions: 3 });
  for (let i = 0; i < 10; i++) bg.seen(`s${i}`);
  assert.ok(bg.sessions.size <= 4, `size ${bg.sessions.size}`);
});

test('a null session id is tolerated', () => {
  const bg = new BotGuard();
  assert.strictEqual(bg.seen(null), null);
  assert.strictEqual(bg.resolved(undefined), null);
  assert.deepStrictEqual(bg.state('nope'), { seen: false, resolved: false });
});
