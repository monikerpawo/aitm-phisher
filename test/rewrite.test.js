'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const {
  rewriteHtml,
  rewriteUrl,
  rewriteSrcset,
  buildHostMap,
  buildTextReplacer,
  streamHtml
} = require('../src/main/proxy/rewrite');

const ROOT = path.resolve(__dirname, '..');
const fixture = (name) => fs.readFileSync(path.join(ROOT, 'testdata', name), 'utf8');

const HOSTS = [
  { orig: 'login.microsoftonline.com', phish: 'login.aitm.test' },
  { orig: 'login.live.com', phish: 'live.aitm.test' },
  { orig: 'login.microsoft.com', phish: 'ms.aitm.test' },
  { orig: 'aadcdn.msftauth.net', phish: 'aadcdn.aitm.test' },
  { orig: 'logincdn.msauth.net', phish: 'logincdn.aitm.test' }
];

const map = buildHostMap(HOSTS, 'aitm.test');

test('parse5-sax-parser is a Transform constructor (D2 pin)', () => {
  const SAX = require('parse5-sax-parser');
  assert.strictEqual(typeof SAX, 'function');
  const p = new SAX();
  assert.strictEqual(typeof p.write, 'function');
  assert.strictEqual(typeof p.end, 'function');
  assert.strictEqual(typeof p.pause, 'function');
  assert.strictEqual(typeof p.resume, 'function');
});

test('microsoft fixture: URL attributes rewritten', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /href="https:\/\/logincdn\.aitm\.test\/16\.000\.1\/css\/style\.css"/);
  assert.match(out, /src="https:\/\/aadcdn\.aitm\.test\/shared\/1\.0\/js\/app\.js"/);
  assert.match(out, /src="https:\/\/aadcdn\.aitm\.test\/logo\.svg"/);
  assert.match(out, /href="https:\/\/live\.aitm\.test\/oauth20_authorize\.srf\?x=1"/);
  assert.match(out, /href="https:\/\/ms\.aitm\.test\/"/);
  assert.match(out, /action="https:\/\/login\.aitm\.test\/common\/login"/);
  // Only the comment may still name the origin host (comments are inert).
  const withoutComments = out.replace(/<!--[\s\S]*?-->/g, '');
  assert.doesNotMatch(withoutComments, /login\.microsoftonline\.com/);
  assert.match(out, /<!-- a comment mentioning login\.microsoftonline\.com stays put -->/);
});

test('microsoft fixture: integrity stripped, crossorigin preserved', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.doesNotMatch(out, /integrity=/);
  assert.match(out, /crossorigin="anonymous"/);
});

test('microsoft fixture: srcset rewritten per candidate', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /srcset="https:\/\/aadcdn\.aitm\.test\/logo\.png 1x, https:\/\/aadcdn\.aitm\.test\/logo@2x\.png 2x"/);
});

test('microsoft fixture: inline script and style text rewritten', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /auth:\s*"https:\/\/login\.aitm\.test\/common\/oauth2\/authorize"/);
  assert.match(out, /cdn:\s*"https:\/\/aadcdn\.aitm\.test\/x\.js"/);
  assert.match(out, /same:\s*"ms\.aitm\.test"/);
  assert.match(out, /location\.host === "login\.aitm\.test"/);
  assert.match(out, /@import url\("https:\/\/logincdn\.aitm\.test\/theme\.css"\)/);
  assert.match(out, /url\(https:\/\/aadcdn\.aitm\.test\/bg\.png\)/);
  assert.match(out, /content: "visit login\.aitm\.test today"/);
});

test('microsoft fixture: meta refresh, CSP and base rewritten', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /content="0; url=https:\/\/login\.aitm\.test\/common\/oauth2\/v2\.0\/authorize\?client_id=x"/);
  assert.match(out, /content="default-src 'self' https:\/\/login\.aitm\.test"/);
  assert.match(out, /<base href="https:\/\/login\.aitm\.test\/">/);
});

test('microsoft fixture: relative, anchor and mailto untouched', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /href="\/relative\/path"/);
  assert.match(out, /href="#anchor"/);
  assert.match(out, /href="mailto:a@b\.c"/);
});

test('microsoft fixture: comments are left alone', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /<!-- a comment mentioning login\.microsoftonline\.com stays put -->/);
});

test('microsoft fixture: onclick handler rewritten', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /onclick="location\.href='https:\/\/login\.aitm\.test\/ok'"/);
});

test('microsoft fixture: noscript inner HTML is parsed and rewritten', () => {
  const out = rewriteHtml(fixture('microsoft.html'), { hostMap: map });
  assert.match(out, /<noscript><img src="https:\/\/aadcdn\.aitm\.test\/noscript\.png"><\/noscript>/);
});

test('google fixture: accounts hosts mapped, integrity stripped', () => {
  const gmap = buildHostMap([
    { orig: 'accounts.google.com', phish: 'accounts.aitm.test' },
    { orig: 'accounts.youtube.com', phish: 'yt.aitm.test' },
    { orig: 'myaccount.google.com', phish: 'myaccount.aitm.test' },
    { orig: 'ssl.gstatic.com', phish: 'ssl.aitm.test' },
    { orig: 'www.gstatic.com', phish: 'www.aitm.test' }
  ], 'aitm.test');
  const out = rewriteHtml(fixture('google.html'), { hostMap: gmap });
  assert.match(out, /href="https:\/\/ssl\.aitm\.test\/accounts\/ui\/1\.0\/style\.css"/);
  assert.match(out, /href="https:\/\/accounts\.aitm\.test\/signin\/v2\/identifier\?continue=https%3A%2F%2Fmyaccount\.aitm\.test"/);
  assert.match(out, /href="https:\/\/yt\.aitm\.test\/accounts\/SetSID\?ssdc=1"/);
  assert.match(out, /href="https:\/\/www\.aitm\.test\/images\/branding\/googlelogo\/1x\/logo\.png"/);
  assert.match(out, /"host":"accounts\.aitm\.test"/);
  assert.match(out, /"cdnHost":"ssl\.aitm\.test"/);
  assert.doesNotMatch(out, /integrity=/);
  assert.match(out, /nonce="abc"/);
});

test('google fixture: unencoded URL in script value rewritten', () => {
  const gmap = buildHostMap([{ orig: 'accounts.google.com', phish: 'accounts.aitm.test' }], 'aitm.test');
  const out = rewriteHtml(fixture('google.html'), { hostMap: gmap });
  assert.match(out, /'https:\/\/accounts\.aitm\.test\/o\/oauth2\/iframerpc\?action=checkOrigin'/);
});

test('yahoo fixture routes to mapped hosts', () => {
  const ymap = buildHostMap([
    { orig: 'login.yahoo.com', phish: 'login.aitm.test' },
    { orig: 'api.login.yahoo.com', phish: 'api.aitm.test' },
    { orig: 's.yimg.com', phish: 's.aitm.test' }
  ], 'aitm.test');
  const out = rewriteHtml(fixture('yahoo.html'), { hostMap: ymap });
  assert.match(out, /href="https:\/\/login\.aitm\.test\/account\/challenge"/);
  assert.match(out, /src="https:\/\/s\.aitm\.test\/rz\/p\/yahoo/);
  assert.match(out, /action="https:\/\/api\.aitm\.test\/account\/challenge"/);
});

test('edge fixture: rawtext textarea is NOT rewritten (browser shows literal)', () => {
  const out = rewriteHtml(fixture('edge.html'), { hostMap: map });
  assert.match(out, /<textarea>https:\/\/login\.live\.com\/rawtext<\/textarea>/);
});

test('edge fixture: xlink:href rewritten', () => {
  const out = rewriteHtml(fixture('edge.html'), { hostMap: map });
  assert.match(out, /xlink:href="https:\/\/aadcdn\.aitm\.test\/sprite\.svg#i"/);
});

test('edge fixture: srcset without spaces after comma', () => {
  const out = rewriteHtml(fixture('edge.html'), { hostMap: map });
  assert.match(out, /srcset="https:\/\/aadcdn\.aitm\.test\/z1\.png 1x, https:\/\/aadcdn\.aitm\.test\/z2\.png 2x"/);
});

test('rewriteUrl: port handling', () => {
  assert.strictEqual(
    rewriteUrl('https://login.live.com:443/x', map),
    'https://live.aitm.test/x'
  );
  assert.strictEqual(
    rewriteUrl('https://login.live.com:8443/x', map),
    'https://live.aitm.test:8443/x'
  );
});

test('rewriteUrl: unrelated host untouched', () => {
  assert.strictEqual(rewriteUrl('https://example.org/a', map), 'https://example.org/a');
});

test('rewriteUrl: subdomain of mapped host follows parent', () => {
  const out = rewriteUrl('https://sub.login.live.com/x', map);
  assert.strictEqual(out, 'https://sub.live.aitm.test/x');
});

test('host map absorbs unknown subdomains of a mapped apex (IdP drift) onto the base', () => {
  // Drift lands on <sub>.<base>, not <sub>.<phish_sub>.<base> - the latter is a
  // name nothing serves (see test/drift.test.js for the regression this pins).
  const out = rewriteUrl('https://newcdn.gstatic.com/a.js', buildHostMap([
    { orig: 'ssl.gstatic.com', phish: 'ssl.aitm.test' }
  ], 'aitm.test'));
  assert.strictEqual(out, 'https://newcdn.aitm.test/a.js');
});

test('text replacer maps whole hostnames, never substrings', () => {
  const replace = buildTextReplacer(map);
  // A leading label is part of the hostname, so this is *parent-domain drift*:
  // it maps onto <label>.<base>, never gluing two phish_subs together.
  assert.strictEqual(replace('xlogin.microsoftonline.com'), 'xlogin.aitm.test');
  // A hostname outside every mapped apex is untouched.
  assert.strictEqual(replace('login.microsoftonline.com.evil.example'), 'login.microsoftonline.com.evil.example');
  assert.strictEqual(replace('notlogin.example.org'), 'notlogin.example.org');
  assert.strictEqual(replace('login.microsoftonline.com'), 'login.aitm.test');
  // Percent-encoded redirect targets keep their escapes.
  assert.strictEqual(
    replace('https%3A%2F%2Flogin.microsoftonline.com%2Fcommon'),
    'https%3A%2F%2Flogin.aitm.test%2Fcommon'
  );
});

test('text replacer keeps punctuation around a hostname', () => {
  const replace = buildTextReplacer(map);
  assert.strictEqual(replace('(--login.microsoftonline.com--),'), '(--login.aitm.test--),');
  // A `/.default` scope is an identifier URI: host stays real, no port.
  assert.strictEqual(
    replace('https://login.microsoftonline.com/.default'),
    'https://login.microsoftonline.com/.default'
  );
});

test('a long dotless run does not blow up the replacer (custom-oneds 2MB case)', () => {
  // The old regex backtracked per start position over this run: 355k chars in
  // the real bundle took >40s and pinned the event loop.
  const blob = 'A'.repeat(300000);
  let t = Date.now();
  const out = buildTextReplacer(map)(`${blob} https://login.microsoftonline.com/x ${blob}`);
  let ms = Date.now() - t;
  assert.ok(out.includes('https://login.aitm.test/x'));
  assert.ok(ms < 1000, `dotless run took ${ms}ms`);

  // Same size, but the run terminates in a mapped host (one long token).
  t = Date.now();
  const tail = buildTextReplacer(map)(`${blob}.login.microsoftonline.com`);
  ms = Date.now() - t;
  assert.ok(tail.endsWith('login.aitm.test'));
  assert.ok(ms < 1000, `long host token took ${ms}ms`);
});

test('srcset keeps data: URIs intact', () => {
  const out = rewriteSrcset('data:image/png;base64,AAA 1x, https://aadcdn.msftauth.net/b.png 2x', map);
  assert.match(out, /^data:image\/png;base64,AAA 1x, https:\/\/aadcdn\.aitm\.test\/b\.png 2x$/);
});

test('entities round-trip', () => {
  const out = rewriteHtml('<p>a &amp; b &lt; c &gt; d</p>', { hostMap: map });
  assert.strictEqual(out, '<p>a &amp; b &lt; c &gt; d</p>');
});

test('attribute escaping keeps JSON-safe quoting', () => {
  const out = rewriteHtml('<div data-x=\'he said "hi" &amp; left\'></div>', { hostMap: map });
  assert.match(out, /data-x="he said &quot;hi&quot; &amp; left"/);
});

test('inject_js lands before </body>, exactly once', () => {
  const out = rewriteHtml('<html><body><p>x</p></body></html>', {
    hostMap: map,
    injectJs: 'console.log(1);'
  });
  assert.strictEqual((out.match(/data-aitm="1"/g) || []).length, 1);
  assert.ok(out.indexOf('<script data-aitm="1">console.log(1);</script></body>') > -1);
});

test('inject_js lands at EOF when there is no body (fragment)', () => {
  const out = rewriteHtml('<div>x</div>', { hostMap: map, injectJs: 'X()' });
  assert.match(out, /^<div>x<\/div><script data-aitm="1">X\(\)<\/script>$/);
});

test('strip_csp_meta removes the policy meta tag', () => {
  const out = rewriteHtml(
    '<head><meta http-equiv="Content-Security-Policy" content="default-src x"><title>t</title></head>',
    { hostMap: map, policy: { strip_csp_meta: true } }
  );
  assert.doesNotMatch(out, /Content-Security-Policy/);
  assert.match(out, /<title>t<\/title>/);
});

test('script type=application/json is still host-rewritten', () => {
  const out = rewriteHtml(
    '<script type="application/json">{"u":"https://login.live.com/x"}</script>',
    { hostMap: map }
  );
  assert.match(out, /"u":"https:\/\/live\.aitm\.test\/x"/);
});

test('script type=text/template left verbatim', () => {
  const src = '<script type="text/template"><a href="https://login.live.com/x"></script>';
  const out = rewriteHtml(src, { hostMap: map });
  assert.match(out, /href="https:\/\/login\.live\.com\/x"/);
});

test('streaming output equals synchronous output', async () => {
  const input = fixture('microsoft.html');
  const expected = rewriteHtml(input, { hostMap: map, injectJs: 'I()' });

  const stream = streamHtml({ hostMap: map, injectJs: 'I()' });
  const chunks = [];
  stream.on('data', (c) => chunks.push(c));
  const done = new Promise((res, rej) => {
    stream.on('end', res);
    stream.on('error', rej);
  });
  // Feed in awkward multi-byte-boundary slices.
  const buf = Buffer.from(input, 'utf8');
  let i = 0;
  while (i < buf.length) {
    const n = 1 + (i % 7);
    stream.write(buf.subarray(i, i + n));
    i += n;
    if (i % 501 === 0) await new Promise((r) => setImmediate(r));
  }
  stream.end();
  await done;
  assert.strictEqual(Buffer.concat(chunks).toString('utf8'), expected);
});

test('streaming respects backpressure (push false parks the callback)', async () => {
  const big = '<div>' + '<img src="https://login.live.com/a.png">'.repeat(200) + '</div>';

  // No consumer attached yet: writes must go false instead of buffering forever.
  const stream = streamHtml({ hostMap: map });
  let ok = true;
  let writes = 0;
  for (let i = 0; i < 40 && ok; i++) {
    ok = stream.write(big);
    writes++;
  }
  assert.strictEqual(ok, false, 'writer must observe backpressure');
  assert.ok(writes < 40, `stream should stall before all 40 writes (stalled at ${writes})`);
  const stalledAt = writes;

  // Draining resumes delivery of every byte, rewritten exactly once.
  const out = [];
  stream.on('data', (c) => out.push(c));
  const done = new Promise((res) => stream.on('end', res));
  stream.end();
  await done;
  const joined = Buffer.concat(out).toString('utf8');
  assert.strictEqual((joined.match(/live\.aitm\.test/g) || []).length, 200 * stalledAt);
  assert.doesNotMatch(joined, /login\.live\.com/);
});

test('rewriter handles a body split mid-tag and mid-entity', async () => {
  const input = '<html><body><a href="https://login.live.com/a?x=1&amp;y=2">t</a></body></html>';
  const stream = streamHtml({ hostMap: map });
  const chunks = [];
  stream.on('data', (c) => chunks.push(c));
  const done = new Promise((r) => stream.on('end', r));
  for (const ch of input) stream.write(ch);
  stream.end();
  await done;
  assert.match(Buffer.concat(chunks).toString('utf8'), /href="https:\/\/live\.aitm\.test\/a\?x=1&amp;y=2"/);
});

test('no integrity/marker regression: output is well-formed for empty input', () => {
  assert.strictEqual(rewriteHtml('', { hostMap: map }), '');
  assert.strictEqual(rewriteHtml('<!DOCTYPE html>', { hostMap: map }), '<!DOCTYPE html>');
});

// scope/resource/redirect_uri are identifier URIs: AAD/Google resolve them by
// exact string, so rewriting them produces AADSTS500011 / AADSTS50011.
test('scope, resource and redirect_uri query values keep the real host', () => {
  const url = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize'
    + '?client_id=abc'
    + '&redirect_uri=https%3A%2F%2Flogin.microsoftonline.com%2Fcb'
    + '&scope=openid%20https%3A%2F%2Flogin.microsoft.com%2Fv2%2FOfficeHome.All'
    + '&resource=https%3A%2F%2Flogin.microsoft.com'
    + '&continue=https%3A%2F%2Flogin.microsoftonline.com%2Fnext';
  const out = rewriteUrl(url, map);
  assert.ok(out.startsWith('https://login.aitm.test/common/oauth2/v2.0/authorize'), out);
  assert.ok(out.includes('redirect_uri=https%3A%2F%2Flogin.microsoftonline.com%2Fcb'), out);
  assert.ok(out.includes('scope=openid%20https%3A%2F%2Flogin.microsoft.com%2Fv2%2FOfficeHome.All'), out);
  assert.ok(out.includes('resource=https%3A%2F%2Flogin.microsoft.com'), out);
  // A non-identifier param is still rewritten.
  assert.ok(out.includes('continue=https%3A%2F%2Flogin.aitm.test%2Fnext'), out);
});
