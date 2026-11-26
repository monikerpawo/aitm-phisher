'use strict';
// Connect to an already-running headless Chrome (CDP_PORT) and dump the page text.
const CDP = Number(process.env.CDP_PORT || 9231);
(async () => {
  const list = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json();
  const t = list.find((x) => x.type === 'page');
  if (!t) { console.log('no page'); return; }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0;
  await new Promise((r) => { ws.onopen = r; });
  const cmd = (m, p) => new Promise((r) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); r(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const rr = await cmd('Runtime.evaluate', { expression: x, returnByValue: true }); return rr && rr.result ? rr.result.value : undefined; };
  await cmd('Runtime.enable');
  console.log('url:', await ev('location.href'));
  console.log('title:', await ev('document.title'));
  console.log('text:', String(await ev("document.body?document.body.innerText:''")).replace(/\n{2,}/g, '\n').slice(0, 1500));
  ws.close(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
