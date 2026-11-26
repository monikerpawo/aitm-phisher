'use strict';
const CDP = Number(process.env.CDP_PORT || 9241);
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
  console.log('displaySign (#idRichContext_DisplaySign):', await ev("(document.getElementById('idRichContext_DisplaySign')||{}).textContent"));
  console.log('any 2-digit candidates:', await ev("(document.body.innerText.match(/\\b\\d{2}\\b/g)||[]).join(',')"));
  console.log('big-number elements:', await ev("(function(){var o=[];document.querySelectorAll('div,span').forEach(function(e){var t=(e.textContent||'').trim();if(/^\\d{2}$/.test(t)&&e.children.length===0)o.push(t);});return o.slice(0,8).join(',');})()"));
  ws.close(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
