'use strict';
const CDP = Number(process.env.CDP_PORT || 9241);
(async () => {
  const list = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json();
  const t = list.find((x) => x.type === 'page'); if (!t) { console.log('no page'); return; }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0;
  await new Promise((r) => { ws.onopen = r; });
  const cmd = (m, p) => new Promise((r) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); r(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const rr = await cmd('Runtime.evaluate', { expression: x, returnByValue: true }); return rr && rr.result ? rr.result.value : undefined; };
  await cmd('Runtime.enable');
  console.log('url:', await ev('location.href'));
  console.log('has DisplaySign:', await ev("!!document.getElementById('idRichContext_DisplaySign')"));
  console.log('DisplaySign text:', JSON.stringify(await ev("(document.getElementById('idRichContext_DisplaySign')||{}).textContent")));
  console.log('1-3 digit text nodes:', await ev("(function(){var o=[];document.querySelectorAll('*').forEach(function(e){var t=(e.textContent||'').trim();if(/^[0-9]{1,3}$/.test(t)&&e.children.length===0)o.push(t);});return o.slice(0,12).join(',');})()"));
  console.log('inputs:', await ev("Array.from(document.querySelectorAll('input')).map(function(i){return i.type+':' +(i.name||i.id)}).join(', ').slice(0,300)"));
  console.log('around Verify:', await ev("(function(){var h=document.body.innerHTML;var i=h.indexOf('Verify your identity');return i<0?'n/a':h.slice(i,i+700).replace(/</g,'<');})()"));
  ws.close(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
