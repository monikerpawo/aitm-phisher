'use strict';
const CDP = Number(process.env.CDP_PORT || 9261); const TEXT = process.env.TEXT || 'Not now'; const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));
(async () => {
  const list = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json();
  const t = list.find((x) => x.type === 'page'); if (!t) { console.log('no page'); return; }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0;
  await new Promise((r) => { ws.onopen = r; });
  const cmd = (m, p) => new Promise((r) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); r(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const rr = await cmd('Runtime.evaluate', { expression: x, returnByValue: true }); return rr && rr.result ? rr.result.value : undefined; };
  await cmd('Runtime.enable');
  console.log('click:', await ev(`(function(){var a=[].slice.call(document.querySelectorAll('a,button,input,div,span')).filter(function(e){return (e.textContent||'').trim()===${JSON.stringify(TEXT)} && e.offsetHeight>0;});var el=a[a.length-1];if(el){el.click();return el.tagName+' '+(el.id||'');}var b=document.getElementById('idBtn_Back');if(b){b.click();return 'idBtn_Back';}var s=document.getElementById('idSIButton9');if(s){s.click();return 'idSIButton9';}return 'none';})()`));
  await sleep(4000);
  console.log('url:', String(await ev('location.href')).slice(0, 90));
  console.log('title:', await ev('document.title'));
  ws.close(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
