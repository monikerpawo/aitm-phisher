'use strict';
const CDP = Number(process.env.CDP_PORT || 9241); const sleep=(ms)=>new Promise(r=>setTimeout(r,ms));
(async () => {
  const list = await (await fetch(`http://127.0.0.1:${CDP}/json/list`)).json();
  const t = list.find((x) => x.type === 'page'); if (!t) { console.log('no page'); return; }
  const ws = new WebSocket(t.webSocketDebuggerUrl); let id = 0;
  await new Promise((r) => { ws.onopen = r; });
  const cmd = (m, p) => new Promise((r) => { const my = ++id; const h = (e) => { const x = JSON.parse(e.data); if (x.id === my) { ws.removeEventListener('message', h); r(x.result); } }; ws.addEventListener('message', h); ws.send(JSON.stringify({ id: my, method: m, params: p || {} })); });
  const ev = async (x) => { const rr = await cmd('Runtime.evaluate', { expression: x, returnByValue: true }); return rr && rr.result ? rr.result.value : undefined; };
  await cmd('Runtime.enable');
  console.log('before:', await ev('document.title'), '|', String(await ev('location.href')).slice(0,80));
  // select the Authenticator "approve" proof row
  console.log('selected:', await ev("(function(){var a=[].slice.call(document.querySelectorAll('*')).filter(function(e){return /Approve a request on my Microsoft Authenticator app/.test(e.textContent)&&e.offsetHeight>0;});var el=a[a.length-1];if(el){el.click();return el.tagName+'.'+(el.className||'').toString().slice(0,40);}return 'not found';})()"));
  await sleep(1200);
  await ev("(function(){var b=document.getElementById('idSIButton9')||document.querySelector('button[type=submit],input[type=submit]');if(b)b.click();return !!b;})()");
  await sleep(4000);
  console.log('after title:', await ev('document.title'));
  console.log('DisplaySign:', JSON.stringify(await ev("(document.getElementById('idRichContext_DisplaySign')||{}).textContent")));
  const body = String(await ev("document.body?document.body.innerText:''")).replace(/\s+/g,' ');
  console.log('text:', body.slice(0, 400));
  ws.close(); process.exit(0);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
