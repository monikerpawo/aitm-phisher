'use strict';
const fs=require('fs'),os=require('os'),path=require('path'),{spawn}=require('child_process');
const CREDS='admin:Mathebulalungile!1';
const CHROME=process.env.CHROME_PATH||'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const CDP=Number(process.env.CDP_PORT||9290),sleep=(ms)=>new Promise(r=>setTimeout(r,ms));
(async()=>{
  const profile=path.join(os.tmpdir(),'sable-rv-'+Math.random().toString(36).slice(2,7));
  const chrome=spawn(CHROME,['--headless=new','--disable-gpu','--no-first-run',`--user-data-dir=${profile}`,`--remote-debugging-port=${CDP}`,'about:blank'],{stdio:'ignore'});
  const cleanup=()=>{try{chrome.kill();}catch(e){}try{fs.rmSync(profile,{recursive:true,force:true});}catch(e){}};
  let t=null;for(let i=0;i<80&&!t;i++){await sleep(250);try{const l=await(await fetch(`http://127.0.0.1:${CDP}/json/list`)).json();t=l.find(x=>x.type==='page');}catch(e){}}
  const ws=new WebSocket(t.webSocketDebuggerUrl);let id=0;
  await new Promise(r=>{ws.onopen=r;});
  const cmd=(m,p)=>new Promise(r=>{const my=++id;const h=e=>{const x=JSON.parse(e.data);if(x.id===my){ws.removeEventListener('message',h);r(x.result);}};ws.addEventListener('message',h);ws.send(JSON.stringify({id:my,method:m,params:p||{}}));});
  const ev=async x=>{const r=await cmd('Runtime.evaluate',{expression:x,returnByValue:true,awaitPromise:true});return r&&r.result?r.result.value:undefined;};
  await cmd('Runtime.enable');await cmd('Page.enable');
  const reds=`(function(){function red(c){var m=/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)/.exec(c);if(!m)return false;var r=+m[1],g=+m[2],b=+m[3];return r>140&&g<130&&b<140;}var out=[];document.querySelectorAll('*').forEach(function(e){var cs=getComputedStyle(e);var txt=(e.innerText||'').trim().slice(0,70);if(!txt||e.offsetHeight===0)return;if(red(cs.color)||red(cs.backgroundColor)||red(cs.borderColor))out.push('['+(e.className||'').toString().slice(0,24)+'] '+txt);});return out.slice(0,20).join('\\n');})()`;
  await cmd('Page.navigate',{url:`https://${CREDS}@admin.cloudcrn.live/`});await sleep(6000);
  for(const v of ['overview','sessions','lures','live','devicecode','logs','system']){
    await ev(`location.hash='#/${v}'`); await sleep(2500);
    const r = String(await ev(reds));
    console.log('==== '+v+' ====');
    console.log(r || '(no red)');
  }
  ws.close();cleanup();process.exit(0);
})().catch(e=>{console.error('FATAL',e);process.exit(1);});
