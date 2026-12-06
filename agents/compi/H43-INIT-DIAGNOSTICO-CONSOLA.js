/* H43 preserved-tab diagnostic, Stage first, Companion second.
   No fetch, no reload, no real INIT/READY, no secret output.
   Run in Chrome DevTools only after the actual session has STOPped. */
(async()=>{
  const must=(v,m)=>{if(!v)throw Error(m)};
  const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))),b=>b.toString(16).padStart(2,"0")).join("");
  const stamp=t=>t>0?Math.round(performance.timeOrigin+t):null;
  const resource=(paths)=>performance.getEntriesByType("resource").flatMap(e=>{
    const p=new URL(e.name).pathname;
    return paths.includes(p)?[{path:p,status:e.responseStatus??null,start:stamp(e.startTime),end:stamp(e.responseEnd)}]:[];
  });
  const ping="H43_INIT_DIAG_V1",pong="H43_INIT_DIAG_ACK_V1";
  if(location.protocol==="https:"){
    must(typeof phase==="string"&&phase==="waiting"&&typeof peer!=="undefined"&&peer===null&&window.opener&&!window.opener.closed,"Not the preserved waiting Stage");
    const nav=performance.getEntriesByType("navigation")[0];
    const messageListeners=getEventListeners(window).message||[];
    const exactListener=messageListeners.some(x=>{
      const s=Function.prototype.toString.call(x.listener);
      return s.includes("event.source!==window.opener")&&s.includes('m.type!=="init"')&&s.includes('send("ready",{})');
    });
    let timer;
    function receive(e){
      if(e.source!==window.opener||!localOrigin(e.origin)||!e.data||Object.keys(e.data).sort().join(",")!=="diagnostic,nonce"||e.data.diagnostic!==ping||typeof e.data.nonce!=="string"||!/^[0-9a-f]{32}$/.test(e.data.nonce))return;
      clearTimeout(timer);window.removeEventListener("message",receive);
      e.source.postMessage({diagnostic:pong,nonce:e.data.nonce},e.origin);
    }
    window.addEventListener("message",receive);
    timer=setTimeout(()=>window.removeEventListener("message",receive),180000);
    return {side:"stage",phase,openerPresent:true,listenerAttached:exactListener,labelExact:typeof LABEL==="string"&&LABEL==="Companion Windows",originFilter:localOrigin("http://127.0.0.1:12345"),targetFingerprint:await hash(location.origin),navigationStart:Math.round(performance.timeOrigin),domContentLoadedStart:stamp(nav?.domContentLoadedEventStart),resources:resource(["/h42/owner.js","/h42/montara.css","/h42/frame-editor.js","/h42/mix-levels.js"]),diagnostic:"ARMED_LOCAL_PING_ONLY"};
  }
  must(location.protocol==="http:"&&location.hostname==="127.0.0.1"&&typeof phase==="string"&&phase==="stop"&&typeof popup!=="undefined"&&popup&&!popup.closed,"Not the preserved stopped Companion");
  const handlers=getEventListeners(document.getElementById("open")).click||[];
  const initExact=handlers.some(x=>Function.prototype.toString.call(x.listener).includes('send(message("init",{device_label:"Companion Windows",mode:"initial"}))'));
  const envelope=message("init",{device_label:"Companion Windows",mode:"initial"});
  const result={side:"companion",phase,initExact,envelopeExact:valid(envelope)&&envelope.v===1&&HEX.test(envelope.channel)&&fields(envelope.body,["device_label","mode"]),targetFingerprint:await hash(origin),rpc:resource(["/rpc"]),diagnostic:"NOT_ACKNOWLEDGED"};
  const nonce=Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,"0")).join("");
  result.diagnostic=await new Promise(resolve=>{
    let timer;
    const finish=value=>{clearTimeout(timer);window.removeEventListener("message",receive);resolve(value)};
    function receive(e){
      if(e.source===popup&&e.origin===origin&&e.data?.diagnostic===pong&&e.data.nonce===nonce)finish("EXACT_WINDOW_AND_ORIGIN_ROUNDTRIP");
    }
    window.addEventListener("message",receive);
    timer=setTimeout(()=>finish("NO_DIAGNOSTIC_ACK"),6000);
    try{popup.postMessage({diagnostic:ping,nonce},origin)}catch{finish("DIAGNOSTIC_SEND_FAILED")}
  });
  return result;
})()
