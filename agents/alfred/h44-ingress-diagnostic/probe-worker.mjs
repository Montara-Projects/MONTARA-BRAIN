// Temporary H44 diagnostic emitter, never a product route or proof generator.
// Fixed target, synthetic payload, private 256-bit invocation secret, short cutoff.
const originPin = "c4aaf141b44828aa17fd431f5b2472129787ce92b70b8be4bce49bbbffa5a612";
const assetPin = "89bdd97c7076b30f0f91615c9e5a147f4aaff725fafeec2c3f108be806264c96";
const enc = new TextEncoder();
const hex = /^[0-9a-f]{64}$/;
const ray = r => {
  const s = r.headers.get("cf-ray") || "";
  return /^[0-9a-f]{16}-[a-z]{3}$/i.test(s) ? s : null;
};
const digest = async value => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", value)), b => b.toString(16).padStart(2,"0")).join("");
function same(a,b) {
  if (!hex.test(a) || !hex.test(b)) return false;
  let diff=0;
  for(let i=0;i<64;i++) diff |= a.charCodeAt(i)^b.charCodeAt(i);
  return diff===0;
}
function reply(status,data) {
  return new Response(JSON.stringify(data), {status,headers:{"content-type":"application/json","cache-control":"no-store","x-content-type-options":"nosniff"}});
}
async function bounded(response,max) {
  if(!response.body) return new Uint8Array();
  const reader=response.body.getReader(), chunks=[];
  let size=0;
  try {
    for(;;) {
      const {done,value}=await reader.read();
      if(done) break;
      size+=value.byteLength;
      if(size>max) { await reader.cancel(); return null; }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const out=new Uint8Array(size);let offset=0;
  for(const chunk of chunks){out.set(chunk,offset);offset+=chunk.byteLength;}
  return out;
}
export function makeHandler({send=fetch,now=()=>Date.now(),targetDigest=originPin,htmlDigest=assetPin}={}) {
  // Dependency substitution is used solely in the offline test. The deployed default has fixed pins.
  return async function(request,env) {
    const deny=()=>reply(403,{status:"denied"});
    const end=Number(env.PROBE_EXPIRES_AT), remaining= end-now();
    if(!Number.isSafeInteger(end) || remaining<=0 || remaining>600000) return deny();
    const url=new URL(request.url), token=request.headers.get("authorization") || "";
    if(url.origin!==env.PROBE_EMITTER_ORIGIN || url.pathname!=="/probe" || url.search || request.method!=="POST" || request.body!==null || !/^Bearer [0-9a-f]{64}$/.test(token)) return deny();
    if(!same(await digest(enc.encode(token.slice(7))),env.PROBE_TRIGGER_SHA256 || "")) return deny();
    if(!/^[0-9a-f]{32}$/.test(env.PROBE_NONCE || "") || !env.PROBE_ACCESS_ID || !env.PROBE_ACCESS_SECRET) return deny();
    const target=new URL(env.PROBE_TARGET);
    if(target.protocol!=="https:" || target.origin!==env.PROBE_TARGET || !same(await digest(enc.encode(target.origin)),targetDigest)) return deny();
    const auth={"CF-Access-Client-Id":env.PROBE_ACCESS_ID,"CF-Access-Client-Secret":env.PROBE_ACCESS_SECRET,"Cache-Control":"no-store"};
    try {
      const first=await send(new Request(target.origin+"/",{method:"GET",headers:auth,redirect:"manual"}));
      const bytes=await bounded(first,16384);
      const asset=first.status===200 && bytes!==null && same(await digest(bytes),htmlDigest);
      const report={diagnostic_only:true,nonce:env.PROBE_NONCE,asset_exact:asset,get_status:first.status,get_ray:ray(first)};
      if(!asset || now()>=end) return reply(200,{...report,post_attempted:false});
      const body=JSON.stringify({probe:"worker",nonce:env.PROBE_NONCE});
      const second=await send(new Request(target.origin+"/api/companion/admission",{method:"POST",headers:{...auth,"Origin":target.origin,"Content-Type":"application/json"},body,redirect:"manual"}));
      const response=await bounded(second,256);
      return reply(200,{...report,post_attempted:true,post_status:second.status,post_ray:ray(second),edge_deny_body:response!==null && new TextDecoder().decode(response)==="Unavailable"});
    } catch {return reply(502,{diagnostic_only:true,status:"transport_review"});}
  };
}
export default {fetch:makeHandler()};
