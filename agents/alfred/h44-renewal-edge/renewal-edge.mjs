// H4.3 attempt04 incremental owner assets derived from attempt03; same protected Core runtime.
// Same Access/VPC transport as H3.12. No local media or companion RPC at edge.
const MAX_BODY = 131072;
const ASSETS = Object.freeze({"/":["text/html; charset=utf-8","<!doctype html>\n<html lang=\"es\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>Montara \u00b7 Recuperar Companion</title>\n<h1>Montara \u00b7 Recuperar Companion</h1>\n<p>Ventana de mantenimiento. No se transferir\u00e1n medios ni se ejecutar\u00e1n trabajos.</p>\n<p><a href=\"/auth/login\">Iniciar sesi\u00f3n con Google</a></p>\n<p>Selecciona \u00fanicamente la carpeta separada de intercambio exchange-\u2026 preparada por el operador (s\u00f3lo plan.json al inicio). Nunca selecciones MontaraV2Lab, maintenance ni la carpeta de credenciales. El operador traslada \u00fanicamente los sobres autorizados y verifica sus huellas.</p>\n<label>Huella del plan aprobado <input id=\"pin\" maxlength=\"64\" autocomplete=\"off\" spellcheck=\"false\"></label>\n<p><button id=\"load\">Seleccionar carpeta y comprobar sesi\u00f3n</button></p>\n<p><button id=\"invite\" disabled>Confirmo la renovaci\u00f3n de mi Companion existente</button></p>\n<p><button id=\"approve\" disabled>He preparado la solicitud local; apruebo el certificado</button></p>\n<p><button id=\"admit\" disabled>Consiento la conexi\u00f3n temporal de este Companion</button></p>\n<p><button id=\"status\" disabled>Companion ha confirmado; obtener estado</button></p>\n<p id=\"message\" role=\"status\">Pendiente del plan privado.</p>\n<p id=\"digest\"></p><script type=\"module\" src=\"/renewal.js\"></script></html>\n"],"/renewal.js":["application/javascript; charset=utf-8","// H44 renewal-only browser adapter; no ordinary flow, local key, token log,\n// cross-origin fetch, automatic retry, or declaration of remote closure.\nconst UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;\nconst HEX=/^[0-9a-f]{64}$/;\nconst TOKEN=/^[A-Za-z0-9_-]{43}$/;\nconst exact=(v,k)=>v!==null&&typeof v===\"object\"&&!Array.isArray(v)&&Object.keys(v).sort().join(\",\")===k.slice().sort().join(\",\");\nconst require=(ok)=>{if(!ok)throw new Error(\"STOP_PRESERVE\");};\nconst same=(a,b)=>a===b||((a!==null&&b!==null&&typeof a===\"object\"&&typeof b===\"object\")&&exact(a,Object.keys(b))&&Object.keys(b).every(k=>same(a[k],b[k])));\nconst enc=v=>new TextEncoder().encode(JSON.stringify(v));\nconst hex=bytes=>Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,\"0\")).join(\"\");\nconst sha=async bytes=>hex(await crypto.subtle.digest(\"SHA-256\",bytes));\nconst utf8=bytes=>new TextDecoder(\"utf-8\",{fatal:true}).decode(bytes);\nconst now=()=>Math.floor(Date.now()/1000);\nconst common=p=>({schema:1,epoch_id:p.epoch_id,window_id:p.window_id,scope:p.scope,association_id:p.association_id,predecessor:p.predecessor});\n// This is an attended-UX guard, not a defense against compromised origin code.\nexport function requireHumanClick(event,doc){\n require(event?.isTrusted===true&&doc.visibilityState===\"visible\"&&doc.hasFocus()===true);\n}\nexport async function requireExchangeFolder(folder){\n // Reject the actual maintenance epoch directory and broad parent folders.\n // The operator verifies the separate NTFS location and ACL beforehand.\n require(folder.kind===\"directory\"&&folder.name.startsWith(\"exchange-\")&&UUID.test(folder.name.slice(9)));\n const names=[];\n for await(const [name,entry] of folder.entries()){\n   require(name===\"plan.json\"&&entry.kind===\"file\");\n   names.push(name);\n }\n require(names.length===1);\n}\nexport class Renewal {\n constructor(io,origin,clock=now){this.io=io;this.origin=origin;this.clock=clock;this.phase=\"new\";}\n guard(){require(this.plan&&this.plan.cutoff>this.clock()+8);}\n async action(from,to,fn){\n   require(this.phase===from);this.phase=\"busy\";\n   try{const r=await fn();this.phase=to;return r;}catch{this.phase=\"stop\";throw new Error(\"STOP_PRESERVE\");}\n }\n async load(raw,pin){return this.action(\"new\",\"ready\",async()=>{\n   require(HEX.test(pin)&&await sha(raw)===pin);\n   const p=JSON.parse(utf8(raw));const s=p.scope;\n   require(exact(p,[\"schema\",\"status\",\"policy\",\"epoch_id\",\"window_id\",\"scope\",\"association_id\",\"predecessor\",\"old_config_name\",\"old_config_sha256\",\"new_anchors\",\"state_identity\",\"destination_identity\",\"cutoff\"]));\n   require(p.schema===1&&p.policy===\"h44-180d-v1\"&&p.status===\"FER_APPROVED_H44_TRUST_EPOCH_MAINTENANCE\"&&[p.epoch_id,p.window_id,p.association_id].every(v=>UUID.test(v))&&HEX.test(p.predecessor)&&HEX.test(p.old_config_sha256));\n   require(exact(s,[\"owner\",\"project\",\"device\",\"origin\",\"environment\"])&&[s.owner,s.project,s.device].every(v=>UUID.test(v))&&s.origin===this.origin&&s.environment===\"h43-physical\");\n   require(Number.isSafeInteger(p.cutoff)&&p.cutoff>this.clock()+60&&p.cutoff<=this.clock()+3000);\n   this.plan=p;\n   const me=await this.io.me();\n   require(exact(me,[\"account_id\",\"session_context\"])&&me.account_id===s.owner&&TOKEN.test(me.session_context));\n   this.session=me;await this.check();\n   const c=await this.post(\"admission-context\",{project_id:s.project});\n   const expected={schema:1,window_id:p.window_id,project_id:s.project,association_id:p.association_id,mode:\"renewal\",device_id:s.device,predecessor:p.predecessor,epoch_id:p.epoch_id};\n   require(same(c,expected));this.context=c;\n });}\n async check(){this.guard();require(same(await this.io.me(),this.session));this.guard();}\n async post(op,body){await this.check();const data=await this.io.post(op,{...body,session_context:this.session.session_context},this.session.session_context);await this.check();return data;}\n async invite(){return this.action(\"ready\",\"invited\",async()=>{\n   const p=this.plan;const s=p.scope;\n   const v=await this.post(\"invite\",{project_id:s.project,rotate_device_id:s.device,consent:true});\n   require(exact(v,[\"invitation\",\"expires_at\",\"scope\"])&&TOKEN.test(v.invitation)&&same(v.scope,s)&&Number.isSafeInteger(v.expires_at)&&v.expires_at>this.clock()+8&&v.expires_at<=p.cutoff);\n   this.invitation=v;this.invHash=await sha(new TextEncoder().encode(v.invitation));\n   return this.io.save(\"invitation.json\",enc({...common(p),invitation:v}));\n });}\n async approve(raw){return this.action(\"invited\",\"approved\",async()=>{\n   const p=this.plan,v=JSON.parse(utf8(raw));this.guard();\n   require(exact(v,[\"invitation\",\"csr\",\"csr_sha256\",\"confirmation_sha256\"])&&v.invitation===this.invitation.invitation&&this.invitation.expires_at>this.clock()+8&&typeof v.csr===\"string\"&&v.csr.length<=8192&&v.csr.startsWith(\"-----BEGIN CERTIFICATE REQUEST-----\\n\")&&HEX.test(v.csr_sha256)&&HEX.test(v.confirmation_sha256)&&await sha(new TextEncoder().encode(v.csr))===v.csr_sha256);\n   const b=await this.post(\"invite-approve\",{...v,consent:true});\n   require(exact(b,[\"certificate\",\"certificate_sha256\",\"expires_at\",\"scope\"])&&same(b.scope,p.scope)&&HEX.test(b.certificate_sha256)&&b.certificate_sha256!==p.predecessor&&typeof b.certificate===\"string\"&&b.certificate.length<=8192&&b.certificate.startsWith(\"-----BEGIN CERTIFICATE-----\\n\")&&Number.isSafeInteger(b.expires_at)&&b.expires_at>p.cutoff&&b.expires_at<=this.clock()+86460);\n   this.bundle=b;return this.io.save(\"approval.json\",enc({...common(p),invitation_sha256:this.invHash,bundle:b}));\n });}\n async admit(){return this.action(\"approved\",\"pending\",async()=>{\n   require(this.invitation.expires_at>this.clock()+8);\n   const v=await this.post(\"admission\",{...this.context,challenge:hex(crypto.getRandomValues(new Uint8Array(32))),consent:true});\n   require(same(v,{schema:1,status:\"pending\"}));\n });}\n async status(){return this.action(\"pending\",\"status\",async()=>{\n   const p=this.plan,b=this.bundle;\n   const v=await this.post(\"renewal-status\",{project_id:p.scope.project});\n   require(same(v,{schema:1,window_id:p.window_id,epoch_id:p.epoch_id,scope:p.scope,association_id:p.association_id,previous_fingerprint:p.predecessor,certificate_sha256:b.certificate_sha256,expires_at:b.expires_at,state:\"confirmed\",hello_verified:true}));\n   // Raw Core status only. Operator later attests closure/no_work separately.\n   return this.io.save(\"status.json\",enc(v));\n });}\n}\nif(typeof document!==\"undefined\"){\n const $=id=>document.getElementById(id);\n let folder,flow,busy=false;\n const read=async n=>{require([\"plan.json\",\"csr-packet.json\"].includes(n)||[\"invitation.json\",\"approval.json\",\"status.json\"].includes(n));const f=await (await folder.getFileHandle(n)).getFile();require(f.size>0&&f.size<=65536);return new Uint8Array(await f.arrayBuffer());};\n const save=async(n,bytes)=>{\n   // Single writer in a separate exchange directory. No overwrite.\n   require([\"invitation.json\",\"approval.json\",\"status.json\"].includes(n));\n   try{await folder.getFileHandle(n);throw new Error(\"EXISTS\");}catch(e){if(e.name!==\"NotFoundError\")throw e;}\n   const h=await folder.getFileHandle(n,{create:true}),f=await h.getFile();require(f.size===0);\n   const w=await h.createWritable();await w.write(bytes);await w.close();\n   const expected=await sha(bytes);require(await sha(await read(n))===expected);return expected;\n };\n const call=async(path,body,ctx)=>{\n   const res=await fetch(path,{method:body?\"POST\":\"GET\",credentials:\"same-origin\",cache:\"no-store\",redirect:\"error\",...(body?{headers:{\"Content-Type\":\"application/json\"},body:JSON.stringify(body)}:{})});\n   require(res.ok);const txt=await res.text();require(txt.length<=65536);\n   const v=JSON.parse(txt);require(res.headers.get(\"X-Montara-Session-Context\")===(ctx??v.session_context));return v;\n };\n const render=()=>{\n   const p=flow?.phase??\"new\";\n   for(const [id,state] of Object.entries({load:\"new\",invite:\"ready\",approve:\"invited\",admit:\"approved\",status:\"pending\"}))$(id).disabled=busy||p!==state;\n };\n const run=(id,fn,msg)=>$(id).addEventListener(\"click\",async event=>{\n   if(busy)return;busy=true;render();$(\"digest\").textContent=\"\";\n   try{requireHumanClick(event,document);const d=await fn();$(\"message\").textContent=msg;if(d)$(\"digest\").textContent=\"SHA256: \"+d;}\n   catch{$(\"message\").textContent=\"STOP. Conserva los archivos y consulta al operador; no repitas ni recargues.\";if(flow)flow.phase=\"stop\";else flow={phase:\"stop\"};folder=null;}\n   finally{busy=false;render();}\n });\n run(\"load\",async()=>{\n   require(typeof window.showDirectoryPicker===\"function\");\n   const pin=$(\"pin\").value.trim();require(HEX.test(pin));\n   folder=await window.showDirectoryPicker({mode:\"readwrite\"});\n   await requireExchangeFolder(folder);\n   const raw=await read(\"plan.json\");require(await sha(raw)===pin);\n   const p=JSON.parse(utf8(raw));require(folder.name===\"exchange-\"+p.epoch_id);\n   flow=new Renewal({me:()=>call(\"/api/me\"),post:(op,b,c)=>{if([\"invite\",\"invite-approve\",\"admission\"].includes(op))require(document.visibilityState===\"visible\"&&document.hasFocus());return call(\"/api/companion/\"+op,b,c);},save},location.origin);\n   await flow.load(raw,pin);$(\"pin\").value=\"\";$(\"pin\").disabled=true;\n },\"Identidad y ventana verificadas. Confirma la renovaci\u00f3n cuando el operador indique que PR77 est\u00e1 preparado.\");\n run(\"invite\",()=>flow.invite(),\"Invitaci\u00f3n guardada. El operador prepara la solicitud CSR local.\");\n run(\"approve\",async()=>flow.approve(await read(\"csr-packet.json\")),\"Certificado guardado. Confirma la conexi\u00f3n temporal cuando el operador est\u00e9 listo.\");\n run(\"admit\",()=>flow.admit(),\"Admisi\u00f3n pendiente. Completar inmediatamente el mantenimiento local atendido.\");\n run(\"status\",()=>flow.status(),\"Estado autenticado guardado. Todav\u00eda falta cerrar la ventana y finalizar ambos extremos.\");\n render();\n}\n"]});
const UUID = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";
const GET_DYNAMIC = new RegExp("^/api/(projects/"+UUID+"/recipe|recipes/"+UUID+")$");
const GET = new Set(["/auth/login","/auth/callback","/health","/api/me"]);
const POST = new Set(["/auth/logout",...["invite","invite-approve","admission-context","admission","renewal-status"].map(x=>"/api/companion/"+x)]);
function ownerAsset(path) {
  const [type,body]=ASSETS[path];
  return new Response(body,{headers:{
    "Content-Type":type,"Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY",
    "Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "Permissions-Policy":"camera=(), microphone=(), geolocation=()"
  }});
}
const deny = (status=403) => new Response("Unavailable", {status, headers:{"Cache-Control":"no-store","Content-Type":"text/plain","X-Content-Type-Options":"nosniff"}});
export default {
  async fetch(request, env, ctx) {
    // Provider-validated Access context, not a client-supplied identity header.
    if (!env.PUBLIC_ORIGIN || !env.ACCESS_AUD || !ctx.access || ctx.access.aud !== env.ACCESS_AUD || !env.CORE) return deny();
    const url = new URL(request.url);
    if (url.origin !== env.PUBLIC_ORIGIN || url.pathname.length+url.search.length > 8192 || url.pathname.startsWith("//")) return deny();
    if (!["GET","POST"].includes(request.method)) return deny(405);
    if (url.search && url.pathname !== "/auth/callback") return deny(400);
    if (Object.hasOwn(ASSETS,url.pathname)) {
      if(request.method!=="GET")return deny(405);
      return ownerAsset(url.pathname);
    }
    if (request.method==="GET" ? !GET.has(url.pathname) : !POST.has(url.pathname)) return deny(404);
    // Fail closed for requests identified as Worker subrequests. Runtime
    // provider provenance remains a separate real deployment gate.
    if(request.headers.has("CF-Worker")) return deny();
    const headers=new Headers();
    if(url.pathname==="/api/companion/admission"){
      if(request.headers.has("CF-Connecting-IPv6") || request.headers.has("CF-Pseudo-IPv4")) return deny();
      const ip=request.headers.get("CF-Connecting-IP");
      if(!ip || !/^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(ip)) return deny();
      const [a,b,c,d]=ip.split(".").map(Number);
      if([a,b,c,d].some(x=>x>255) || a===0 || a===10 || a===127 || a>=224 ||
          (a===100 && b>=64 && b<=127) || (a===169 && b===254) ||
          (a===172 && b>=16 && b<=31) || (a===192 && (b===0 || b===168 || (b===88&&c===99))) ||
          (a===198 && (b===18 || b===19 || (b===51&&c===100))) ||
          (a===203 && b===0 && c===113)) return deny();
      headers.set("X-Montara-Admission-IPv4",ip);
    }
    for (const k of ["accept","origin","content-type"]) {
      const v=request.headers.get(k);
      if(v!==null) headers.set(k,v);
    }
    // Forward only Core's host-only cookies, preserving duplicates for Core to reject.
    const raw=request.headers.get("cookie") || "";
    if(raw.length>16384) return deny(400);
    const coreCookies=raw.split(";").map(s=>s.trim()).filter(s=>/^__Host-montara-(session|login)=/.test(s));
    if(coreCookies.length) headers.set("cookie",coreCookies.join("; "));
    let body;
    if(request.method==="POST") {
      if(headers.get("origin")!==env.PUBLIC_ORIGIN || headers.get("content-type")!=="application/json") return deny(403);
      const n=request.headers.get("content-length");
      if(!n || !/^[0-9]{1,6}$/.test(n) || Number(n)<1 || Number(n)>MAX_BODY || !request.body) return deny(413);
      // Bound input before buffering; no upload endpoint.
      const reader=request.body.getReader(), chunks=[];
      let total=0;
      try {
        while(true) {
          const {done,value}=await reader.read();
          if(done) break;
          total+=value.byteLength;
          if(total>MAX_BODY || total>Number(n)) {await reader.cancel();return deny(413);}
          chunks.push(value);
        }
      } catch {return deny(400);}
      if(total!==Number(n)) return deny(400);
      body=new Uint8Array(total);
      let offset=0;
      for(const chunk of chunks){body.set(chunk,offset);offset+=chunk.byteLength;}
      if(url.pathname==="/api/projects") {
        try {
          const value=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(body));
          if(!value||Object.keys(value).sort().join(",")!=="name,session_context"||value.name!=="H4.3 Stage ensayo físico"||typeof value.session_context!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(value.session_context))return deny(400);
        } catch {return deny(400);}
      }
      // Fixed-length body; preflight actual VPC transport preserves Content-Length.
    }
    try {
      // The VPC Service fixes the destination; URL authority only supplies Host.
      // HTTP only for the local final hop from cloudflared to Core loopback.
      const upstream=await env.CORE.fetch(new Request("http://"+url.host+url.pathname+url.search,{method:request.method,headers,body,redirect:"manual"}));
      const out=new Headers(upstream.headers);
      out.set("Cache-Control","private, no-store");
      // Copy separate Set-Cookie fields explicitly, never collapse them into one.
      const cookies=typeof upstream.headers.getSetCookie==="function" ? upstream.headers.getSetCookie() : upstream.headers.getAll("Set-Cookie");
      out.delete("Set-Cookie");
      for(const c of cookies) out.append("Set-Cookie",c);
      return new Response(upstream.body,{status:upstream.status,statusText:upstream.statusText,headers:out});
    } catch {
      return deny(502);
    }
  }
};
