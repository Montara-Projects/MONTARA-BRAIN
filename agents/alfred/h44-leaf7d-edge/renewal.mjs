// H44 renewal-7d-v1 only browser adapter; no ordinary flow, local key, token log,
// cross-origin fetch, automatic retry, or declaration of remote closure.
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const HEX=/^[0-9a-f]{64}$/;
const TOKEN=/^[A-Za-z0-9_-]{43}$/;
const exact=(v,k)=>v!==null&&typeof v==="object"&&!Array.isArray(v)&&Object.keys(v).sort().join(",")===k.slice().sort().join(",");
const require=(ok)=>{if(!ok)throw new Error("STOP_PRESERVE");};
const same=(a,b)=>a===b||((a!==null&&b!==null&&typeof a==="object"&&typeof b==="object")&&exact(a,Object.keys(b))&&Object.keys(b).every(k=>same(a[k],b[k])));
const enc=v=>new TextEncoder().encode(JSON.stringify(v));
const hex=bytes=>Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,"0")).join("");
const sha=async bytes=>hex(await crypto.subtle.digest("SHA-256",bytes));
const utf8=bytes=>new TextDecoder("utf-8",{fatal:true}).decode(bytes);
const now=()=>Math.floor(Date.now()/1000);
const common=p=>({schema:1,epoch_id:p.epoch_id,window_id:p.window_id,scope:p.scope,association_id:p.association_id,predecessor:p.predecessor});
// This is an attended-UX guard, not a defense against compromised origin code.
export function requireHumanClick(event,doc){
 require(event?.isTrusted===true&&doc.visibilityState==="visible"&&doc.hasFocus()===true);
}
export async function requireExchangeFolder(folder){
 // Reject the actual maintenance window directory and broad parent folders.
 // The operator verifies the separate NTFS location and ACL beforehand.
 require(folder.kind==="directory"&&folder.name.startsWith("exchange-")&&UUID.test(folder.name.slice(9)));
 const names=[];
 for await(const [name,entry] of folder.entries()){
   require(name==="plan.json"&&entry.kind==="file");
   names.push(name);
 }
 require(names.length===1);
}
export function requireWindowFolder(folder,plan){
 require(UUID.test(plan.window_id)&&plan.window_id!==plan.epoch_id&&folder.name==="exchange-"+plan.window_id);
}
export class Renewal {
 constructor(io,origin,clock=now){this.io=io;this.origin=origin;this.clock=clock;this.phase="new";}
 guard(){require(this.plan&&this.plan.cutoff>this.clock()+8);}
 async action(from,to,fn){
   require(this.phase===from);this.phase="busy";
   try{const r=await fn();this.phase=to;return r;}catch{this.phase="stop";throw new Error("STOP_PRESERVE");}
 }
 async load(raw,pin){return this.action("new","ready",async()=>{
   require(HEX.test(pin)&&await sha(raw)===pin);
   const p=JSON.parse(utf8(raw));const s=p.scope;
   require(exact(p,["schema","status","policy","epoch_id","window_id","scope","association_id","predecessor","old_config_name","old_config_sha256","new_anchors","state_identity","destination_identity","cutoff"]));
   require(p.schema===1&&p.policy==="leaf-7d-v1"&&p.status==="FER_APPROVED_H44_LEAF_7D_MAINTENANCE"&&p.window_id!==p.epoch_id&&[p.epoch_id,p.window_id,p.association_id].every(v=>UUID.test(v))&&HEX.test(p.predecessor)&&HEX.test(p.old_config_sha256));
   require(exact(s,["owner","project","device","origin","environment"])&&[s.owner,s.project,s.device].every(v=>UUID.test(v))&&s.origin===this.origin&&s.environment==="h43-physical");
   require(Number.isSafeInteger(p.cutoff)&&p.cutoff>this.clock()+60&&p.cutoff<=this.clock()+3000);
   this.plan=p;
   const me=await this.io.me();
   require(exact(me,["account_id","session_context"])&&me.account_id===s.owner&&TOKEN.test(me.session_context));
   this.session=me;await this.check();
   const c=await this.post("admission-context",{project_id:s.project});
   const expected={schema:1,window_id:p.window_id,project_id:s.project,association_id:p.association_id,mode:"renewal",device_id:s.device,predecessor:p.predecessor,epoch_id:p.epoch_id};
   require(same(c,expected));this.context=c;
 });}
 async check(){this.guard();require(same(await this.io.me(),this.session));this.guard();}
 async post(op,body){await this.check();const data=await this.io.post(op,{...body,session_context:this.session.session_context},this.session.session_context);await this.check();return data;}
 async invite(){return this.action("ready","invited",async()=>{
   const p=this.plan;const s=p.scope;
   const v=await this.post("invite",{project_id:s.project,rotate_device_id:s.device,consent:true});
   require(exact(v,["invitation","expires_at","scope"])&&TOKEN.test(v.invitation)&&same(v.scope,s)&&Number.isSafeInteger(v.expires_at)&&v.expires_at>this.clock()+8&&v.expires_at<=p.cutoff);
   this.invitation=v;this.invHash=await sha(new TextEncoder().encode(v.invitation));
   return this.io.save("invitation.json",enc({...common(p),invitation:v}));
 });}
 async approve(raw){return this.action("invited","approved",async()=>{
   const p=this.plan,v=JSON.parse(utf8(raw));this.guard();
   require(exact(v,["invitation","csr","csr_sha256","confirmation_sha256"])&&v.invitation===this.invitation.invitation&&this.invitation.expires_at>this.clock()+8&&typeof v.csr==="string"&&v.csr.length<=8192&&v.csr.startsWith("-----BEGIN CERTIFICATE REQUEST-----\n")&&HEX.test(v.csr_sha256)&&HEX.test(v.confirmation_sha256)&&await sha(new TextEncoder().encode(v.csr))===v.csr_sha256);
   const b=await this.post("invite-approve",{...v,consent:true});
   require(exact(b,["certificate","certificate_sha256","expires_at","scope"])&&same(b.scope,p.scope)&&HEX.test(b.certificate_sha256)&&b.certificate_sha256!==p.predecessor&&typeof b.certificate==="string"&&b.certificate.length<=8192&&b.certificate.startsWith("-----BEGIN CERTIFICATE-----\n")&&Number.isSafeInteger(b.expires_at)&&b.expires_at>=p.cutoff-3000+604800&&b.expires_at<=p.cutoff+604800&&b.expires_at<=this.clock()+604860);
   this.bundle=b;return this.io.save("approval.json",enc({...common(p),invitation_sha256:this.invHash,bundle:b}));
 });}
 async admit(){return this.action("approved","pending",async()=>{
   require(this.invitation.expires_at>this.clock()+8);
   const v=await this.post("admission",{...this.context,challenge:hex(crypto.getRandomValues(new Uint8Array(32))),consent:true});
   require(same(v,{schema:1,status:"pending"}));
 });}
 async status(){return this.action("pending","status",async()=>{
   const p=this.plan,b=this.bundle;
   const v=await this.post("renewal-status",{project_id:p.scope.project});
   require(same(v,{schema:1,window_id:p.window_id,epoch_id:p.epoch_id,scope:p.scope,association_id:p.association_id,previous_fingerprint:p.predecessor,certificate_sha256:b.certificate_sha256,expires_at:b.expires_at,state:"confirmed",hello_verified:true}));
   // Raw Core status only. Operator later attests closure/no_work separately.
   return this.io.save("status.json",enc(v));
 });}
}
if(typeof document!=="undefined"){
 const $=id=>document.getElementById(id);
 let folder,flow,busy=false;
 const read=async n=>{require(["plan.json","csr-packet.json"].includes(n)||["invitation.json","approval.json","status.json"].includes(n));const f=await (await folder.getFileHandle(n)).getFile();require(f.size>0&&f.size<=65536);return new Uint8Array(await f.arrayBuffer());};
 const save=async(n,bytes)=>{
   // Single writer in a separate exchange directory. No overwrite.
   require(["invitation.json","approval.json","status.json"].includes(n));
   try{await folder.getFileHandle(n);throw new Error("EXISTS");}catch(e){if(e.name!=="NotFoundError")throw e;}
   const h=await folder.getFileHandle(n,{create:true}),f=await h.getFile();require(f.size===0);
   const w=await h.createWritable();await w.write(bytes);await w.close();
   const expected=await sha(bytes);require(await sha(await read(n))===expected);return expected;
 };
 const call=async(path,body,ctx)=>{
   const res=await fetch(path,{method:body?"POST":"GET",credentials:"same-origin",cache:"no-store",redirect:"error",...(body?{headers:{"Content-Type":"application/json"},body:JSON.stringify(body)}:{})});
   require(res.ok);const txt=await res.text();require(txt.length<=65536);
   const v=JSON.parse(txt);require(res.headers.get("X-Montara-Session-Context")===(ctx??v.session_context));return v;
 };
 const render=()=>{
   const p=flow?.phase??"new";
   for(const [id,state] of Object.entries({load:"new",invite:"ready",approve:"invited",admit:"approved",status:"pending"}))$(id).disabled=busy||p!==state;
 };
 const run=(id,fn,msg)=>$(id).addEventListener("click",async event=>{
   if(busy)return;busy=true;render();$("digest").textContent="";
   try{requireHumanClick(event,document);const d=await fn();$("message").textContent=msg;if(d)$("digest").textContent="SHA256: "+d;}
   catch{$("message").textContent="STOP. Conserva los archivos y consulta al operador; no repitas ni recargues.";if(flow)flow.phase="stop";else flow={phase:"stop"};folder=null;}
   finally{busy=false;render();}
 });
 run("load",async()=>{
   require(typeof window.showDirectoryPicker==="function");
   const pin=$("pin").value.trim();require(HEX.test(pin));
   folder=await window.showDirectoryPicker({mode:"readwrite"});
   await requireExchangeFolder(folder);
   const raw=await read("plan.json");require(await sha(raw)===pin);
   const p=JSON.parse(utf8(raw));requireWindowFolder(folder,p);
   flow=new Renewal({me:()=>call("/api/me"),post:(op,b,c)=>{if(["invite","invite-approve","admission"].includes(op))require(document.visibilityState==="visible"&&document.hasFocus());return call("/api/companion/"+op,b,c);},save},location.origin);
   await flow.load(raw,pin);$("pin").value="";$("pin").disabled=true;
 },"Identidad y ventana verificadas. Confirma la renovación cuando el operador indique que el mantenimiento local está preparado.");
 run("invite",()=>flow.invite(),"Invitación guardada. El operador prepara la solicitud CSR local.");
 run("approve",async()=>flow.approve(await read("csr-packet.json")),"Certificado guardado. Confirma la conexión temporal cuando el operador esté listo.");
 run("admit",()=>flow.admit(),"Admisión pendiente. Completar inmediatamente el mantenimiento local atendido.");
 run("status",()=>flow.status(),"Estado autenticado guardado. Todavía falta cerrar la ventana y finalizar ambos extremos.");
 render();
}
