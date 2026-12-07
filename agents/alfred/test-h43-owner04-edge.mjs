// Focal attempt04 owner/edge metadata only. No browser, Core, WAN, AV or credentials.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import {webcrypto} from "node:crypto";
import pre from "./H43-EDGE-04-PREFLIGHT.mjs";
import active from "./H43-EDGE-04-ACTIVE.mjs";
const origin="https://owner.invalid", uuid=n=>"00000000-0000-4000-8000-"+String(n).padStart(12,"0"),hex=n=>String(n).padStart(64,"0");
const project={id:uuid(1),owner_id:uuid(2),name:"H4.3 Stage ensayo físico"};
const track=(n,role)=>({representation_id:uuid(n),offset_samples:0,role,fader_db:0,mute:false,sha256:hex(n),size_bytes:1024});
const rev=(n,device,parent,revision,tracks)=>({id:uuid(n),project_id:project.id,revision,parent_id:parent,device_id:uuid(device),plan:{schema:1,profile:"mix-pcm-lab-v1",mix_revision_id:uuid(n),mixer_revision:"f15ff91c1b80fc5f157099dcd9451d958d553ae6",wrapper_revision:"7113fd2801558cc31bf9b2c1bfab360c7faa40ca",sample_rate:48000,song_start_sample:0,sample_count:288000,tracks,master_policy:"v1-automatic-no-reference-target-minus15"},mix_plan_sha256:hex(n),binding:null});
const r1=rev(10,20,null,1,[track(30,"bass"),track(31,"keys")]),r2=rev(11,21,r1.id,2,[track(40,"bass"),track(41,"keys")]);
const ctxAccess={access:{aud:"synthetic"}};
const calls=[];
const env={PUBLIC_ORIGIN:origin,ACCESS_AUD:"synthetic",CORE:{async fetch(req){calls.push([req.method,new URL(req.url).pathname,await req.text()]);const res=new Response("{}");if(!res.headers.getSetCookie)res.headers.getSetCookie=()=>[];return res;}}};
const read={project_id:project.id,mix_revision_id:null,consent:true,session_context:"A".repeat(43)};
const post=(path,b,from=origin)=>{const body=JSON.stringify(b);return new Request(origin+path,{method:"POST",body,headers:{origin:from,"content-type":"application/json","content-length":String(Buffer.byteLength(body))}})};
for(const id of [null,r1.id])assert.equal((await pre.fetch(post("/api/companion/get-mix-recipe",{...read,mix_revision_id:id}),env,ctxAccess)).status,200);
for(const path of ["invite","save-mix-recipe","create-mix-job","revoke"])assert.equal((await pre.fetch(post("/api/companion/"+path,read),env,ctxAccess)).status,404);
assert.equal((await pre.fetch(post("/api/projects",read),env,ctxAccess)).status,404);
assert.equal((await pre.fetch(post("/api/companion/get-mix-recipe",{...read,extra:true}),env,ctxAccess)).status,400);
assert.equal((await pre.fetch(post("/api/companion/get-mix-recipe",{...read,mix_revision_id:"bad"}),env,ctxAccess)).status,400);
assert.equal((await pre.fetch(post("/api/companion/get-mix-recipe",read,"https://wrong.invalid"),env,ctxAccess)).status,403);
assert.equal((await pre.fetch(post("/api/companion/get-mix-recipe",read),env,{})).status,403);
assert.equal(calls.length,2);
assert.equal((await active.fetch(post("/api/projects",read),env,ctxAccess)).status,404);
const src=await (await pre.fetch(new Request(origin+"/h42/owner.js"),env,ctxAccess)).text();
assert.equal(src,await (await active.fetch(new Request(origin+"/h42/owner.js"),env,ctxAccess)).text());
const old=fs.readFileSync(new URL("./H43-EDGE-03-PREFLIGHT.mjs",import.meta.url),"utf8");
const oldAssets=JSON.parse(old.slice(old.indexOf("const ASSETS = ")+15,old.indexOf(";\nconst UUID")));
for(const p of Object.keys(oldAssets).filter(p=>p!=="/h42/owner.js"))assert.equal(await (await pre.fetch(new Request(origin+p),env,ctxAccess)).text(),oldAssets[p][1]);
function sandbox({latest=r1,exact=r1,save=r2,saveError=false,choose=true}={}){
 const nodes=new Map(),sent=[],log=[];
 function el(id){if(!nodes.has(id))nodes.set(id,{textContent:"",addEventListener(k,f){this[k]=f;},querySelectorAll(){return[]},replaceChildren(){},append(){}});return nodes.get(id)}
 const opener={closed:false,postMessage(m){sent.push(m)}};
 const c=vm.createContext({document:{getElementById:el,createElement:()=>el(Symbol())},window:{opener,addEventListener(){}},location:{origin,protocol:"https:"},performance:{now:()=>1},setInterval(){},setTimeout(){return 1},clearTimeout(){},crypto:webcrypto,TextEncoder,MixLevels:{offset:c=>c.fader_db,prepare:c=>c},P:project,R1:r1,R2:r2});
 vm.runInContext(src,c);
 c.fake=async(path,b)=>{log.push([path,b]);if(path==="/api/projects")return [project];if(path.endsWith("/recipe"))return null;if(path.endsWith("/get-mix-recipe")){if(b.mix_revision_id===r2.id)return r2;return b.mix_revision_id===null?latest:exact}if(path.endsWith("/save-mix-recipe")){if(saveError)throw Error("conflict");return save}throw Error("unexpected "+path)};
 vm.runInContext('peer=window.opener;peerOrigin="http://127.0.0.1:1234";channel="A";session={account_id:P.owner_id,session_context:"A".repeat(43)};projectCandidate=P;phase="choose";api=fake;',c);
 return {c,el,sent,log,run:s=>vm.runInContext(s,c),async choose(){await el("choose-project").click()},async mix(){vm.runInContext('scope={owner:P.owner_id,project:P.id,device:R2.device_id,origin:location.origin,environment:"h43-physical"};phase="mix-choice";originals=R2.plan.tracks.map(t=>({...t}));controls=R2.plan.tracks.map(t=>({...t}));',c);await el("useMix").click()}};
}
let t=sandbox();await t.choose();assert.equal(t.run("phase"),"ready");assert.equal(t.run("mixRevision"),null);assert.equal(t.run("historicalParent.id"),r1.id);
assert.equal(t.log.filter(([p])=>p.endsWith("get-mix-recipe")).length,2);
await t.mix();assert.equal(t.run("phase"),"mix-preparing");assert.equal(t.run("mixRevision.id"),r2.id);assert.equal(t.log.filter(([p])=>p.endsWith("save-mix-recipe")).length,1);assert.equal(t.log.find(([p])=>p.endsWith("save-mix-recipe"))[1].expected_revision,r1.id);assert.equal(t.sent.at(-1).type,"prepare-mix");assert.equal(t.sent.at(-1).body.mix_revision_id,r2.id);assert.ok(t.el("mixStatusText").textContent.includes("Autorizar esta mezcla"));assert.ok(!t.log.some(([p])=>p.endsWith("create-mix-job")));
for(const bad of [null,{...r1,binding:{}},{...r1,revision:2},{...r1,plan:{...r1.plan,wrapper_revision:"wrong"}}]){t=sandbox({latest:bad});await t.choose();assert.equal(t.run("phase"),"stop");assert.equal(t.run("historicalParent"),null);assert.ok(!t.log.some(([p])=>p.endsWith("save-mix-recipe")))}
t=sandbox({exact:{...r1,mix_plan_sha256:hex(99)}});await t.choose();assert.equal(t.run("phase"),"stop");
t=sandbox();await t.choose();t.c.fake=async(p,b)=>p.endsWith("/recipe")?null:p.endsWith("get-mix-recipe")?r2:assert.fail("mutation after stale latest");t.run("api=fake");await t.mix();assert.equal(t.run("phase"),"stop");assert.ok(!t.sent.some(m=>m.type==="prepare-mix"));
t=sandbox({saveError:true});await t.choose();await t.mix();assert.equal(t.run("phase"),"stop");assert.equal(t.log.filter(([p])=>p.endsWith("save-mix-recipe")).length,1);assert.ok(!t.sent.some(m=>m.type==="prepare-mix"));
console.log("H43_OWNER04_EDGE_FOCAL=PASS historical/latest/exact/CAS/consent/read-only/no-retry; AV=0 WAN=0");
