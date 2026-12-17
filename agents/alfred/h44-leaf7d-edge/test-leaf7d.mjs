// Focal regression only: same-epoch plan, window-specific exchange, leaf7d range, unchanged raw status.
import assert from "node:assert/strict";
import {Renewal,requireWindowFolder} from "./renewal.mjs";
const now=1800000000;
const id=n=>"00000000-0000-4000-8000-"+String(n).padStart(12,"0");
const hx="a".repeat(64),fp="b".repeat(64),token="A".repeat(43),origin="https://montara.invalid";
const enc=x=>new TextEncoder().encode(JSON.stringify(x));
const sha=async x=>Buffer.from(await crypto.subtle.digest("SHA-256",x)).toString("hex");
const p={schema:1,status:"FER_APPROVED_H44_LEAF_7D_MAINTENANCE",policy:"leaf-7d-v1",epoch_id:id(1),window_id:id(2),
scope:{owner:id(3),project:id(4),device:id(5),origin,environment:"h43-physical"},association_id:id(6),
predecessor:hx,old_config_name:"accepted.json",old_config_sha256:hx,new_anchors:{},state_identity:[1,2],destination_identity:[1,3],cutoff:now+3000};
const context={schema:1,window_id:p.window_id,project_id:p.scope.project,association_id:p.association_id,mode:"renewal",device_id:p.scope.device,predecessor:p.predecessor,epoch_id:p.epoch_id};
function fixture(expiry){
 const saved=new Map(),calls=[];
 const status={schema:1,window_id:p.window_id,epoch_id:p.epoch_id,scope:p.scope,association_id:p.association_id,previous_fingerprint:hx,certificate_sha256:fp,expires_at:expiry,state:"confirmed",hello_verified:true};
 const flow=new Renewal({me:async()=>({account_id:p.scope.owner,session_context:token}),post:async(op,body,ctx)=>{
  calls.push(op);assert.equal(ctx,token);assert.equal(body.session_context,token);
  return {"admission-context":context,invite:{invitation:token,expires_at:now+600,scope:p.scope},
   "invite-approve":{certificate:"-----BEGIN CERTIFICATE-----\nfixture",certificate_sha256:fp,expires_at:expiry,scope:p.scope},admission:{schema:1,status:"pending"},"renewal-status":status}[op];
 },save:async(name,raw)=>{assert.ok(!saved.has(name));saved.set(name,raw);return sha(raw);}},origin,()=>now);
 return {flow,saved,calls,status};
}
const load=async(f,plan=p)=>f.flow.load(enc(plan),await sha(enc(plan)));
const csr="-----BEGIN CERTIFICATE REQUEST-----\nfixture";
const csrRaw=enc({invitation:token,csr,csr_sha256:await sha(new TextEncoder().encode(csr)),confirmation_sha256:hx});
assert.doesNotThrow(()=>requireWindowFolder({name:"exchange-"+p.window_id},p));
assert.throws(()=>requireWindowFolder({name:"exchange-"+p.epoch_id},p));
for(const bad of [{...p,policy:"h44-180d-v1",status:"FER_APPROVED_H44_TRUST_EPOCH_MAINTENANCE"},{...p,window_id:p.epoch_id}]){
 const f=fixture(now+604800);await assert.rejects(load(f,bad));assert.equal(f.calls.length,0);
}
for(const expiry of [now+86400,now+604799,now+604861]){
 const f=fixture(expiry);await load(f);await f.flow.invite();await assert.rejects(f.flow.approve(csrRaw));
 assert.equal(f.saved.has("approval.json"),false);assert.equal(f.flow.phase,"stop");
}
const f=fixture(now+604800);await load(f);await f.flow.invite();await f.flow.approve(csrRaw);await f.flow.admit();await f.flow.status();
assert.deepEqual(f.calls,["admission-context","invite","invite-approve","admission","renewal-status"]);
assert.deepEqual(JSON.parse(new TextDecoder().decode(f.saved.get("status.json"))),f.status);
const approval=JSON.parse(new TextDecoder().decode(f.saved.get("approval.json")));
assert.equal(approval.window_id,p.window_id);assert.equal(approval.epoch_id,p.epoch_id);assert.equal(approval.bundle.expires_at,now+604800);
console.log("PASS leaf7d plan, window binding, 24h/invalid expiry rejected before save, unchanged envelope/status");
