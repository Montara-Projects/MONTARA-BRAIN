import assert from "node:assert/strict";
import {webcrypto} from "node:crypto";
import {Renewal} from "./renewal.mjs";
const t=2000000000, origin="https://lab.invalid";
const u=n=>"00000000-0000-4000-8000-"+String(n).padStart(12,"0");
const scope={owner:u(1),project:u(2),device:u(3),origin,environment:"h43-physical"};
const plan={schema:1,status:"FER_APPROVED_H44_TRUST_EPOCH_MAINTENANCE",policy:"h44-180d-v1",epoch_id:u(4),window_id:u(5),scope,association_id:u(6),predecessor:"a".repeat(64),old_config_name:"old.json",old_config_sha256:"b".repeat(64),new_anchors:{},state_identity:[],destination_identity:[],cutoff:t+2900};
const ctx={schema:1,window_id:plan.window_id,project_id:scope.project,association_id:plan.association_id,mode:"renewal",device_id:scope.device,predecessor:plan.predecessor,epoch_id:plan.epoch_id};
const inv={invitation:"c".repeat(43),expires_at:t+250,scope};
const bundle={certificate:"-----BEGIN CERTIFICATE-----\nfixture",certificate_sha256:"d".repeat(64),expires_at:t+86400,scope};
const stat={schema:1,window_id:plan.window_id,epoch_id:plan.epoch_id,scope,association_id:plan.association_id,previous_fingerprint:plan.predecessor,certificate_sha256:bundle.certificate_sha256,expires_at:bundle.expires_at,state:"confirmed",hello_verified:true};
const raw=v=>new TextEncoder().encode(JSON.stringify(v));
const sha=async v=>Buffer.from(await crypto.subtle.digest("SHA-256",v)).toString("hex");
function fixture(){
 let me={account_id:scope.owner,session_context:"z".repeat(43)},saved={},calls=[];
 const f=new Renewal({me:async()=>({...me}),post:async(op,b,c)=>{
   assert.equal(b.session_context,me.session_context);assert.equal(c,me.session_context);calls.push({op,b});
   return { "admission-context":ctx,invite:inv,"invite-approve":bundle,admission:{schema:1,status:"pending"},"renewal-status":stat}[op];
 },save:async(n,b)=>{assert.equal(saved[n],undefined);saved[n]=JSON.parse(new TextDecoder().decode(b));return sha(b);}},origin,()=>t);
 return {f,calls,saved,change:()=>{me={...me,session_context:"q".repeat(43)}}};
}
const x=fixture();await x.f.load(raw(plan),await sha(raw(plan)));
await x.f.invite();
const csr="-----BEGIN CERTIFICATE REQUEST-----\nfixture";
const packet={invitation:inv.invitation,csr,csr_sha256:await sha(new TextEncoder().encode(csr)),confirmation_sha256:"e".repeat(64)};
await x.f.approve(raw(packet));await x.f.admit();await x.f.status();
assert.deepEqual(x.calls.map(v=>v.op),["admission-context","invite","invite-approve","admission","renewal-status"]);
assert.equal(x.calls[1].b.rotate_device_id,scope.device);
assert.equal(x.calls[1].b.consent,true);
assert.deepEqual(x.saved["invitation.json"].invitation,inv);
assert.deepEqual(x.saved["approval.json"].bundle,bundle);
assert.deepEqual(x.saved["status.json"],stat);
assert.equal("closed" in x.saved["status.json"],false);
await assert.rejects(()=>x.f.invite());
const y=fixture();await y.f.load(raw(plan),await sha(raw(plan)));y.change();await assert.rejects(()=>y.f.invite());assert.equal(y.f.phase,"stop");assert.equal(y.calls.length,1);
const z=fixture();await assert.rejects(()=>z.f.load(raw(plan),"0".repeat(64)));assert.equal(z.calls.length,0);
const w=fixture();await w.f.load(raw(plan),await sha(raw(plan)));await w.f.invite();await assert.rejects(()=>w.f.approve(raw({...packet,invitation:"x".repeat(43)})));assert.equal(w.calls.length,2);
console.log("RENEWAL_BROWSER_MODEL=PASS EXACT_SCOPE N1 ONE_SHOT CSR_PIN RAW_STATUS NO_FAKE_CLOSURE NEGATIVES");
console.log("MOCK_CORE NO_REAL_GOOGLE NO_BROWSER_FILESYSTEM NO_WAN");
