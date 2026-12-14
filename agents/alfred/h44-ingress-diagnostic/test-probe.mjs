import assert from 'node:assert/strict';
import {webcrypto,createHash} from 'node:crypto';
import {makeHandler} from './probe-worker.mjs';
globalThis.crypto ??= webcrypto;
const sha=s=>createHash('sha256').update(s).digest('hex');
const now=1000000, target='https://target.example', issuer='https://probe.example', token='a'.repeat(64), nonce='b'.repeat(32), html='fake approved asset';
const env={PROBE_EXPIRES_AT:String(now+120000),PROBE_EMITTER_ORIGIN:issuer,PROBE_TRIGGER_SHA256:sha(token),PROBE_NONCE:nonce,PROBE_TARGET:target,PROBE_ACCESS_ID:'fixture-id',PROBE_ACCESS_SECRET:'fixture-secret'};
let requests=[];
const handler=makeHandler({now:()=>now,targetDigest:sha(target),htmlDigest:sha(html),send:async r=>{requests.push(r);return new Response(r.method==='GET'?html:'Unavailable',{status:r.method==='GET'?200:403,headers:{'cf-ray':'0123456789abcdef-FRA'}});}});
const call=(e=env,t=token,path='/probe',method='POST',body)=>handler(new Request(issuer+path,{method,headers:{authorization:'Bearer '+t},...(body===undefined?{}:{body})}),e);
for (const args of [[{...env,PROBE_EXPIRES_AT:String(now)}],[{...env,PROBE_EXPIRES_AT:String(now+600001)}],[env,'c'.repeat(64)],[env,token,'/other'],[env,token,'/probe?x=1'],[env,token,'/probe','GET'],[env,token,'/probe','POST','bad'],[{...env,PROBE_TARGET:'https://other.example'}],[{...env,PROBE_ACCESS_SECRET:''}]]) {
  assert.equal((await call(...args)).status,403);
}
assert.equal(requests.length,0);
const r=await call(); const result=await r.json();
assert.equal(r.status,200);assert.equal(result.asset_exact,true);assert.equal(result.post_status,403);assert.equal(result.edge_deny_body,true);assert.equal(result.diagnostic_only,true);assert.equal(requests.length,2);
assert.equal(requests[0].url,target+'/');assert.equal(requests[1].url,target+'/api/companion/admission');assert.equal(requests[1].headers.get('origin'),target);assert.equal(requests[1].headers.get('cf-access-client-secret'),'fixture-secret');assert.deepEqual(await requests[1].json(),{probe:'worker',nonce});assert.ok(!JSON.stringify(result).includes('fixture-secret'));
let count=0;
const fail=makeHandler({now:()=>now,targetDigest:sha(target),htmlDigest:sha(html),send:async()=>{count++;return new Response('login',{status:302});}});
const bad=await (await fail(new Request(issuer+'/probe',{method:'POST',headers:{authorization:'Bearer '+token}}),env)).json();assert.equal(bad.post_attempted,false);assert.equal(count,1);
console.log('PROBE_MODEL=PASS 9_DENIALS NO_FETCH_BEFORE_AUTH FIXED_TARGET AUTH_ASSET_GATE SYNTHETIC_POST NO_SECRET_OUTPUT NO_PROOF');
