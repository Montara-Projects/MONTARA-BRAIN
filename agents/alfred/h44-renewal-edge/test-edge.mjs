import assert from "node:assert/strict";
import worker from "./renewal-edge.mjs";
const origin="https://lab.invalid", ctx={access:{aud:"fixture-aud"}};
let forwarded=[];
const env={PUBLIC_ORIGIN:origin,ACCESS_AUD:"fixture-aud",CORE:{fetch:async r=>{
  forwarded.push({url:new URL(r.url),headers:r.headers,method:r.method,body:await r.text()});
  return new Response('{"ok":true}',{status:200,headers:{"Content-Type":"application/json"}});
}}};
function request(path,{method="POST",headers={},body="{}",urlOrigin=origin,context=ctx}={}){
 return worker.fetch(new Request(urlOrigin+path,{method,headers:method==="POST"?{origin,"content-type":"application/json","content-length":String(Buffer.byteLength(body)),...headers}:headers,...(method==="POST"?{body}:{})}),env,context);
}
const page=await request("/",{method:"GET"});
assert.equal(page.status,200);assert.match(await page.text(),/Recuperar Companion/);
assert.match(page.headers.get("content-security-policy"),/script-src 'self'/);
const js=await request("/renewal.js",{method:"GET"});
assert.equal(js.status,200);assert.match(await js.text(),/export class Renewal/);
assert.equal((await request("/",{method:"GET",context:{}})).status,403);
assert.equal((await request("/api/projects",{method:"GET"})).status,404);
assert.equal((await request("/h42/",{method:"GET"})).status,404);
for(const p of ["admission-context","invite","invite-approve","renewal-status","admission"]){
 const r=await request("/api/companion/"+p,{headers:{"CF-Connecting-IP":"8.8.8.8","X-Montara-Admission-IPv4":"1.1.1.1","X-Forwarded-For":"1.1.1.1","cookie":"unrelated=secret; __Host-montara-session=fixture"}});
 assert.equal(r.status,200);
 const f=forwarded.at(-1);
 assert.equal(f.headers.get("X-Montara-Admission-IPv4"),p==="admission"?"8.8.8.8":null);
 assert.equal(f.headers.has("X-Forwarded-For"),false);
 assert.equal(f.headers.get("cookie"),"__Host-montara-session=fixture");
}
const count=forwarded.length;
for(const headers of [
 {"CF-Worker":"fixture.invalid","CF-Connecting-IP":"8.8.8.8"},
 {"CF-Connecting-IPv6":"2001:db8::1","CF-Connecting-IP":"8.8.8.8"},
 {"CF-Pseudo-IPv4":"240.0.0.1","CF-Connecting-IP":"8.8.8.8"},
 {"CF-Connecting-IP":"127.0.0.1"},
 {"CF-Connecting-IP":"8.8.8.8, 1.1.1.1"},
 {"CF-Connecting-IP":"008.8.8.8"},
 {"X-Montara-Admission-IPv4":"8.8.8.8"}
]) assert.equal((await request("/api/companion/admission",{headers})).status,403);
assert.equal((await request("/api/companion/invite",{context:{}})).status,403);
assert.equal((await request("/api/companion/invite",{context:{access:{aud:"other"}}})).status,403);
assert.equal((await request("/api/companion/invite",{headers:{origin:"https://other.invalid"}})).status,403);
assert.equal((await request("/api/companion/invite",{urlOrigin:"https://other.invalid"})).status,403);
for(const p of ["create-job","create-mix-job","revoke","claim","save-frame-recipe"])
 assert.equal((await request("/api/companion/"+p)).status,404);
assert.equal((await request("/api/projects")).status,404);
assert.equal(forwarded.length,count);
console.log("EDGE_BROWSER_INTEGRATED_MODEL=PASS ASSETS FIVE_ROUTES NO_AV AUTH N1_TRANSPORT STRIP_NEGATIVES");
console.log("MOCK_PROVIDER MOCK_CORE NO_RUNTIME_EXCLUSIVITY NO_DEPLOY NO_WAN");
