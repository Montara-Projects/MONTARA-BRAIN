// Focused offline contract evidence. No network or provider runtime.
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {pathToFileURL} from "node:url";
import {resolve} from "node:path";
const [{default:worker},pins]=await Promise.all([
  import(pathToFileURL(resolve(process.argv[2])).href),
  readFile(new URL("./asset-pins.json",import.meta.url),"utf8").then(JSON.parse)
]);
const origin="https://montara.invalid", ctx={access:{aud:"test"}};
let forwarded=[];
const env={PUBLIC_ORIGIN:origin,ACCESS_AUD:"test",CORE:{fetch:async r=>{
  forwarded.push({url:r.url,headers:r.headers,method:r.method,body:await r.text()});
  return new Response("mock",{headers:{"X-Montara-Session-Context":"fixture"}});
}}};
const id="00000000-0000-4000-8000-000000000001";
const req=(path,method="GET",extra={},body="{}")=>new Request(origin+path,{
  method,headers:{...(method==="POST"?{"origin":origin,"content-type":"application/json","content-length":Buffer.byteLength(body)}:{}),...extra},...(method==="POST"?{body}:{})
});
const call=(...args)=>worker.fetch(req(...args),env,ctx);
assert.equal((await worker.fetch(req("/h42/"),env,{})).status,403);
let res=await call("/");
assert.equal(res.status,302); assert.equal(res.headers.get("location"),"/h42/");
for(const a of pins.assets){
  res=await call(a.route); assert.equal(res.status,200);
  assert.equal(await res.text(),await readFile(resolve(process.argv[3],a.file),"utf8"));
  assert.equal(res.headers.get("content-type"),a.type);
  assert.equal(res.headers.get("cache-control"),"private, no-store");
}
assert.equal(forwarded.length,0);
for(const p of ["/auth/login","/auth/callback?code=fixture","/health","/api/me","/api/projects","/api/projects/"+id+"/recipe","/api/recipes/"+id]){
  assert.equal((await call(p)).status,200);
}
for(const op of ["admission-context","get-mix-recipe","save-mix-recipe","create-mix-job","claim","assign","save-frame-recipe","create-job","revoke"]){
  assert.equal((await call("/api/companion/"+op,"POST",{"X-Montara-Admission-IPv4":"spoof","Cookie":"junk=1; __Host-montara-session=fixture"})).status,200);
  const x=forwarded.at(-1);assert.equal(x.headers.get("X-Montara-Admission-IPv4"),null);assert.equal(x.headers.get("cookie"),"__Host-montara-session=fixture");
}
assert.equal((await call("/api/companion/admission","POST",{"CF-Connecting-IP":"8.8.8.8","X-Montara-Admission-IPv4":"spoof"})).status,200);
assert.equal(forwarded.at(-1).headers.get("X-Montara-Admission-IPv4"),"8.8.8.8");
const n=forwarded.length;
for(const op of ["invite","invite-approve","renewal-status","upload"]){assert.equal((await call("/api/companion/"+op,"POST")).status,404);}
assert.equal((await call("/api/projects","POST")).status,404);
for(const p of ["/api/jobs/"+id+"/artifact","/api/projects/"+id+"/media","/api/recipes/not-a-uuid","/api/projects?x=1"]){assert.ok([400,404].includes((await call(p)).status));}
assert.equal((await call("/api/companion/admission","POST",{"CF-Connecting-IP":"8.8.8.8","CF-Worker":"fixture"})).status,403);
assert.equal((await call("/api/companion/admission","POST",{"CF-Connecting-IP":"8.8.8.8","CF-Connecting-IPv6":"::1"})).status,403);
assert.equal((await call("/api/companion/admission","POST",{"CF-Connecting-IP":"127.0.0.1"})).status,403);
assert.equal((await call("/api/companion/admission","POST")).status,403);
assert.equal((await call("/api/companion/claim","POST",{"origin":"https://other.invalid"})).status,403);
assert.equal((await call("/api/companion/claim","POST",{"content-length":"131073"})).status,413);
assert.equal(forwarded.length,n);
console.log("PASS ordinary assets exact, route contract, maintenance/media denied, ingress guards");
