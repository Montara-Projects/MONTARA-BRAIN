"""Reassemble the exact reviewed offline candidate, without overwriting it."""
from pathlib import Path
import hashlib,json
root=Path(__file__).resolve().parent
s=(root/"renewal-proxy.mjs").read_text()
assert hashlib.sha256(s.encode()).hexdigest()=="38b81f9cfce891e92fc192648abc89b42e46567a5525861b8c45b14bca78e61c"
assets={"/":["text/html; charset=utf-8",(root/"renewal.html").read_text()],"/renewal.js":["application/javascript; charset=utf-8",(root/"renewal.mjs").read_text()]}
old="const ASSETS = Object.freeze({});"
assert s.count(old)==1
s=s.replace(old,"const ASSETS = Object.freeze("+json.dumps(assets,ensure_ascii=True,separators=(",",":"))+");")
old='    if (url.pathname==="/" && request.method==="GET") return deny(503); // Browser maintenance adapter is not yet attached.\n'
assert s.count(old)==1
s=s.replace(old,"")
old='const GET = new Set(["/auth/login","/auth/callback","/health","/api/me","/api/projects"]);'
assert s.count(old)==1
s=s.replace(old,'const GET = new Set(["/auth/login","/auth/callback","/health","/api/me"]);')
assert s.encode()==(root/"renewal-edge.mjs").read_bytes()
print("RENEWAL_EDGE_REPRODUCIBLE=PASS",hashlib.sha256(s.encode()).hexdigest())
