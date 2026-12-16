"""Offline assembly of the leaf7d-only maintenance source; no provider action."""
import hashlib,json,argparse
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("output",type=Path)
a=p.parse_args()
root=Path(__file__).resolve().parent
s=(root/"renewal-proxy.mjs").read_text()
assets={"/":["text/html; charset=utf-8",(root/"renewal.html").read_text()],"/renewal.js":["application/javascript; charset=utf-8",(root/"renewal.mjs").read_text()]}
old="const ASSETS = Object.freeze({});"
if s.count(old)!=1: raise SystemExit("STOP assembly marker")
s=s.replace(old,"const ASSETS = Object.freeze("+json.dumps(assets,ensure_ascii=True,separators=(",",":"))+");")
a.output.write_bytes(s.encode("utf-8"))
print("LEAF7D_MAINTENANCE_SOURCE_ONLY",hashlib.sha256(s.encode()).hexdigest())
