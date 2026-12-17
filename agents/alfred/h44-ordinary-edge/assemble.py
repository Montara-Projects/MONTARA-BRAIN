"""Offline source assembly only; no upload, deployment or provider operations."""
import argparse, hashlib, json
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("assets", type=Path, help="directory experiments/owner_h4_3 from pinned Core")
p.add_argument("output", type=Path)
a=p.parse_args()
here=Path(__file__).resolve().parent
pins=json.loads((here/"asset-pins.json").read_text())
assets={}
for item in pins["assets"]:
    raw=(a.assets/item["file"]).read_bytes()
    blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
    if blob!=item["blob"]:
        raise SystemExit("STOP asset mismatch: "+item["file"])
    assets[item["route"]]=[item["type"],raw.decode("utf-8")]
template=(here/"ordinary-proxy.mjs").read_text()
marker="const ASSETS = Object.freeze({});"
if template.count(marker)!=1:
    raise SystemExit("STOP template marker")
bundle=template.replace(marker,"const ASSETS = Object.freeze("+json.dumps(assets,ensure_ascii=True,separators=(",",":"))+");")
a.output.write_bytes(bundle.encode("utf-8"))
print("SOURCE_ASSEMBLY_ONLY", hashlib.sha256(bundle.encode()).hexdigest())
