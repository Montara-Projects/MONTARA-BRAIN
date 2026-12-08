"""Independent synthetic HMAC06 schema test, no Windows state or credential access."""
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
spec=importlib.util.spec_from_file_location("reader",Path(__file__).with_name("H43-LOCAL06-RO.py"))
reader=importlib.util.module_from_spec(spec);spec.loader.exec_module(reader)
key=bytes(range(32))
identity={"owner":"o","project":"p","device":"d","fingerprint":"f"*64,"expires_at":123}
originals=[{"representation_id":str(i),"location_id":str(i+1),"revision":1,"sha256":str(i)*64,
            "size_bytes":10+i,"kind":"video" if i<2 else "audio"} for i in range(4)]
evidence={"scope":{**{k:identity[k] for k in ("owner","project","device")},"environment":"x","origin":"x"},
          "fingerprint":identity["fingerprint"],"expires_at":123,
          "receipt":{"binding":{"sha256":"a"*64},"generation":1},"manifest":{"master":{"size_bytes":1}},
          "originals":list(reversed(originals))}
token=reader.private_token(evidence,key)
def independent(v):
    encoded=json.dumps(v,allow_nan=False,separators=(",",":"),sort_keys=True).encode("utf-8")
    return hmac.new(key,encoded,hashlib.sha256).hexdigest()
assert token=={"key":key.hex(),"identity":independent(identity),"receipt":independent(evidence["receipt"]),
               "manifest":independent(evidence["manifest"]),"originals":independent(originals),"recipe":None}
assert reader.private_token({**evidence,"expires_at":124},key)["identity"]!=token["identity"]
assert reader.private_token({**evidence,"originals":originals[:-1]},key)["originals"]!=token["originals"]
try:reader.private_token(evidence,b"x")
except reader.Stop:pass
else:raise AssertionError("wrong key size admitted")
print("H43_LOCAL06_TOKEN=PASS EXACT_SCHEMA SORTED_ORIGINALS EXPIRY_CORRELATED RECIPE_NULL KEY_SIZE_NEGATIVE")
