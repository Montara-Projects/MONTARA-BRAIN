"""Actual Core candidate service chain/issuer gate; fresh disposable fixture."""
import os,subprocess,sys,tempfile
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes
assert os.geteuid()!=0 and sys.version_info[:3]==(3,12,12)
core=Path(sys.argv[1]).resolve();helper=Path(__file__).resolve().with_name("h44_epoch_material.py")
with tempfile.TemporaryDirectory(prefix="epoch-material-fixture-") as tmp:
    stage=Path(tmp)
    code='import sys,runpy; sys.path.insert(0,sys.argv.pop(1)); sys.argv=sys.argv[1:]; runpy.run_path(sys.argv[0],run_name="__main__")'
    cmd=[sys.executable,"-I","-B","-c",code,str(core/"src"),str(helper),str(core),str(stage),"h44-180d-v1"]
    r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=30)
    print(r.stdout,flush=True)
    assert r.returncode==0 and "H44_NEW_EPOCH_MATERIAL=PASS CORE_POLICY_EXACT" in r.stdout
    ca=x509.load_pem_x509_certificate((stage/"client-ca.pem").read_bytes());server=x509.load_pem_x509_certificate((stage/"server-ca.pem").read_bytes());leaf=x509.load_pem_x509_certificate((stage/"server-leaf.pem").read_bytes())
    assert len({c.fingerprint(hashes.SHA256()) for c in (ca,server,leaf)})==3
    assert (ca.not_valid_after_utc-ca.not_valid_before_utc).total_seconds()==(server.not_valid_after_utc-server.not_valid_before_utc).total_seconds()==180*86400+60
    assert (leaf.not_valid_after_utc-leaf.not_valid_before_utc).total_seconds()==30*86400+60
    # Exclusive stage: no second material generation can overwrite existing bytes.
    before={p.relative_to(stage).as_posix():p.read_bytes() for p in stage.rglob("*") if p.is_file()}
    assert subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=20).returncode!=0
    assert before=={p.relative_to(stage).as_posix():p.read_bytes() for p in stage.rglob("*") if p.is_file()}
print("H44_EPOCH_MATERIAL_DELTA=PASS EXACT_CORE_ISSUER SERVICE_CHAIN EXCLUSIVE_STAGE NO_HOST")
