"""D1 new diagnostic cases only, exact old wheel; all state disposable."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

from montara_core.bootstrap.config import load_config
from montara_core.bootstrap.core import build_core

gate=Path(__file__).with_name("check-state.py")
def check(cfg,expected=None):
    r=subprocess.run([sys.executable,"-B",str(gate),str(cfg)],capture_output=True,text=True,timeout=20)
    if expected:
        assert r.returncode==1 and not r.stdout and r.stderr.strip()=="STATE_GATE_FAIL="+expected,expected
    else:
        assert r.returncode==0 and not r.stderr
        d=json.loads(r.stdout); assert set(d)=={"digest","committed_receipts"} and len(d["digest"])==64

with tempfile.TemporaryDirectory() as t:
    p=Path(t).resolve()
    for n in ("db","originals","attempts","artifacts","renderer","engine"): (p/n).mkdir()
    cfg=p/"config.toml"; db=p/"db/core.sqlite"
    cfg.write_text("[invalid")
    check(cfg,"CONFIG_READ")
    secret=p/"secret"; secret.write_text("synthetic")
    sections={"http":{"port":0},"storage":{"sqlite_path":str(db),"media_root":str(p/"originals"),"workspace_root":str(p/"attempts"),"artifact_root":str(p/"artifacts")},
      "oidc":{"issuer":"https://synthetic.invalid","authorization_endpoint":"https://synthetic.invalid/auth","token_endpoint":"https://synthetic.invalid/token","jwks_uri":"https://synthetic.invalid/jwks","client_id":"synthetic","client_secret_file":str(secret),"public_origin":"https://synthetic.invalid"},
      "pilot":{"allowed_subjects":["a","b","c","d"],"renderer_root":str(p/"renderer"),"engine_root":str(p/"engine")}}
    cfg.write_text("\n".join("["+k+"]\n"+"\n".join(n+" = "+json.dumps(v) for n,v in a.items())+"\n" for k,a in sections.items()))
    check(cfg,"DB_READ_ONLY")
    with sqlite3.connect(db) as c: c.execute("PRAGMA user_version=4")
    check(cfg,"DB_SCHEMA")
    with sqlite3.connect(db) as c: c.execute("PRAGMA user_version=5")
    check(cfg,"QUEUE_CHECK")
    with sqlite3.connect(db) as c:
        for n in ("jobs","tasks","attempts"): c.execute("CREATE TABLE "+n+"(state TEXT)")
        c.execute("INSERT INTO jobs VALUES ('queued')")
    check(cfg,"QUEUE_NOT_DRAINED")
    with sqlite3.connect(db) as c: c.execute("DELETE FROM jobs")
    check(cfg,"RECEIPT_INDEX")
    db.unlink()
    build_core(load_config(cfg))
    check(cfg)
print("D1_SEVEN_PHASE_CASES_OLD_CORE=PASS RENDERS=0")
