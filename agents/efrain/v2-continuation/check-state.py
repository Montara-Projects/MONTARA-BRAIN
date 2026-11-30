"""Same approved state gate, with bounded non-sensitive phase codes."""
import contextlib
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

phase="IMPORT_CORE"
try:
    from montara_core.bootstrap.config import load_config
    from montara_core.bootstrap.core import build_core
except Exception:
    print("STATE_GATE_FAIL=IMPORT_CORE",file=sys.stderr)
    sys.exit(1)

def require(ok):
    if not ok: raise RuntimeError("gate")

def main(path):
    global phase
    phase="CONFIG_READ"
    cfg=load_config(path)
    phase="ADMISSION_PROFILE"
    require(cfg.pilot is not None and len(cfg.pilot.allowed_subjects)==4)
    phase="DB_READ_ONLY"
    require(cfg.sqlite_path.is_file())
    with contextlib.closing(sqlite3.connect(cfg.sqlite_path.as_uri()+"?mode=ro",uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        phase="DB_SCHEMA"
        require(db.execute("PRAGMA user_version").fetchone()==(5,))
        phase="QUEUE_CHECK"
        counts=[db.execute(q).fetchone()[0] for q in (
            "SELECT count(*) FROM jobs WHERE state IN ('queued','running')",
            "SELECT count(*) FROM tasks WHERE state IN ('queued','running')",
            "SELECT count(*) FROM attempts WHERE state='running'")]
        phase="QUEUE_NOT_DRAINED"
        require(counts==[0,0,0])
        phase="DB_INTEGRITY"
        require(db.execute("PRAGMA quick_check").fetchall()==[("ok",)])
        phase="DB_FOREIGN_KEYS"
        require(db.execute("PRAGMA foreign_key_check").fetchone() is None)
        phase="RECEIPT_INDEX"
        rows=db.execute("SELECT j.id,p.owner_id FROM artifact_publications a JOIN jobs j ON a.job_id=j.id JOIN projects p ON j.project_id=p.id WHERE a.committed=1 ORDER BY j.id").fetchall()
        phase="DB_DIGEST"
        digest=hashlib.sha256()
        for line in db.iterdump():
            digest.update(line.encode()); digest.update(b"\n")
    # Same approved Core reopen, only after schema/queue/integrity pass.
    # Not a repair or migration; uses normal Core v5 initialization.
    phase="CORE_REOPEN"
    core=build_core(cfg)
    bank=getattr(cfg.pilot,"fixture_bank_root",None)
    if bank is not None:
        phase="FIXTURE_BANK"
        from montara_core.adapters.local_fixture import LocalFixtureBank
        require(len(LocalFixtureBank(bank,cfg.media_root)._bank())==3)
    for job,owner in rows:
        phase="RECEIPT_OPEN"
        with core.publication.open_artifact(owner,job) as (receipt,stream):
            phase="RECEIPT_BYTES"
            require(hashlib.file_digest(stream,"sha256").hexdigest()==receipt.sha256)
            phase="RECEIPT_DIGEST"
            data={k:v for k,v in vars(receipt).items() if k!="path"}
            digest.update(json.dumps(data,sort_keys=True).encode())
    print(json.dumps({"digest":digest.hexdigest(),"committed_receipts":len(rows)},sort_keys=True))

if __name__=="__main__":
    try: main(Path(sys.argv[1]))
    except Exception:
        print("STATE_GATE_FAIL="+phase,file=sys.stderr)
        sys.exit(1)
