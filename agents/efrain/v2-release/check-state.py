"""Trusted operator's private gate. Run as service UID; stdout digest/count only.
Never emit identities, receipt paths or SQLite rows. No worker or media writes."""
import contextlib
import hashlib
import json
import sqlite3
import sys
from pathlib import Path
from montara_core.bootstrap.config import load_config
from montara_core.bootstrap.core import build_core

def main(path):
    cfg=load_config(path)
    assert cfg.pilot is not None and len(cfg.pilot.allowed_subjects)==4
    with contextlib.closing(sqlite3.connect(cfg.sqlite_path.as_uri()+"?mode=ro",uri=True)) as db:
        assert db.execute("PRAGMA user_version").fetchone()==(5,)
        for query in ("SELECT count(*) FROM jobs WHERE state IN ('queued','running')",
                      "SELECT count(*) FROM tasks WHERE state IN ('queued','running')",
                      "SELECT count(*) FROM attempts WHERE state='running'"):
            assert db.execute(query).fetchone()==(0,), "QUEUE_NOT_DRAINED"
        assert db.execute("PRAGMA quick_check").fetchall()==[("ok",)]
        assert db.execute("PRAGMA foreign_key_check").fetchone() is None
        rows=db.execute("SELECT j.id,p.owner_id FROM artifact_publications a JOIN jobs j ON a.job_id=j.id JOIN projects p ON j.project_id=p.id WHERE a.committed=1 ORDER BY j.id").fetchall()
        digest=hashlib.sha256()
        for line in db.iterdump():
            digest.update(line.encode()); digest.update(b"\n")
    core=build_core(cfg)
    bank=getattr(cfg.pilot,"fixture_bank_root",None)
    if bank is not None:
        from montara_core.adapters.local_fixture import LocalFixtureBank
        assert len(LocalFixtureBank(bank,cfg.media_root)._bank())==3
    for job,owner in rows:
        with core.publication.open_artifact(owner,job) as (receipt,stream):
            assert hashlib.file_digest(stream,"sha256").hexdigest()==receipt.sha256
            data={k:v for k,v in vars(receipt).items() if k!="path"}
            digest.update(json.dumps(data,sort_keys=True).encode())
    print(json.dumps({"digest":digest.hexdigest(),"committed_receipts":len(rows)},sort_keys=True))

if __name__=="__main__":
    try: main(Path(sys.argv[1]))
    except Exception:
        print("STATE_GATE_REFUSED",file=sys.stderr)
        sys.exit(1)
