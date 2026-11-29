"""One read-only report of the historical v5 queue. No Core reopen or writes."""
import collections
import contextlib
import json
import sqlite3
import sys
from pathlib import Path

# Historical approved synthetic fixture representations, not private media.
FIXTURE={
    "f290175c1fb7f2587baf6e535b0f6adde0ad78b2d31ec250ae027a0590abfbc7":63410,
    "2817a6ab4b4833f40a5eb9534a90c2c173d3affe408045594f54daa09d87674d":63194,
    "8ae3abdb2fef54830f15e0177af8daa92cfb8481564fc9822a9acee950eaf33e":576078,
}
MASTER="8ae3abdb2fef54830f15e0177af8daa92cfb8481564fc9822a9acee950eaf33e"
STATES=("queued","running","succeeded","failed","cancelled")
ATTEMPT_STATES=STATES[1:]+("interrupted",)
def require(ok):
    if not ok: raise ValueError("report refused")

def fixture_class(document):
    if document is None: return "no_snapshot"
    try:
        d=json.loads(document)
        inputs=d["inputs"]
        require(d["schema"]==1 and isinstance(inputs,list) and len(inputs)>0)
        require(all(isinstance(i,dict) and isinstance(i.get("sha256"),str) and type(i.get("size_bytes")) is int for i in inputs))
        if all(FIXTURE.get(i["sha256"])==i["size_bytes"] for i in inputs) and any(i["sha256"]==MASTER and i["representation_id"]==d["master_representation_id"] for i in inputs):
            return "known_fixture_metadata_only"
        return "other_or_unknown_media"
    except (ValueError,TypeError,KeyError): return "invalid_snapshot"

def report(cfg):
    require(cfg.pilot is not None and len(cfg.pilot.allowed_subjects)==4)
    path=cfg.sqlite_path
    require(path.is_file() and path.resolve()==path)
    with contextlib.closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=5)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        require(db.execute("PRAGMA user_version").fetchone()==(5,))
        counts={}
        for table,states in (("jobs",STATES),("tasks",STATES),("attempts",ATTEMPT_STATES)):
            d=dict(db.execute("SELECT state,count(*) FROM "+table+" GROUP BY state"))
            require(set(d)<=set(states))
            counts[table]={s:d.get(s,0) for s in states}
        checks={
            "foreign_key_violations":sum(1 for _ in db.execute("PRAGMA foreign_key_check")),
            "job_task_mismatch":db.execute("SELECT count(*) FROM jobs j LEFT JOIN tasks t ON t.job_id=j.id WHERE t.id IS NULL OR j.state<>t.state").fetchone()[0],
            "running_attempt_mismatch":db.execute("SELECT count(*) FROM attempts a LEFT JOIN jobs j ON j.id=a.job_id LEFT JOIN tasks t ON t.id=a.task_id WHERE a.state='running' AND (j.id IS NULL OR t.id IS NULL OR j.state<>'running' OR t.state<>'running' OR t.job_id<>a.job_id OR j.generation<>a.generation)").fetchone()[0],
            "running_job_without_current_attempt":db.execute("SELECT count(*) FROM jobs j WHERE j.state='running' AND NOT EXISTS(SELECT 1 FROM attempts a JOIN tasks t ON t.id=a.task_id WHERE a.job_id=j.id AND a.generation=j.generation AND a.state='running' AND t.job_id=j.id AND t.state='running')").fetchone()[0],
        }
        marks=",".join("?" for _ in cfg.pilot.allowed_subjects)
        rows=db.execute("""SELECT j.state,t.state,t.kind,j.generation,s.document,
            EXISTS(SELECT 1 FROM oidc_identities i WHERE i.account_id=p.owner_id AND i.issuer=? AND i.subject IN ("""+marks+""")),
            (SELECT count(*) FROM attempts a WHERE a.job_id=j.id AND a.state='running'),
            (SELECT count(*) FROM artifact_publications a WHERE a.job_id=j.id AND a.committed=0),
            (SELECT count(*) FROM artifact_publications a WHERE a.job_id=j.id AND a.committed=1)
            FROM jobs j LEFT JOIN tasks t ON t.job_id=j.id LEFT JOIN projects p ON p.id=j.project_id
            LEFT JOIN export_snapshots s ON s.task_id=t.id
            WHERE j.state IN ('queued','running') OR t.state IN ('queued','running')
            OR EXISTS(SELECT 1 FROM attempts a WHERE a.job_id=j.id AND a.state='running')
            ORDER BY j.rowid LIMIT 51""",(cfg.pilot.issuer,*cfg.pilot.allowed_subjects)).fetchall()
        require(len(rows)<=50)
        result=[]
        first=None
        running=counts["jobs"]["running"]>0
        for n,(js,ts,kind,gen,doc,admitted,active,intent,committed) in enumerate(rows,1):
            require(js in STATES and (ts is None or ts in STATES) and kind in (None,"export","synthetic"))
            eligible=js==ts=="queued" and kind=="export" and doc is not None and bool(admitted)
            if eligible and first is None and not running: first=n
            result.append({"ordinal":n,"job":js,"task":ts or "missing","kind":kind or "missing","generation":gen,
                "owner_admitted":bool(admitted),"snapshot":fixture_class(doc),"running_attempts":active,
                "publication_intents":intent,"committed_publications":committed,"eligible_by_claim_predicate":eligible})
        return {"schema":5,"counts":counts,"consistency":checks,"pending":result,
                "next_worker_ordinal_if_unchanged":first,"age":"not_stored_in_schema5","ordinals":"report_only_not_job_ids"}

if __name__=="__main__":
    try:
        from montara_core.bootstrap.config import load_config
        require(len(sys.argv)==1)
        print(json.dumps(report(load_config(Path("/etc/montara-pilot/core.toml"))),sort_keys=True))
    except Exception:
        print("QUEUE_REPORT_REFUSED",file=sys.stderr)
        sys.exit(1)
