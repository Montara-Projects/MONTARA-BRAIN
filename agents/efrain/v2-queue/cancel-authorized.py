"""Cancel ONLY the unique authorized historical pilot trial. Operator under existing lock.
No SQL mutations: all persistent changes go through JobService.cancel.
No identity, path, raw exception or digest is emitted.
"""
import contextlib
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

from montara_core.adapters.sqlite_media import SQLiteMediaStore
from montara_core.bootstrap.config import load_config
from montara_core.bootstrap.core import build_core
from montara_core.domain.jobs import JobState
from montara_core.domain.pilot import validate_pilot_snapshot

# Exact approved historical synthetic fixture metadata, by locator and kind.
FIXTURE={
    "camera-a.mp4":("video","f290175c1fb7f2587baf6e535b0f6adde0ad78b2d31ec250ae027a0590abfbc7",63410),
    "camera-b.mp4":("video","2817a6ab4b4833f40a5eb9534a90c2c173d3affe408045594f54daa09d87674d",63194),
    "master.wav":("audio","8ae3abdb2fef54830f15e0177af8daa92cfb8481564fc9822a9acee950eaf33e",576078),
}
phase="CONFIG"
def require(ok):
    if not ok: raise RuntimeError("refused")

def rows(db,sql,args=()):
    return db.execute(sql,args).fetchall()

def state(db):
    # Complete logical inventory, kept in process only; no SQL write, no dump.
    schema=rows(db,"SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name")
    tables={}
    for typ,name,_,_ in schema:
        if typ!="table": continue
        require(name.isascii() and name.replace("_","").isalnum())
        columns=tuple(r[1] for r in rows(db,'PRAGMA table_info("'+name+'")'))
        data=rows(db,'SELECT * FROM "'+name+'" LIMIT 10001')
        require(len(data)<=10000)
        tables[name]=(columns,sorted(data,key=repr))
    return schema,tables

@contextlib.contextmanager
def read_only(cfg):
    p=cfg.sqlite_path
    require(p.is_file() and p.resolve()==p)
    with contextlib.closing(sqlite3.connect(p.as_uri()+"?mode=ro",uri=True,timeout=5)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        require(rows(db,"PRAGMA user_version")==[(5,)])
        require(rows(db,"PRAGMA quick_check")==[("ok",)] and not rows(db,"PRAGMA foreign_key_check"))
        yield db

def inspect(cfg):
    global phase
    phase="EXACT_QUEUE"
    require(cfg.pilot is not None and len(set(cfg.pilot.allowed_subjects))==4)
    with read_only(cfg) as db:
        require(rows(db,"SELECT state,count(*) FROM jobs GROUP BY state ORDER BY state")==[("queued",1),("succeeded",1)])
        require(rows(db,"SELECT state,count(*) FROM tasks GROUP BY state ORDER BY state")==[("queued",1),("succeeded",1)])
        require(rows(db,"SELECT state,count(*) FROM attempts GROUP BY state")==[("succeeded",1)])
        require(rows(db,"SELECT committed,count(*) FROM artifact_publications GROUP BY committed")==[(1,1)])
        q=rows(db,"""SELECT j.id,j.project_id,p.owner_id,j.generation,t.id,t.recipe_id
            FROM jobs j JOIN projects p ON p.id=j.project_id JOIN tasks t ON t.job_id=j.id
            WHERE j.state='queued' AND t.state='queued' AND t.kind='export'""")
        require(len(q)==1)
        job,project,owner,gen,task,recipe=q[0]
        require(gen==0 and recipe is not None)
        require(not rows(db,"SELECT id FROM attempts WHERE job_id=? OR task_id=?",(job,task)))
        require(not rows(db,"SELECT attempt_id FROM artifact_publications WHERE job_id=?",(job,)))
        phase="OWNER_AND_SNAPSHOT"
        ident=rows(db,"SELECT issuer,subject FROM oidc_identities WHERE account_id=?",(owner,))
        require(len(ident)==1 and ident[0][0]==cfg.pilot.issuer and ident[0][1] in cfg.pilot.allowed_subjects)
        rr=rows(db,"SELECT * FROM recipe_revisions WHERE id=? AND project_id=?",(recipe,project))
        require(len(rr)==1)
        r=SQLiteMediaStore._recipe(rr[0])
        doc=SQLiteMediaStore._snapshot(db,task,r) # exact canonical stored vs reconstructed
        validate_pilot_snapshot(doc)
        locations=SQLiteMediaStore._validated_recipe_locations(db,r)
        inputs={i["representation_id"]:(i["sha256"],i["size_bytes"]) for i in doc["inputs"]}
        require(len(inputs)==len(doc["inputs"]) and len(locations)==len(inputs))
        require(set(i[0] for i in locations)==set(inputs))
        for rep,digest,size,locator in locations:
            require(locator in FIXTURE and FIXTURE[locator][1:]==(digest,size)==inputs[rep])
            require(FIXTURE[locator][0]==("audio" if rep==r.master_representation_id else "video"))
        require(any(l[3]=="master.wav" for l in locations) and any(l[3]!="master.wav" for l in locations))
        phase="COMPLETED_AUTHORITY"
        done=rows(db,"""SELECT j.id,p.owner_id,j.generation,t.id,a.id
             FROM jobs j JOIN projects p ON p.id=j.project_id JOIN tasks t ON t.job_id=j.id
             JOIN attempts a ON a.job_id=j.id AND a.task_id=t.id AND a.generation=j.generation
             JOIN artifact_publications x ON x.job_id=j.id AND x.attempt_id=a.id
             WHERE j.state='succeeded' AND t.state='succeeded' AND t.kind='export'
             AND a.state='succeeded' AND x.committed=1""")
        require(len(done)==1 and done[0][0]!=job)
        return (job,project,owner,gen,task,recipe),done[0],state(db)

def receipt(core,done):
    job,owner,gen,task,attempt=done
    j=core.jobs.get_job(owner,job)
    require(j.state==JobState.SUCCEEDED and (j.generation,j.task_id,j.attempt_id)==(gen,task,attempt))
    with core.publication.open_artifact(owner,job) as (r,f):
        require(hashlib.file_digest(f,"sha256").hexdigest()==r.sha256)
        return vars(r).copy()

def expected_after(before,job,task):
    schema,tables=before
    result=dict(tables)
    for name,key in (("jobs",job),("tasks",task)):
        columns,data=tables[name]; ids=columns.index("id"); st=columns.index("state")
        hits=[x for x in data if x[ids]==key]
        require(len(hits)==1 and hits[0][st]=="queued")
        changed=[]
        for row in data:
            if row[ids]==key:
                row=list(row); row[st]="cancelled"; row=tuple(row)
            changed.append(row)
        result[name]=(columns,sorted(changed,key=repr))
    return schema,result

def cancel(cfg):
    global phase
    target,done,before=inspect(cfg)
    job,project,owner,gen,task,recipe=target
    phase="CORE_REOPEN"
    core=build_core(cfg)
    require(inspect(cfg)==(target,done,before))
    phase="EXACT_DOMAIN_IDENTITY"
    j=core.jobs.get_job(owner,job)
    t=core.jobs.get_task(owner,job)
    require((j.id,j.project_id,j.generation,j.task_id,j.attempt_id,j.state)==(job,project,0,task,None,JobState.QUEUED))
    require((t.id,t.job_id,t.recipe_id,t.kind,t.state)==(task,job,recipe,"export",JobState.QUEUED))
    phase="RECEIPT_BEFORE"
    prior=receipt(core,done)
    require(inspect(cfg)==(target,done,before))
    expected=expected_after(before,job,task)
    # Existing service is the ONLY mutation. The surrounding operator holds
    # the shared worker/maintenance fence and has proved closed admission.
    phase="DOMAIN_CANCEL"
    x=core.jobs.cancel(owner,job,0)
    require(x.id==job and x.state==JobState.CANCELLED and x.generation==0 and x.attempt_id is None)
    phase="VERIFY_TERMINAL_AND_ALL_ROWS"
    with read_only(cfg) as db:
        require(state(db)==expected)
        require(not rows(db,"SELECT id FROM jobs WHERE state IN ('queued','running')"))
        require(not rows(db,"SELECT id FROM tasks WHERE state IN ('queued','running')"))
        require(not rows(db,"SELECT id FROM attempts WHERE state='running'"))
    require(core.jobs.get_task(owner,job).state==JobState.CANCELLED)
    phase="RECEIPT_AFTER"
    require(receipt(core,done)==prior)
    with read_only(cfg) as db: require(state(db)==expected)
    print("AUTHORIZED_SINGLE_FIXTURE_DOMAIN_CANCEL=PASS",flush=True)
    print("ONLY_JOB_AND_TASK_STATE_CHANGED_QUEUE_DRAINED=PASS",flush=True)
    print("COMPLETED_RECEIPT_AND_BYTES_PRESERVED=PASS",flush=True)

if __name__=="__main__":
    try:
        require(len(sys.argv)==1)
        cancel(load_config(Path("/etc/montara-pilot/core.toml")))
    except Exception:
        print("QUEUE_RESOLUTION_REFUSED_PHASE="+phase,flush=True)
        print("EDGE_INERT_REVIEW_NO_RETRY",flush=True)
        sys.exit(1)
