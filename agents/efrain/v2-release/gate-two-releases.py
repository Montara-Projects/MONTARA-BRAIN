"""N2, N5: two different installed wheels, same isolated state, no Engine."""
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys

from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.bootstrap.worker import _run
from montara_core.domain.execution import EngineCandidate, ENGINE_VERSION, ENGINE_REVISION, Shot, stage_semantics, snapshot_digest, spec_document
from montara_core.domain.jobs import JobState, JobNotFound
from montara_core.domain.pilot import PilotSettings

def cfg(root):
    return Config(sqlite_path=root/"db/core.sqlite",media_root=root/"originals",
                  workspace_root=root/"attempts",artifact_root=root/"artifacts",
                  pilot=PilotSettings("https://synthetic.invalid",("owner","other"),root.parent/"renderer",root.parent/"engine"))

def drain_gate(path):
    with contextlib.closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as db:
        assert db.execute("PRAGMA user_version").fetchone()==(5,)
        return all(db.execute(q).fetchone()==(0,) for q in (
            "SELECT count(*) FROM jobs WHERE state IN ('queued','running')",
            "SELECT count(*) FROM tasks WHERE state IN ('queued','running')",
            "SELECT count(*) FROM attempts WHERE state='running'"))

class BytesAdapter:
    def __init__(self): self.calls=0
    def execute(self,spec):
        self.calls+=1
        assert snapshot_digest(spec_document(spec))==spec.snapshot_sha256
        d=spec.workspace/"engine"; d.mkdir(mode=0o700)
        p=d/"candidate.mp4"; p.write_bytes(("synthetic N2 receipt "+spec.job_id).encode())
        c=EngineCandidate(p,hashlib.sha256(p.read_bytes()).hexdigest(),p.stat().st_size,ENGINE_VERSION,ENGINE_REVISION)
        (d/"candidate-manifest.json").write_text(json.dumps({"schema":2,"job_id":spec.job_id,"task_id":spec.task_id,
             "attempt_id":spec.attempt_id,"generation":spec.generation,"recipe_revision_id":spec.recipe_revision_id,
             "snapshot_sha256":spec.snapshot_sha256,"candidate":{"sha256":c.sha256,"size_bytes":c.size_bytes,
             "engine_version":c.engine_version,"engine_revision":c.engine_revision},"stage_semantics":stage_semantics()}))
        return c

def receipt(core,owner,job,other):
    assert core.jobs.get_job(owner,job).state==JobState.SUCCEEDED
    with core.publication.open_artifact(owner,job) as (r,f):
        data=f.read()
        assert len(data)==r.size_bytes and hashlib.sha256(data).hexdigest()==r.sha256
        d={k:v for k,v in vars(r).items() if k!="path"}
    try: core.publication.get_artifact(other,job)
    except JobNotFound: pass
    else: raise AssertionError("foreign owner")
    return d

def cycle(core,config,adapter,wanted):
    out=io.StringIO()
    with contextlib.redirect_stdout(out): rc=_run(core,config,adapter)
    assert rc==0 and json.loads(out.getvalue())["worker"]==wanted
    return rc

def main(phase,root):
    config=cfg(root)
    if phase=="old-create":
        root.mkdir()
        for name in ("db","originals","attempts","artifacts"): (root/name).mkdir()
        core=build_core(config)
        owner=core.identity.resolve_identity("https://synthetic.invalid","owner")
        other=core.identity.resolve_identity("https://synthetic.invalid","other")
        project=core.projects.create_project(owner,"historical")
        folder=root/"originals"/project.id; folder.mkdir()
        (folder/"camera-a.mp4").write_bytes(b"camera synthetic")
        (folder/"master.wav").write_bytes(b"master synthetic")
        _,camera,_=core.media.register_original(owner,project.id,"video","camera-a.mp4")
        _,master,_=core.media.register_original(owner,project.id,"audio","master.wav")
        recipe=core.media.save_recipe(owner,project.id,None,master.id,(Shot(camera.id,0,1000),))
        first=core.jobs.create_job(owner,project.id,"old-one",recipe.id)
        a=BytesAdapter(); cycle(core,config,a,"published"); assert a.calls==1
        prior=receipt(core,owner,first.id,other)
        pending=core.jobs.create_job(owner,project.id,"old-pending",recipe.id)
        assert core.jobs.get_job(owner,pending.id).state==JobState.QUEUED
        assert not drain_gate(config.sqlite_path)
        # Refuse promotion; explicitly drain with old executable, no migration of queued work.
        print("N2_QUEUE_BLOCKS_PROMOTION=PASS")
        cycle(core,config,a,"published"); assert a.calls==2
        second=receipt(core,owner,pending.id,other)
        assert prior==receipt(core,owner,first.id,other)
        assert drain_gate(config.sqlite_path)
        state={"owner":owner,"other":other,"project":project.id,"recipe":recipe.id,"jobs":[first.id,pending.id],"receipts":[prior,second]}
        (root/"gate.json").write_text(json.dumps(state))
        print("N2_OLD_PROFILE_DRAINED=PASS")
    else:
        assert drain_gate(config.sqlite_path)
        s=json.loads((root/"gate.json").read_text())
        owner,other=s["owner"],s["other"]
        core=build_core(config)
        assert core.identity.resolve_identity("https://synthetic.invalid","owner")==owner
        assert core.identity.resolve_identity("https://synthetic.invalid","other")==other
        assert core.projects.get_project(owner,s["project"]).id==s["project"]
        for j,r in zip(s["jobs"],s["receipts"]): assert receipt(core,owner,j,other)==r
        if phase=="new-write":
            p=core.projects.create_project(owner,"new durable write")
            job=core.jobs.create_job(owner,s["project"],"new-export",s["recipe"])
            a=BytesAdapter(); cycle(core,config,a,"published"); assert a.calls==1
            s["new_project"]=p.id; s["jobs"].append(job.id); s["receipts"].append(receipt(core,owner,job.id,other))
            assert drain_gate(config.sqlite_path)
            before=[receipt(core,owner,j,other) for j in s["jobs"]]
            cycle(core,config,a,"idle"); assert a.calls==1
            assert before==[receipt(core,owner,j,other) for j in s["jobs"]]
            (root/"gate.json").write_text(json.dumps(s))
            print("N2_NEW_RELEASE_WRITE_AND_OLD_RECEIPTS=PASS")
            print("N5_IDLE_ZERO_NO_ADAPTER_NO_NEW_PUBLICATION=PASS")
        elif phase in ("old-return","new-reopen"):
            assert core.projects.get_project(owner,s["new_project"]).id==s["new_project"]
            assert drain_gate(config.sqlite_path)
            print(("N2_RETURN_WITH_NEW_WRITES" if phase=="old-return" else "N2_FORWARD_REOPEN")+"=PASS")
        else: raise AssertionError("unknown phase")
    print("RENDERS=0")

if __name__=="__main__":
    os.umask(0o077)
    p=argparse.ArgumentParser()
    p.add_argument("phase",choices=("old-create","new-write","old-return","new-reopen"))
    p.add_argument("root",type=Path)
    a=p.parse_args()
    import montara_core
    assert Path(montara_core.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    main(a.phase,a.root)
