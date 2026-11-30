"""New queue report against exact historical Core; no AV or live database."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from montara_core.bootstrap.config import load_config
from montara_core.bootstrap.core import build_core
from montara_core.domain.execution import Shot

spec=importlib.util.spec_from_file_location("report",Path(__file__).with_name("queue-report.py"))
q=importlib.util.module_from_spec(spec); spec.loader.exec_module(q)
with tempfile.TemporaryDirectory() as t:
    p=Path(t).resolve()
    for n in ("db","originals","attempts","artifacts","renderer","engine"): (p/n).mkdir()
    cfgpath=p/"core.toml"; secret=p/"secret"; secret.write_text("synthetic")
    sections={"http":{"port":0},"storage":{"sqlite_path":str(p/"db/core.sqlite"),"media_root":str(p/"originals"),"workspace_root":str(p/"attempts"),"artifact_root":str(p/"artifacts")},
      "oidc":{"issuer":"https://synthetic.invalid","authorization_endpoint":"https://synthetic.invalid/auth","token_endpoint":"https://synthetic.invalid/token","jwks_uri":"https://synthetic.invalid/jwks","client_id":"synthetic","client_secret_file":str(secret),"public_origin":"https://synthetic.invalid"},
      "pilot":{"allowed_subjects":["a","b","c","d"],"renderer_root":str(p/"renderer"),"engine_root":str(p/"engine")}}
    cfgpath.write_text("\n".join("["+k+"]\n"+"\n".join(n+" = "+json.dumps(v) for n,v in a.items())+"\n" for k,a in sections.items()))
    cfg=load_config(cfgpath); core=build_core(cfg)
    owner=core.identity.resolve_identity("https://synthetic.invalid","a")
    project=core.projects.create_project(owner,"private-project-test")
    hidden=[owner,project.id,"private-project-test","private-request-test","https://synthetic.invalid",str(p)]
    def read():
        before=hashlib.sha256(cfg.sqlite_path.read_bytes()).hexdigest()
        r=q.report(cfg)
        assert hashlib.sha256(cfg.sqlite_path.read_bytes()).hexdigest()==before
        raw=json.dumps(r)
        assert all(x not in raw for x in hidden)
        assert not any(r["consistency"].values())
        return r
    assert read()["pending"]==[]
    synthetic=core.jobs.create_job(owner,project.id,"private-request-test")
    hidden.append(synthetic.id)
    r=read(); assert r["counts"]["jobs"]["queued"]==1 and r["pending"][0]["kind"]=="synthetic" and r["next_worker_ordinal_if_unchanged"] is None
    ref=core.jobs.claim(synthetic_only=True); assert ref.job_id==synthetic.id
    hidden.append(ref.id)
    r=read(); assert r["counts"]["attempts"]["running"]==1 and r["pending"][0]["running_attempts"]==1
    core.jobs.recover(ref)
    assert read()["counts"]["attempts"]["interrupted"]==1
    folder=p/"originals"/project.id; folder.mkdir()
    (folder/"camera-a.mp4").write_bytes(b"synthetic-camera")
    (folder/"master.wav").write_bytes(b"synthetic-master")
    _,c,_=core.media.register_original(owner,project.id,"video","camera-a.mp4")
    _,m,_=core.media.register_original(owner,project.id,"audio","master.wav")
    recipe=core.media.save_recipe(owner,project.id,None,m.id,(Shot(c.id,0,1000),))
    job=core.jobs.create_job(owner,project.id,"export-test",recipe.id)
    hidden.append(job.id)
    r=read(); assert r["next_worker_ordinal_if_unchanged"]==1 and r["pending"][0]["eligible_by_claim_predicate"] and r["pending"][0]["snapshot"]=="other_or_unknown_media"
    core.jobs.cancel(owner,job.id,job.generation)
    assert read()["pending"]==[]
    fixture={"schema":1,"master_representation_id":"m","inputs":[{"representation_id":"m","sha256":q.MASTER,"size_bytes":q.FIXTURE[q.MASTER]}]}
    assert q.fixture_class(json.dumps(fixture))=="known_fixture_metadata_only"
    assert q.fixture_class("bad")=="invalid_snapshot"
print("QUEUE_REPORT_REAL_SCHEMA5_READ_ONLY_AND_DOMAIN_CASES=PASS")
print("NO_PRIVATE_IDS_NO_ENGINE_NO_LIVE_WRITES=PASS")
