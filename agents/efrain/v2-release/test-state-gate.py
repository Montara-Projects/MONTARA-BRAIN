"""Test new live-state read gate on synthetic Core, no live paths or bank."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile

D=Path(__file__).resolve().parent
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
n2=load("n2",D/"gate-two-releases.py")
gate=load("gate",D/"check-state.py")
from montara_core.bootstrap.config import load_config
from montara_core.bootstrap.core import build_core
from montara_core.domain.execution import Shot

with tempfile.TemporaryDirectory() as t:
    root=Path(t).resolve()
    os.umask(0o077)
    for n in ("db","originals","attempts","artifacts","renderer","engine"): (root/n).mkdir()
    cfg=root/"test.toml"
    secret=root/"synthetic-secret"; secret.write_text("not-a-real-secret")
    sections={"http":{"port":0},"storage":{"sqlite_path":str(root/"db/core.sqlite"),"media_root":str(root/"originals"),"workspace_root":str(root/"attempts"),"artifact_root":str(root/"artifacts")},
      "oidc":{"issuer":"https://synthetic.invalid","authorization_endpoint":"https://synthetic.invalid/auth","token_endpoint":"https://synthetic.invalid/token","jwks_uri":"https://synthetic.invalid/jwks","client_id":"synthetic","client_secret_file":str(secret),"public_origin":"https://synthetic.invalid"},
      "pilot":{"allowed_subjects":["a","b","c","d"],"renderer_root":str(root/"renderer"),"engine_root":str(root/"engine")}}
    cfg.write_text("\n".join("["+k+"]\n"+"\n".join(n+" = "+json.dumps(v) for n,v in a.items())+"\n" for k,a in sections.items()))
    config=load_config(cfg); core=build_core(config)
    owner=core.identity.resolve_identity("https://synthetic.invalid","a")
    project=core.projects.create_project(owner,"state gate synthetic")
    folder=root/"originals"/project.id; folder.mkdir()
    (folder/"camera-a.mp4").write_bytes(b"camera"); (folder/"master.wav").write_bytes(b"audio")
    _,c,_=core.media.register_original(owner,project.id,"video","camera-a.mp4")
    _,m,_=core.media.register_original(owner,project.id,"audio","master.wav")
    recipe=core.media.save_recipe(owner,project.id,None,m.id,(Shot(c.id,0,1000),))
    j=core.jobs.create_job(owner,project.id,"one",recipe.id)
    a=n2.BytesAdapter(); n2.cycle(core,config,a,"published")
    def check():
        buf=io.StringIO()
        with contextlib.redirect_stdout(buf): gate.main(cfg)
        return json.loads(buf.getvalue())
    first=check(); assert first["committed_receipts"]==1 and first==check()
    f=core.publication.get_artifact(owner,j.id).path
    data=f.read_bytes(); f.write_bytes(b"x"*len(data))
    try: check()
    except Exception: pass
    else: raise AssertionError("corrupted receipt bytes accepted")
    f.write_bytes(data); assert first==check()
    core.jobs.create_job(owner,project.id,"pending",recipe.id)
    try: check()
    except AssertionError as e: assert str(e)=="QUEUE_NOT_DRAINED"
    else: raise AssertionError("queued job accepted")
    print("STATE_GATE_RECEIPT_DIGEST_AND_QUEUE_NEGATIVES=PASS RENDERS=0")
