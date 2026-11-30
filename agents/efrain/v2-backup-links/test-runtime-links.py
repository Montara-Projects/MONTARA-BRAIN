"""Real historical Core DB/receipt and adapter's actual runner-link creation.
No Engine execution: checkout validation and first staged-input check are
substituted solely to stop after the adapter creates the two references.
Scratch roots/UID substitute for root host metadata, never live host.
"""
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from montara_core.bootstrap.core import build_core
from montara_core.domain.execution import Shot,EngineCandidate,ENGINE_VERSION,ENGINE_REVISION,stage_semantics
from montara_core.adapters import zucker_engine as z

def load(name,file):
    s=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    m=importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
old=load("old","ops-backup-old.py")
new=load("next","ops-backup-next.py")
g=load("gate","gate-two-releases.py")

class StopBeforeAV(Exception): pass

def produce(core,cfg,owner,project,recipe,slot,key):
    job=core.jobs.create_job(owner,project,key,recipe)
    claim=core.jobs.claim_export(); assert claim.attempt.job_id==job.id
    spec=core.media.prepare_execution(claim.attempt)
    adapter=z.ZuckerEngineAdapter(slot/"renderer-src",slot/"engine-src")
    with patch.object(z,"_checked_checkout"),patch.object(z,"_verify_staged_input",side_effect=StopBeforeAV):
        try: adapter._render_checked(spec)
        except StopBeforeAV: pass
        else: raise AssertionError("did not stop before AV")
    root=spec.workspace/"engine"; runner=root/"runner"
    assert os.readlink(runner/"engine")==str(slot/"engine-src")
    assert os.readlink(runner/"brand")==str(slot/"renderer-src/web/brand")
    # Synthetic publication bytes with exact domain receipt, not audiovisual validation.
    p=root/"candidate.mp4"; p.write_bytes(("test-only-"+key).encode())
    c=EngineCandidate(p,hashlib.sha256(p.read_bytes()).hexdigest(),p.stat().st_size,ENGINE_VERSION,ENGINE_REVISION)
    (root/"candidate-manifest.json").write_text(json.dumps({"schema":2,"job_id":spec.job_id,"task_id":spec.task_id,
         "attempt_id":spec.attempt_id,"generation":spec.generation,"recipe_revision_id":spec.recipe_revision_id,
         "snapshot_sha256":spec.snapshot_sha256,"candidate":{"sha256":c.sha256,"size_bytes":c.size_bytes,
         "engine_version":c.engine_version,"engine_revision":c.engine_revision},"stage_semantics":stage_semantics()}))
    core.publication.publish(owner,claim.attempt,c)
    return job,runner

class Test(unittest.TestCase):
    def scenario(self,case):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve(); base=root/"base"
            slots=[base/"releases"/x for x in ("c7e11118d2d1","66dd2e627d47")]
            for slot in slots:
                (slot/"renderer-src/web/brand").mkdir(parents=True)
                (slot/"renderer-src/companion").mkdir()
                (slot/"engine-src").mkdir()
                for n in ("local_video.py","video_recipe.py"): (slot/"renderer-src/companion"/n).write_text("# scratch\n")
                (slot/"engine-src/external-marker").write_bytes(b"must-not-archive")
                (slot/"renderer-src/web/brand/external-marker").write_bytes(b"must-not-archive")
            state=root/"state"; state.mkdir()
            for n in ("db","originals","attempts","artifacts"): (state/n).mkdir()
            dest=root/"backups"; dest.mkdir(mode=0o700)
            cfg=g.cfg(state); core=build_core(cfg)
            owner=core.identity.resolve_identity("https://synthetic.invalid","owner")
            other=core.identity.resolve_identity("https://synthetic.invalid","other")
            proj=core.projects.create_project(owner,"project")
            folder=state/"originals"/proj.id; folder.mkdir()
            (folder/"camera-a.mp4").write_bytes(b"camera bytes")
            (folder/"master.wav").write_bytes(b"master bytes")
            _,cam,_=core.media.register_original(owner,proj.id,"video","camera-a.mp4")
            _,master,_=core.media.register_original(owner,proj.id,"audio","master.wav")
            recipe=core.media.save_recipe(owner,proj.id,None,master.id,(Shot(cam.id,0,1000),))
            done,runner=produce(core,cfg,owner,proj.id,recipe.id,slots[0],"old")
            prior=g.receipt(core,owner,done.id,other)
            if case=="future":
                done2,runner2=produce(core,cfg,owner,proj.id,recipe.id,slots[1],"new")
                second=g.receipt(core,owner,done2.id,other)
            if case=="strange": (runner/"unexpected").symlink_to(slots[0]/"engine-src")
            if case=="escape":
                (runner/"engine").unlink(); (runner/"engine").symlink_to(root)
            if case=="relative":
                (runner/"engine").unlink(); (runner/"engine").symlink_to("../../../../")
            if case=="mixed":
                (runner/"brand").unlink(); (runner/"brand").symlink_to(slots[1]/"renderer-src/web/brand")
            if case=="orphan":
                runner.parent.parent.rename(runner.parent.parent.with_name("11111111-1111-4111-8111-111111111111"))
            if case=="badmode": (folder/"master.wav").chmod(0o644)
            # Metadata adaptation: only scratch ancestry is modelled as root;
            # actual OS link UID, device, hardlink and source modes are tested.
            def root_dir(p,private=False):
                s=p.lstat()
                assert p.resolve()==p and stat.S_ISDIR(s.st_mode)
                if p.is_relative_to(root):
                    assert s.st_uid==os.getuid() and not s.st_mode&0o022
                    if private: assert stat.S_IMODE(s.st_mode)==0o700
            m=new if case=="future" else old
            with patch.object(m,"BASE",base),patch.object(m,"root_dir",root_dir):
                if case not in ("ok","future"):
                    with self.assertRaises(m.Refused): m.create_backup(state,dest,os.getuid(),slots[0])
                    self.assertEqual(list(dest.iterdir()),[])
                    return
                before,total=m.inventory(state,os.getuid())
                result=m.create_backup(state,dest,os.getuid(),slots[1] if case=="future" else slots[0])
                self.assertEqual(result["backup"],"VERIFIED_LOCAL")
                self.assertEqual(m.inventory(state,os.getuid()),(before,total))
                backup,=dest.iterdir(); manifest=json.loads((backup/"manifest.json").read_text())
                self.assertEqual(manifest["format"],2)
                links={k:v[2] for k,v in manifest["inventory"].items() if v[0]=="runtime_link"}
                self.assertEqual(len(links),4 if case=="future" else 2)
                self.assertEqual(manifest["inventory"],{k:list(v) for k,v in before.items()})
                # Confined restoration of ordinary members, then explicit
                # references only after matching the known verified inventory.
                restore=root/"restore"; restore.mkdir()
                with tarfile.open(backup/"state.tar","r") as ar:
                    self.assertEqual({x.name for x in ar},{k for k,v in before.items() if v[0]!="runtime_link"})
                    for x in ar:
                        self.assertTrue(x.isdir() or x.isfile())
                        p=restore/x.name
                        self.assertTrue(p.is_relative_to(restore) and p.resolve()==p)
                        if x.isdir(): p.mkdir(mode=0o700,exist_ok=True)
                        else:
                            with ar.extractfile(x) as f,p.open("xb") as out: shutil.copyfileobj(f,out)
                for name,target in links.items():
                    self.assertEqual(before[name],("runtime_link",0,target))
                    p=restore/name; self.assertTrue(p.parent.resolve()==p.parent and p.is_relative_to(restore))
                    p.symlink_to(target)
                self.assertEqual(m.inventory(restore,os.getuid()),(before,total))
                restored=build_core(g.cfg(restore))
                self.assertEqual(g.receipt(restored,owner,done.id,other),prior)
                if case=="future": self.assertEqual(g.receipt(restored,owner,done2.id,other),second)
    def test_historical(self): self.scenario("ok")
    def test_future_both_slots(self): self.scenario("future")
    def test_strange(self): self.scenario("strange")
    def test_escape(self): self.scenario("escape")
    def test_relative(self): self.scenario("relative")
    def test_mixed(self): self.scenario("mixed")
    def test_orphan(self): self.scenario("orphan")
    def test_regular_mode(self): self.scenario("badmode")

if __name__=="__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
