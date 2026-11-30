"""New cancellation gate only, exact historical Core and isolated byte adapter.
The fixture hash/size allowlist is replaced ONLY in this test by synthetic byte
fixtures; production script/pins are checked separately. No renderer or live DB.
"""
import dataclasses
import hashlib
import importlib.util
import io
import contextlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from montara_core.bootstrap.core import build_core
from montara_core.domain.execution import Shot
from montara_core.domain.jobs import JobState

def load(name,file):
    s=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    m=importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
c=load("cancel","cancel-authorized.py")
g=load("prior","gate-two-releases.py")

class Gate(unittest.TestCase):
    def scenario(self,case):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()/"state"; root.mkdir()
            for n in ("db","originals","attempts","artifacts"): (root/n).mkdir()
            config=g.cfg(root)
            config=dataclasses.replace(config,pilot=dataclasses.replace(config.pilot,allowed_subjects=("owner","other","third","fourth")))
            core=build_core(config)
            owner=core.identity.resolve_identity("https://synthetic.invalid","owner")
            other=core.identity.resolve_identity("https://synthetic.invalid","other")
            project=core.projects.create_project(owner,"synthetic")
            folder=root/"originals"/project.id; folder.mkdir()
            data={"camera-a.mp4":("video",b"camera bytes"),"master.wav":("audio",b"master bytes")}
            fixtures={}
            for n,(kind,raw) in data.items():
                (folder/n).write_bytes(raw)
                fixtures[n]=(kind,hashlib.sha256(raw).hexdigest(),len(raw))
            _,cam,_=core.media.register_original(owner,project.id,"video","camera-a.mp4")
            _,master,_=core.media.register_original(owner,project.id,"audio","master.wav")
            recipe=core.media.save_recipe(owner,project.id,None,master.id,(Shot(cam.id,0,1000),))
            done=core.jobs.create_job(owner,project.id,"completed",recipe.id)
            adapter=g.BytesAdapter()
            g.cycle(core,config,adapter,"published")
            prior=g.receipt(core,owner,done.id,other)
            pending=core.jobs.create_job(owner,project.id,"pending",recipe.id)
            if case=="extra":
                p=core.projects.create_project(other,"extra")
                core.jobs.create_job(other,p.id,"another")
            if case=="running": core.jobs.claim_export()
            if case=="unadmitted":
                config=dataclasses.replace(config,pilot=dataclasses.replace(config.pilot,allowed_subjects=("other","third","fourth","fifth")))
            if case=="receipt_corrupt":
                path=core.publication.get_artifact(owner,done.id).path
                path.write_bytes(b"corrupt")
            before=config.sqlite_path.read_bytes()
            out=io.StringIO()
            with patch.object(c,"FIXTURE",fixtures if case!="unknown" else c.FIXTURE):
                if case=="ok":
                    with contextlib.redirect_stdout(out): c.cancel(config)
                    self.assertEqual(out.getvalue().splitlines(),["AUTHORIZED_SINGLE_FIXTURE_DOMAIN_CANCEL=PASS","ONLY_JOB_AND_TASK_STATE_CHANGED_QUEUE_DRAINED=PASS","COMPLETED_RECEIPT_AND_BYTES_PRESERVED=PASS"])
                    self.assertEqual(core.jobs.get_job(owner,pending.id).state,JobState.CANCELLED)
                    self.assertEqual(core.jobs.get_task(owner,pending.id).state,JobState.CANCELLED)
                    self.assertEqual(g.receipt(core,owner,done.id,other),prior)
                    self.assertTrue(g.drain_gate(config.sqlite_path))
                    # Re-entry refuses rather than cancelling or replaying blindly.
                    after=config.sqlite_path.read_bytes()
                    with self.assertRaises(Exception): c.cancel(config)
                    self.assertEqual(config.sqlite_path.read_bytes(),after)
                else:
                    with self.assertRaises(Exception): c.cancel(config)
                    self.assertEqual(config.sqlite_path.read_bytes(),before)
            self.assertEqual(adapter.calls,1)
    def test_exact(self): self.scenario("ok")
    def test_unknown_fixture(self): self.scenario("unknown")
    def test_additional_job(self): self.scenario("extra")
    def test_running(self): self.scenario("running")
    def test_unadmitted_owner(self): self.scenario("unadmitted")
    def test_receipt_corruption(self): self.scenario("receipt_corrupt")

if __name__=="__main__":
    unittest.main(verbosity=2)
