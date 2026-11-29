"""B3: actual Core schema5 and durable publication through a synthetic adapter.
Nonroot, entirely disposable. No Engine, no AV, no live restoration."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile
import tempfile
import unittest
from dataclasses import replace
from unittest.mock import patch

import ops
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core
from montara_core.domain.execution import EngineCandidate, ENGINE_VERSION, ENGINE_REVISION, Shot, stage_semantics, snapshot_digest, spec_document
from montara_core.domain.jobs import JobNotFound, JobState
from montara_core.domain.projects import ProjectNotFound

# Byte fixture (not playable MP4). Same contract as Core test_publication.py.
class ByteAdapter:
    def execute(self,spec):
        assert snapshot_digest(spec_document(spec))==spec.snapshot_sha256
        d=spec.workspace/"engine"; d.mkdir(mode=0o700)
        p=d/"candidate.mp4"; p.write_bytes(b"synthetic B3 publication, not video")
        c=EngineCandidate(p,hashlib.sha256(p.read_bytes()).hexdigest(),p.stat().st_size,ENGINE_VERSION,ENGINE_REVISION)
        manifest={"schema":2,"job_id":spec.job_id,"task_id":spec.task_id,
                  "attempt_id":spec.attempt_id,"generation":spec.generation,
                  "recipe_revision_id":spec.recipe_revision_id,"snapshot_sha256":spec.snapshot_sha256,
                  "candidate":{"sha256":c.sha256,"size_bytes":c.size_bytes,"engine_version":c.engine_version,"engine_revision":c.engine_revision},
                  "stage_semantics":stage_semantics()}
        (d/"candidate-manifest.json").write_text(json.dumps(manifest))
        return c

def config(root):
    return Config(sqlite_path=root/"db/core.sqlite",media_root=root/"originals",
                  workspace_root=root/"attempts",artifact_root=root/"artifacts")

def confined_extract(bundle,target):
    """Test-only recovery of verified archive into a fresh private directory.
    Explicit allowlist + digest + exclusive writes, never tar.extractall.
    No sudo/restore command is exposed on the server."""
    manifest=json.loads((bundle/"manifest.json").read_text())
    arc=bundle/"state.tar"
    assert manifest["format"]==1 and ops.sha(arc)==manifest["archive_sha256"]
    inventory=manifest["inventory"]
    assert len(inventory)==manifest["entries"]<=ops.MAX_FILES
    assert all(n in inventory and inventory[n][0]=="dir" for n in ("db","originals","attempts","artifacts"))
    total=0
    for rel,(kind,size,digest) in inventory.items():
        p=PurePosixPath(rel)
        assert p.as_posix()==rel and not p.is_absolute() and ".." not in p.parts and p.parts[0] in ("db","originals","attempts","artifacts")
        assert kind in ("dir","file") and type(size)==int and size>=0
        if len(p.parts)>1: assert inventory[p.parent.as_posix()][0]=="dir"
        if kind=="dir": assert size==0 and digest is None
        else: assert isinstance(digest,str) and len(digest)==64
        total+=size
    assert total==manifest["bytes"]<=ops.MAX_BYTES
    assert target.parent.resolve()==target.parent and not target.exists() and not target.is_symlink()
    target.mkdir(mode=0o700)
    seen=set()
    with tarfile.open(arc,"r") as t:
        for m in t:
            assert m.name in inventory and m.name not in seen
            kind,size,digest=inventory[m.name]
            p=target/m.name
            assert p.parent.resolve()==p.parent and p.parent.is_dir()
            if kind=="dir":
                assert m.isdir() and m.size==0
                p.mkdir(mode=0o700)
            else:
                assert m.isfile() and m.size==size
                with t.extractfile(m) as src, p.open("xb") as dst: shutil.copyfileobj(src,dst)
                assert p.stat().st_size==size and ops.sha(p)==digest
                p.chmod(0o600)
            seen.add(m.name)
    assert seen==set(inventory)
    assert ops.inventory(target,os.getuid())==(dict((k,tuple(v)) for k,v in inventory.items()),total)

class Recovery(unittest.TestCase):
    def test_real_core_backup_restore(self):
        prev=os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory() as t:
                base=Path(t).resolve()
                state=base/"source"; state.mkdir()
                for n in ("db","originals","attempts","artifacts"): (state/n).mkdir()
                backups=base/"backups"; backups.mkdir()
                core=build_core(config(state))
                owner=core.identity.resolve_identity("https://synthetic.invalid","owner")
                other=core.identity.resolve_identity("https://synthetic.invalid","other")
                project=core.projects.create_project(owner,"B3 recovery")
                folder=state/"originals"/project.id; folder.mkdir()
                (folder/"camera.mp4").write_bytes(b"camera synthetic")
                (folder/"master.wav").write_bytes(b"master synthetic")
                _,cam,_=core.media.register_original(owner,project.id,"video","camera.mp4")
                _,master,_=core.media.register_original(owner,project.id,"audio","master.wav")
                recipe=core.media.save_recipe(owner,project.id,None,master.id,(Shot(cam.id,0,1000),))
                job=core.jobs.create_job(owner,project.id,"export",recipe.id)
                ref=core.jobs.claim()
                receipt=core.publication.execute(owner,ref,ByteAdapter())
                self.assertEqual(core.jobs.get_job(owner,job.id).state,JobState.SUCCEEDED)
                data=receipt.path.read_bytes()
                before=ops.inventory(state,os.getuid())
                # Only adapt backup directory owner assertion for nonroot test.
                with patch.object(ops,"root_dir"),patch.object(ops.shutil,"disk_usage",return_value=type("D",(),{"free":10*ops.GIB})()):
                    result=ops.create_backup(state,backups,os.getuid(),ops.SLOT)
                self.assertEqual(result["backup"],"VERIFIED_LOCAL")
                self.assertEqual(ops.inventory(state,os.getuid()),before)
                bundle=next(backups.iterdir())
                backup_hash=ops.sha(bundle/"state.tar")
                target=base/"recovered"
                confined_extract(bundle,target)
                restored=build_core(config(target))
                self.assertEqual(restored.identity.resolve_identity("https://synthetic.invalid","owner"),owner)
                self.assertEqual(restored.identity.resolve_identity("https://synthetic.invalid","other"),other)
                self.assertEqual(restored.projects.get_project(owner,project.id),project)
                with self.assertRaises(ProjectNotFound): restored.projects.get_project(other,project.id)
                with self.assertRaises(JobNotFound): restored.publication.get_artifact(other,job.id)
                self.assertEqual(restored.jobs.get_job(owner,job.id).state,JobState.SUCCEEDED)
                with restored.publication.open_artifact(owner,job.id) as (r,stream):
                    self.assertEqual(r,replace(receipt,path=target/"artifacts"/receipt.path.name))
                    self.assertEqual(stream.read(),data)
                    self.assertEqual(hashlib.sha256(data).hexdigest(),r.sha256)
                new=restored.projects.create_project(owner,"new persistent write")
                reopened=build_core(config(target))
                self.assertEqual(reopened.projects.get_project(owner,new.id),new)
                with reopened.publication.open_artifact(owner,job.id) as (r,stream):
                    self.assertEqual(r,replace(receipt,path=target/"artifacts"/receipt.path.name))
                    self.assertEqual(stream.read(),data)
                self.assertEqual(ops.inventory(state,os.getuid()),before)
                self.assertEqual(ops.sha(bundle/"state.tar"),backup_hash)
                self.assertFalse(any(p.id==new.id for p in core.projects.list_projects(owner)))
                print("B3_REAL_SCHEMA5_OWNER_RECEIPT_BYTES_NEW_WRITE=PASS RENDERS=0")
                # Tampered archive and traversal (even with recomputed archive hash).
                with (bundle/"state.tar").open("ab") as f: f.write(b"tampered")
                with self.assertRaises(AssertionError): confined_extract(bundle,base/"tampered")
                bad=base/"bad"; bad.mkdir()
                import io
                with tarfile.open(bad/"state.tar","w") as tar:
                    m=tarfile.TarInfo("../escaped"); m.size=1; tar.addfile(m,io.BytesIO(b"x"))
                mf=json.loads((bundle/"manifest.json").read_text())
                mf["archive_sha256"]=ops.sha(bad/"state.tar")
                (bad/"manifest.json").write_text(json.dumps(mf))
                with self.assertRaises(AssertionError): confined_extract(bad,base/"bad-target")
                self.assertFalse((base/"escaped").exists())
        finally: os.umask(prev)

if __name__=="__main__": unittest.main(verbosity=2)
