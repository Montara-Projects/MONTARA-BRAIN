"""New reuse/diagnostic cases, historical backup format; scratch only, no AV.
Unprivileged runner adapts root owner check to its own UID, retaining all other
metadata checks; actual archive produced by the exact historical create_backup.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from montara_core.bootstrap.config import Config
from montara_core.bootstrap.core import build_core

def load(name,file):
    s=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    m=importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
m=load("ops","ops.py")
g=load("reuse","reuse-backup.py")

def private(p,mode,directory=False):
    s=p.lstat()
    g.require(p.resolve()==p and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==mode and
            (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1),
            "BACKUP_OBJECT_METADATA")
    return s

def root_dir(p,private=False):
    s=p.lstat()
    assert p.resolve()==p and s.st_uid==os.getuid() and stat.S_ISDIR(s.st_mode) and not s.st_mode&0o022
    if private: assert stat.S_IMODE(s.st_mode)==0o700

def files(p):
    return {str(x.relative_to(p)):(stat.S_IMODE(x.lstat().st_mode),hashlib.sha256(x.read_bytes()).hexdigest() if x.is_file() else None)
            for x in p.rglob("*")}

class Tests(unittest.TestCase):
    def case(self,case,reason=None):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve()
            state=root/"state"; state.mkdir(mode=0o700)
            for n in ("db","originals","attempts","artifacts"): (state/n).mkdir(mode=0o700)
            dest=root/"backups"; dest.mkdir(mode=0o700)
            config=Config(sqlite_path=state/"db/core.sqlite",media_root=state/"originals",
                          workspace_root=state/"attempts",artifact_root=state/"artifacts")
            core=build_core(config)
            owner=core.identity.resolve_identity("https://synthetic.invalid","owner")
            core.projects.create_project(owner,"synthetic")
            (state/"db/core.sqlite").chmod(0o600)
            (state/"originals/bytes").write_bytes(b"fixture test bytes")
            with patch.multiple(m,STATE=state,BACKUPS=dest,SLOT=root/"old"),patch.object(m,"root_dir",root_dir),patch.object(g,"private",private),patch.object(g.pwd,"getpwnam",return_value=SimpleNamespace(pw_uid=os.getuid())):
                if case not in ("empty","partial","mode","unexpected","margin"):
                    result=m.create_backup(state,dest,os.getuid(),m.SLOT)
                    assert result["backup"]=="VERIFIED_LOCAL"
                    p,=dest.iterdir()
                    if case=="drift": (state/"originals/bytes").write_bytes(b"changed")
                    if case=="archive_corrupt":
                        with (p/"state.tar").open("ab") as f: f.write(b"corrupt")
                    if case=="manifest_corrupt": (p/"manifest.json").write_text("{}")
                    if case=="mode_archive": (p/"state.tar").chmod(0o644)
                if case=="partial": (dest/".partial-test").mkdir(mode=0o700)
                if case=="unexpected": (dest/"unknown").write_bytes(b"evidence")
                if case=="mode": (state/"originals/bytes").chmod(0o640)
                before=(files(state),files(dest))
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    with patch.object(g.shutil,"disk_usage",return_value=SimpleNamespace(free=0)) if case=="margin" else contextlib.nullcontext():
                        if reason:
                            with self.assertRaisesRegex(g.BackupRefused,"^"+reason+"$"): g.gate(m)
                        else:
                            self.assertEqual(g.gate(m),{"backup":"VERIFIED_LOCAL"})
                self.assertEqual(before,(files(state),files(dest)))
                self.assertNotIn(str(root),out.getvalue())
                if case=="mode": self.assertIn("originals:group_or_other_mode",out.getvalue())
    def test_reuse(self): self.case("valid")
    def test_empty(self): self.case("empty","NO_REUSABLE_BACKUP_CAUSE_NOT_RETAINED")
    def test_partial(self): self.case("partial","PARTIAL_OR_UNEXPECTED_BACKUP_PRESERVED")
    def test_source_mode(self): self.case("mode","SOURCE_METADATA_REFUSED")
    def test_live_drift(self): self.case("drift","BACKUP_MANIFEST_OR_LIVE_INVENTORY_MISMATCH")
    def test_archive_corrupt(self): self.case("archive_corrupt","BACKUP_MANIFEST_OR_LIVE_INVENTORY_MISMATCH")
    def test_manifest_corrupt(self): self.case("manifest_corrupt","BACKUP_MANIFEST_OR_LIVE_INVENTORY_MISMATCH")
    def test_archive_mode(self): self.case("mode_archive","BACKUP_OBJECT_METADATA")
    def test_unexpected(self): self.case("unexpected","PARTIAL_OR_UNEXPECTED_BACKUP_PRESERVED")
    def test_disk_margin(self): self.case("margin","BACKUP_DISK_MARGIN")

if __name__=="__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
