"""R1 only: disposable Linux root sandbox, NEVER the active pilot.
Load only the exact atomic-copy functions (not main or any service operation).
Requires CAP_CHOWN, CAP_SETUID and CAP_SETGID in the isolated test environment.
"""
import ast
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

source=Path(sys.argv[1]).read_text()
tree=ast.parse(source)
names=("require","atomic_bytes","sync_dir","control_metadata","atomic_copy")
nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
assert tuple(n.name for n in nodes)==names
block=source[source.index("def atomic_bytes("):]
if "\ndef point(" in block:
    block=block[:block.index("def point(")]
assert hashlib.sha256(block.encode()).hexdigest()=="c61cc8c7699ff3e1fe4e48b85e827eb79ad3a0d739ed714e36d34516e7df345d"
ns={"os":os,"stat":stat,"tempfile":tempfile}
exec(compile(ast.Module(body=nodes,type_ignores=[]),"<exact-R1-functions>","exec"),ns)
copy=ns["atomic_copy"]
metadata=ns["control_metadata"]
assert os.geteuid()==0,"Use disposable root sandbox, not the pilot"
sys.argv=[sys.argv[0]]

def as_identity(path,uid,gid,mode):
    def drop():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    return subprocess.run([sys.executable,"-I","-B","-c",
        "import os,sys; p=sys.argv[1]; mode=int(sys.argv[2]); "
        "assert os.access(p,mode); "
        "assert open(p,'rb').read().startswith(b'original-')",
        str(path),str(mode)],preexec_fn=drop,stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL).returncode==0

class R1(unittest.TestCase):
    def test_exact_backup_and_restore_with_distinct_group(self):
        with tempfile.TemporaryDirectory(prefix="r1-synthetic-") as t:
            root=Path(t); root.chmod(0o755)
            live=root/"control"; live.mkdir(mode=0o755)
            private=root/"backup"; private.mkdir(mode=0o700)
            # Synthetic numeric IDs only; group differs from copying root process.
            gid=12345; uid=12346
            specs={"core.toml":(0,gid,0o640),"gitconfig":(0,gid,0o640),
                   "helper":(0,0,0o755)}
            original={}
            for name,m in specs.items():
                p=live/name; p.write_bytes(("original-"+name).encode())
                os.chown(p,*m[:2]); p.chmod(m[2])
                original[name]=p.read_bytes()
                copy(p,private/name)
                self.assertEqual(metadata(private/name),m)
                self.assertEqual((private/name).read_bytes(),original[name])
                self.assertFalse(as_identity(private/name,uid,gid,os.R_OK))
                # Deliberately overwrite bytes AND metadata as a failed cutover.
                ns["atomic_bytes"](p,b"candidate",0,0,0o600)
            for name,m in specs.items():
                p=live/name; copy(private/name,p)
                self.assertEqual(metadata(p),m)
                self.assertEqual(p.read_bytes(),original[name])
                self.assertTrue(as_identity(p,uid,gid,os.R_OK|(os.X_OK if name=="helper" else 0)))
                if name!="helper":
                    self.assertFalse(as_identity(p,uid,gid+1,os.R_OK))
            self.assertEqual(private.stat().st_mode&0o777,0o700)
            print("R1_THREE_CONTROL_FILES_METADATA_BYTES_GROUP_ACCESS=PASS",flush=True)
    def test_detect_lost_gid(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"source"; q=Path(t)/"copy"
            p.write_bytes(b"original-config"); os.chown(p,0,12345); p.chmod(0o640)
            # Reproduce the lost-group fault; post-copy validation must reject.
            with patch.object(os,"fchown",return_value=None):
                with self.assertRaisesRegex(RuntimeError,"CONTROL_COPY_METADATA_OR_BYTES_DRIFT"):
                    copy(p,q)
    def test_detect_changed_bytes(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"source"; q=Path(t)/"copy"
            p.write_bytes(b"original-config"); p.chmod(0o640)
            atomic=ns["atomic_bytes"]
            def corrupt(dst,data,*m): atomic(dst,b"wrong",*m)
            with patch.dict(ns,{"atomic_bytes":corrupt}):
                with self.assertRaisesRegex(RuntimeError,"CONTROL_COPY_METADATA_OR_BYTES_DRIFT"):
                    copy(p,q)

if __name__=="__main__": unittest.main(verbosity=2)
