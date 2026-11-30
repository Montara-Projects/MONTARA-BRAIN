"""Focalized new cutover delta; no root/systemd/network/live state."""
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import patch, Mock

D=Path(__file__).resolve().parent
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
p=load("promote",D/"promote.py")

def raw_config(old):
    sections={"http":{"port":8080},"storage":{"sqlite_path":"/private/example.db"},"oidc":{"client_id":"synthetic","public_origin":"https://synthetic.invalid"},
              "pilot":{"renderer_root":str(old/"renderer-src"),"engine_root":str(old/"engine-src"),"allowed_subjects":["a","b","c","d"],"render_timeout_sec":180}}
    return "\n".join("["+k+"]\n"+"\n".join(n+" = "+json.dumps(v) for n,v in a.items())+"\n" for k,a in sections.items())

class Tests(unittest.TestCase):
    def test_semantic_config_delta(self):
        raw=raw_config(p.OLD)
        old=tomllib.loads(raw); new=tomllib.loads(p.new_config(raw).decode())
        for k in ("http","storage","oidc"): self.assertEqual(old[k],new[k])
        self.assertEqual(new["pilot"]["allowed_subjects"],old["pilot"]["allowed_subjects"])
        self.assertEqual(new["pilot"]["fixture_bank_root"],str(p.BANK))
        self.assertEqual(new["pilot"]["renderer_root"],str(p.NEW/"renderer-src"))
        with self.assertRaises(RuntimeError): p.new_config(raw.replace('["a", "b", "c", "d"]','["a"]'))
        with self.assertRaises(RuntimeError): p.new_config(raw.replace(str(p.OLD),"/unexpected"))
    def test_ops_delta_exact(self):
        old=(D/"ops.py").read_text()
        expected=old.replace('SLOT=BASE/"releases/c7e11118d2d1"','SLOT=BASE/"releases/66dd2e627d47"').replace('BASE/"input/montara_core-0.1.0-py3-none-any.whl"','SLOT/"release-input/montara_core-0.1.0-py3-none-any.whl"').replace("c7e11118d2d1c5bffe658b3ed2ef11ed8101e47e6ef027bd6a601c442bb8304f","66dd2e627d47412ec936be3f456e93dd261a25a884814e0c3ed509f26378a103").replace('        subjects=d["pilot"]["allowed_subjects"]','        require(d["pilot"].get("fixture_bank_root")==str(BASE/"fixture-bank-v1"),"FIXTURE_BANK_CONFIG_DRIFT")\n        subjects=d["pilot"]["allowed_subjects"]')
        self.assertEqual((D/"ops-next.py").read_text(),expected)
    def test_bundle_pins_and_syntax(self):
        s=(D/"activate-release.sh").read_text()
        subprocess.run(["bash","-n",str(D/"activate-release.sh")],check=True)
        block=s.split("<<'PINS'\n")[1].split("\nPINS")[0]
        for line in block.splitlines():
            n,size,digest=line.split(); raw=(D/n).read_bytes()
            self.assertEqual(len(raw),int(size)); self.assertEqual(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),digest)
        for n in ("ops-next.py","promote.py","install-offline.py","check-state.py"):
            ast.parse((D/n).read_text())
        ast.parse(s.split("<<'PY'\n")[1].split("\nPY\n")[0])
        self.assertLess(s.index("ROOT_STAGED_PINNED_INPUTS"),s.index('bash "$D/activate.sh" install'))
        self.assertLess(s.index('bash "$D/activate.sh" install'),s.index('"$D/promote.py"'))
    def test_atomic_config_write(self):
        with tempfile.TemporaryDirectory() as t:
            d=Path(t); target=d/"config"; target.write_text("old")
            p.atomic_bytes(target,b"new",os.getuid(),os.getgid(),0o640)
            self.assertEqual(target.read_bytes(),b"new")
            self.assertEqual(target.stat().st_mode&0o777,0o640)
            self.assertEqual(list(d.iterdir()),[target])
    def test_cutover_state_machine(self):
        # Run actual orchestration against temp files, simulated units and state gate.
        from contextlib import nullcontext
        for fault in ("none","queue","new_mismatch","start","new_write"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as t:
                d=Path(t); base=d/"base"; base.mkdir()
                old=base/"old"; old.mkdir(); new=base/"new"
                cur=base/"current"; cur.symlink_to(old)
                cfg=d/"core.toml"; cfg.write_text(raw_config(old))
                git=d/"gitconfig"; git.write_text("[safe]\n    directory = "+str(old/"renderer-src")+"\n    directory = "+str(old/"engine-src")+"\n")
                helper=d/"helper"; helper.write_text("old helper")
                stage=d/"stage"; stage.mkdir(); (stage/"ops.py").write_text("old helper"); (stage/"ops-next.py").write_text("new helper")
                control=d/"control"; events=[]; state={"digest":"x"*64,"committed_receipts":1}
                oldops=Mock(); newops=Mock()
                oldops.git_blob.side_effect=lambda x: x.read_bytes()
                oldops.exclusive.side_effect=lambda:nullcontext()
                def oldperform(a):
                    events.append("old:"+a)
                    return {"backup":"VERIFIED_LOCAL"} if a=="backup" else {"admission":"CLOSED_LOCAL"}
                oldops.Ops.return_value.perform.side_effect=oldperform
                def newperform(a):
                    events.append("new:"+a)
                    if a=="start" and fault=="start": raise RuntimeError("synthetic start")
                    if a=="worker": return {"supervision":"EXIT_METADATA_UNAVAILABLE"}
                    return {"admission":"LOCAL_READY_EXTERNAL_GATE_REQUIRED"}
                newops.Ops.return_value.perform.side_effect=newperform
                calls=[]
                def snapshot(slot,cfgpath,stagepath):
                    calls.append(slot)
                    if fault=="queue" and len(calls)==1: raise RuntimeError("queue")
                    if fault=="new_mismatch" and slot==new: return {"digest":"y"*64,"committed_receipts":1}
                    if fault=="new_write" and "new:worker" in events: return {"digest":"z"*64,"committed_receipts":1}
                    return state.copy()
                def build(stagepath): new.mkdir(); events.append("build")
                # Only adapt privilege/mode check to test UID; actual writes confined to scratch.
                original=p.atomic_bytes
                def atomic(path,data,uid,gid,mode): original(path,data,os.getuid(),os.getgid(),mode)
                with patch.multiple(p,BASE=base,OLD=old,NEW=new,CURRENT=cur,BANK=base/"bank",CFG=cfg,GITCFG=git,HELPER=helper,CONTROL=control),patch.object(p.os,"geteuid",return_value=0),patch.object(p,"import_file",side_effect=[oldops,newops]),patch.object(p,"snapshot",side_effect=snapshot),patch.object(p,"build_and_seal",side_effect=build),patch.object(p,"atomic_bytes",side_effect=atomic):
                    if fault=="none":
                        p.main(stage)
                        self.assertEqual(cur.resolve(),new); self.assertEqual(helper.read_text(),"new helper")
                        self.assertEqual(events,["old:stop","old:backup","build","new:start","new:worker"])
                    else:
                        with self.assertRaises(RuntimeError): p.main(stage)
                        self.assertGreaterEqual(events.count("old:stop"),2)
                        if fault=="new_write":
                            self.assertEqual(cur.resolve(),new) # preserve newer state, leave closed
                        else:
                            self.assertEqual(cur.resolve(),old); self.assertEqual(helper.read_text(),"old helper")
                        if fault=="queue": self.assertNotIn("old:backup",events)
                        if fault=="new_mismatch": self.assertNotIn("new:start",events)

if __name__=="__main__": unittest.main(verbosity=2)
