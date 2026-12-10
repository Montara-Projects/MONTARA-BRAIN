"""Only H44 release/wrapper delta. No real build, services, network or AV."""
import ast
import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import prepare as P
import verify_input as V

def fixture_inputs(source,ops):
    # Synthetic bytes only. No wheel is produced or installed.
    files={f"fixture-{i}":b"synthetic" for i in range(14)}
    wheel="wheels/"+P.CORE_WHEEL;files[wheel]=b"not a wheel"
    inv=lambda d:{k:{"size":len(v),"sha256":P.hashbytes(v)} for k,v in d.items()}
    manifest={"format":1,"scope":"h43-physical-synthetic-attended","core_commit":P.SERVER["commit"],
        "core_tree":P.SERVER["tree"],"python":"3.12.12","files":inv(files)}
    opdata={p.name:p.read_bytes() for p in ops.iterdir()}
    install=source[P.PACKAGE+"/install.sh"]
    m={"format":1,"role":"server-private-beta-v1","activation":"NOT_AUTHORIZED","server_commit":P.SERVER["commit"],
       "server_tree":P.SERVER["tree"],"manifest_sha256":P.hashbytes(P.canonical(manifest)),
       "wheel_sha256":P.hashbytes(files[wheel]),"wheel_size":len(files[wheel]),"ops":inv(opdata),"install_sha256":P.hashbytes(install)}
    data={"candidate.json":P.canonical(m),"bundle/manifest.json":P.canonical(manifest),"install.sh":install,
          **{"bundle/"+n:v for n,v in files.items()},**{"ops/"+n:v for n,v in opdata.items()}}
    return data

def tar(data,extra=None):
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode="w:",format=tarfile.USTAR_FORMAT) as t:
        for name,raw in [*data.items(),*(extra or [])]:
            x=tarfile.TarInfo(name);x.size=len(raw);t.addfile(x,io.BytesIO(raw))
    return f.getvalue()

def u(i):return f"00000000-0000-4000-8000-{i:012x}"
def hx(i):return f"{i:064x}"

class Delta(unittest.TestCase):
    def test_transfer_exact_and_negative(self):
        data=fixture_inputs(SOURCE,OPS)
        expected=P.hashbytes(data["candidate.json"])
        self.assertEqual(V.verify(tar(data),expected),data)
        for raw,digest in ((tar(data),hx(90)),(tar({**data,"ops/h44_operation.py":b"corrupt"}),expected),
            (tar(data,[("../escape",b"bad")]),expected),(tar(data,[("candidate.json",data["candidate.json"])]),expected),
            (tar(data,[("/absolute",b"bad")]),expected)):
            with self.assertRaises((RuntimeError,ValueError,KeyError)):V.verify(raw,digest)
        print("H44_TRANSFER_FIXTURE=PASS EXTERNAL_DIGEST EXACT_MEMBERS DUPLICATE_TRAVERSAL_CORRUPTION_DENIED",flush=True)
    def test_promotion_delta(self):
        old={"environment":"h43-physical","allowed_subjects":["fixture-A"],"authority_dir":"/fixture/a",
             "ca_sha256":hx(1),"client_ca":"/fixture/ca","server_cert":"/fixture/leaf","server_key":"/fixture/key",
             "service_name":"montara-wan-pilot.invalid","service_port":28444,"remote_port":28443,
             "db_identity":[1,2],"close_at":0}
        unit="[Service]\nRestart=no\n"+I.exec_start(I.OLD_SLOT)+"\nNoNewPrivileges=yes\n"
        prof,new=I.promotion_delta(old,unit,["fixture-A","fixture-B"])
        self.assertEqual({k:v for k,v in prof.items() if k not in ("authority_mode","allowed_subjects")},
                         {k:v for k,v in old.items() if k!="allowed_subjects"})
        self.assertEqual(prof["authority_mode"],"private-beta-v1")
        self.assertEqual(new,unit.replace(I.exec_start(I.OLD_SLOT),I.exec_start(I.SLOT)))
        for p,subs,txt in ((prof,["fixture-A","fixture-B"],unit),(old,["fixture-B","fixture-C"],unit),
            (old,["fixture-A","fixture-A"],unit),(old,["fixture-A","fixture-B"],unit.replace("ExecStart=","Other="))):
            with self.assertRaises(RuntimeError):I.promotion_delta(p,txt,subs)
        print("H44_PROMOTION_DELTA=PASS SAME_DB_CA_COHORT CLOSED_NEW_SLOT NO_DOWNGRADE",flush=True)
    def test_plan_and_cutoff(self):
        old={"environment":"h43-physical","allowed_subjects":["fixture-A","fixture-B"],"authority_dir":"/fixture/a",
             "ca_sha256":hx(1),"client_ca":"/fixture/ca","server_cert":"/fixture/leaf","server_key":"/fixture/key",
             "service_name":"montara-wan-pilot.invalid","service_port":28444,"remote_port":28443,
             "db_identity":[1,2],"close_at":0,"authority_mode":"private-beta-v1"}
        release={"candidate_sha256":hx(2),"slot_seal_sha256":hx(3)}
        admission={"schema":1,"window_id":u(9),"ingress":"exclusive-vpc-v1","plans":[
            {"owner":u(1),"project":u(2),"association_id":u(3),"mode":"existing","device_id":u(4)},
            {"owner":u(5),"project":u(6),"association_id":u(7),"mode":"initial","device_id":None}]}
        p={"schema":1,"window_id":u(9),"mode":"ordinary",**release,"profile_sha256":hx(4),"unit_pins_sha256":hx(5),
           "prior":{"name":"after-08","manifest_sha256":hx(6)},"admission":admission,
           "edge":{"proof_sha256":hx(7),"source_sha256":hx(8),"policy":"google-core-v1"},
           "destination":{"ipv4":"1.1.1.1","interface":"fixture0"}}
        self.assertEqual(O.private_plan(p,release,old),p)
        self.assertEqual(O.private_plan({**p,"mode":"provision","admission":None,"destination":None},release,old)["mode"],"provision")
        for q in ({**p,"candidate_sha256":hx(99)}, {**p,"mode":"provision"},
                  {**p,"admission":{**admission,"window_id":u(99)}},
                  {**p,"edge":{**p["edge"],"policy":"fallback"}},
                  {**p,"destination":{"ipv4":"127.0.0.1","interface":"fixture0"}}):
            with self.assertRaises(Exception):O.private_plan(q,release,old)
        self.assertEqual(O.WINDOW_SECONDS,O.CUTOFF_SECONDS)
        self.assertLessEqual(O.WINDOW_SECONDS,3000)
        print("H44_PLAN=PASS EXACT_B_SCOPE NO_FALLBACK COMMON_CUTOFF PROVISION_NO_ADMISSION",flush=True)
    def test_orchestrator_only_delta(self):
        class Fake:
            def __init__(self,mode,fail=None):
                self.plan={"mode":mode};self.log=[];self.fail=fail;self.live=True
            def __getattr__(self,key):
                def action():
                    self.log.append(key)
                    if key==self.fail:raise RuntimeError("injected fixture fault")
                    if key=="guard":return self.live
                    if key=="step":self.live=False # death/guard failure
                return action
        expected=["preflight","arm_cutoff","open_supervisor","install_profile","start_core","start_ingress","start_relay","ready","guard","step","guard","close"]
        h=Fake("ordinary")
        with self.assertRaises(O.Stopped):O.orchestrate(h)
        self.assertEqual(h.log,expected)
        h=Fake("provision")
        with self.assertRaises(O.Stopped):O.orchestrate(h)
        self.assertEqual(h.log,[x for x in expected if x not in ("open_supervisor","start_relay")])
        for point in expected[1:8]:
            h=Fake("ordinary",point)
            with self.assertRaises(RuntimeError):O.orchestrate(h)
            self.assertEqual(h.log,expected[:expected.index(point)+1]+["close"])
        h=Fake("ordinary")
        def attended():
            h.log.append("step");raise KeyboardInterrupt
        h.step=attended;O.orchestrate(h)
        self.assertEqual(h.log,expected[:-2]+["close"])
        print("H44_WRAPPER_DELTA=PASS SOCKET_BEFORE_CORE CUTOFF_BEFORE_EFFECT READY_EMPTY PROVISION_WEB_ONLY CORE_DEATH_CLOSE PARTIAL_START_CLOSE",flush=True)
    def test_backup_donor_unchanged(self):
        source=(OPS/"h43_backup_donor.py").read_text();adapted=B.donor_source()
        a="def continuation_guard(c,prior_digest,now):\n";z='target=stage/"core.sqlite"\n'
        self.assertEqual(source.split(a)[0],adapted.split(a)[0])
        self.assertEqual(source.split(z)[1],adapted.split(z)[1])
        ast.parse(adapted)
        self.assertIn("0<=q[",adapted)
        self.assertNotIn("after-07",adapted)
        print("H44_BACKUP_DELTA=PASS EXACT_DONOR_SQLITE_CA_FSYNC B_CONTINUATION_ONLY",flush=True)

if __name__=="__main__":
    core,client,brain=map(lambda s:Path(s).resolve(),sys.argv[1:4])
    SOURCE,supervisor,donor=P.source_gate(core,client,brain)
    with tempfile.TemporaryDirectory() as tmp:
        OPS=Path(tmp)/"ops";P.materialize_ops(OPS,supervisor,donor,HERE)
        for p in [*HERE.glob("*.py"),*OPS.glob("*.py")]:ast.parse(p.read_bytes(),filename=p.name)
        sys.path.insert(0,str(OPS))
        import h44_install as I
        import h44_operation as O
        import h44_backup as B
        suite=unittest.defaultTestLoader.loadTestsFromTestCase(Delta)
        result=unittest.TextTestRunner(verbosity=2).run(suite)
        if not result.wasSuccessful():raise SystemExit(1)
    print("H44_RELEASE_DELTA=PASS SOURCE_AND_FIXTURE_ONLY FINAL_BUILD=0 REAL_SYSTEMD=0 CONTABO=0 WAN=0 AV=0 CLIENT_REBUILD=0 PRIOR_GATES_REPEATED=0")
