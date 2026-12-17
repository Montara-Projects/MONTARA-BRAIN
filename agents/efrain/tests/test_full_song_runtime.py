"""Differential source tests; no root, nft, systemd or host access."""
import copy
import dataclasses
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch, Mock
from uuid import uuid4

HERE=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(HERE/"h44-release"),str(HERE)]
import h44_persistent_supervisor as S
import h44_admission_network as N
import h44_admission_ipc as IPC
import h44_release_continuity as C
import h44_song_promotion as P
import h44_persistent_host as H
from h44_admission_supervisor import Plan,Scope,Retirement,Rejected,Stopped

def uid():return str(uuid4())
def digest(n):return format(n,"064x")
class Network:
    def __init__(self):self.current={};self.stopped=False
    def reconcile(self,desired):
        self.current=dict(desired);return set(desired)
    def deny(self):self.current={}
    def stop_origin(self):self.stopped=True

class PersistentTests(unittest.TestCase):
    def setUp(self):
        self.wall=100000;self.mono=100
        self.plans=[Plan(Scope(uid(),uid(),uid()),"existing",uid()) for _ in range(2)]
        self.generation=uid();self.net=Network()
        self.s=S.PersistentSupervisor(window_id=self.generation,plans=self.plans,network=self.net,
            service_until=200000,max_session_seconds=28800,wall=lambda:self.wall,mono=lambda:self.mono)
    def admission(self,index,challenge=1,horizon=10000,ip="8.8.8.8"):
        p=self.plans[index]
        return S.PersistentAdmission(window_id=self.generation,event_id=uid(),challenge=digest(challenge),
            scope=p.scope,mode="existing",device_id=p.device_id,certificate_sha256=digest(4+index),
            session_hash=digest(6+index),observed_ipv4=ip,issued_at=self.wall,
            expires_at=self.wall+300,session_until=self.wall+horizon)
    def confirm(self,a,**kw):
        fields={k:getattr(a,k) for k in ("window_id","challenge","scope","mode","device_id","certificate_sha256","session_hash","session_until")}
        fields.update(event_id=uid(),issued_at=self.wall,credential_until=180000,registry_until=180000,ca_until=190000)
        fields.update(kw)
        return S.PersistentConfirmation(**fields)
    def retirement(self,a):
        return Retirement(**{k:getattr(a,k) for k in ("window_id","challenge","scope","device_id","certificate_sha256")},
                          event_id=uid(),issued_at=self.wall)
    def advance(self,seconds):
        self.wall+=seconds;self.mono+=seconds;self.s.tick()
    def test_shared_nat_independent_expiry_no_global_cutoff(self):
        a,b=self.admission(0,1,4000),self.admission(1,2,9000)
        self.assertEqual(self.s.admit(a),"pending")
        self.assertEqual(self.s.confirm(self.confirm(a)),"active")
        self.assertEqual(self.s.admit(b),"pending")
        self.assertEqual(self.s.confirm(self.confirm(b)),"active")
        self.assertEqual(self.net.current,{"8.8.8.8":9100})
        self.advance(4100)
        self.assertNotIn(a.scope,self.s.leases)
        self.assertIn(b.scope,self.s.leases)
        self.assertFalse(self.net.stopped)
        self.advance(5000)
        self.assertEqual(self.net.current,{})
        self.assertFalse(self.net.stopped)
    def test_replay_and_session_bound(self):
        a=self.admission(0)
        self.s.admit(a)
        with self.assertRaises(Rejected):self.s.confirm(self.confirm(a,session_until=a.session_until+1))
        self.s.confirm(self.confirm(a))
        self.assertEqual(self.s.retire(self.retirement(a)),"retired")
        with self.assertRaises(Rejected):self.s.admit(self.admission(0,1))
        with self.assertRaises(Rejected):self.s.admit(dataclasses.replace(self.admission(0,2),window_id=uid()))
        with self.assertRaises(Rejected):self.s.admit(self.admission(0,2,28801))
        self.assertEqual(self.s.admit(self.admission(0,3)),"pending")
    def test_ipc_fields_only_persistent(self):
        a=self.admission(0)
        e=dataclasses.asdict(a);e.update(e.pop("scope"))
        raw=json.dumps({"schema":1,"op":"admit","event":e}).encode()
        self.assertEqual(IPC.decode(raw,persistent=True),("admit",a))
        with self.assertRaises(Rejected):IPC.decode(raw)
        del e["session_until"]
        with self.assertRaises(Rejected):IPC.decode(json.dumps({"schema":1,"op":"admit","event":e}).encode(),persistent=True)
    def test_kernel_bounded_ttl(self):
        with patch.object(N,"batch") as batch:
            N.set_replace({"8.8.8.8":9000},lambda:100,ttl_limit=28800)
            self.assertIn("timeout 8896s",batch.call_args.args[0][-1])
            with self.assertRaises(AssertionError):N.set_replace({"8.8.8.8":9000},lambda:100)
        self.wall-=1
        with self.assertRaises(Stopped):self.s.tick()
        self.assertTrue(self.net.stopped)
        self.assertEqual(self.net.current,{})

def release(n):
    return {"format":1,"candidate_sha256":digest(n),"slot_seal_sha256":digest(n+1),
            "manifest_sha256":digest(n+2),"wheel_sha256":digest(n+3),
            "server_commit":format(n,"040x"),"server_tree":format(n+1,"040x"),"ops":{"fixture":digest(n+4)}}
def fixture():
    old,new=release(20),release(40)
    epoch,win=uid(),uid()
    base={"name":"after-h44-"+win,"manifest_sha256":digest(80)}
    q={"owner":uid(),"project":uid(),"association_id":uid(),"device_id":uid(),"mode":"renewal","predecessor":digest(81),"epoch_id":epoch}
    er={"schema":1,"epoch_id":epoch,"policy":"h44-180d-v1","candidate_sha256":old["candidate_sha256"],"slot_seal_sha256":old["slot_seal_sha256"],"previous":{},"baseline":{},"renewal":q}
    dr={"schema":1,"epoch_id":epoch,"window_id":win,"candidate_sha256":old["candidate_sha256"],"state":"confirmed","hello_verified":True,"closed":True,"status_sha256":digest(82),"baseline":base}
    profile={"environment":"h43-physical","authority_mode":"private-beta-v1","close_at":0,"ca_sha256":digest(83),"trust_epoch":{"epoch_id":epoch,"policy":"h44-180d-v1","server_ca_sha256":digest(84)},"db_identity":[1,2]}
    nxt={**profile,"service_mode":"persistent-v1","session_seconds":28800,"leaf_policy":"leaf-7d-v1","song_scopes":[{"owner":q["owner"],"project":q["project"],"device":q["device_id"],"historical_bytes":123}],"song_original_bytes":8*1024**3}
    return dict(epoch_raw=C.encode(er),renewal_raw=C.encode(dr),old_release=old,new_release=new,old_profile=profile,new_profile=nxt,
        old_unit_pins_sha256=digest(90),new_unit_pins_sha256=digest(91),old_profile_sha256=digest(92),new_profile_sha256=digest(93),
        baseline=base,logical_sha256=digest(94),authority_sha256=digest(95),old_server_leaf_sha256=digest(96),new_server_leaf_sha256=digest(96),destination={"ipv4":"8.8.4.4","interface":"eth0"})

class ContinuityTests(unittest.TestCase):
    def test_receipt_binds_originals_and_new_slot(self):
        f=fixture();r=C.receipt(**f);raw=C.encode(r)
        self.assertEqual(C.verify_receipt(raw,C.sha(raw),**f),r)
        for key,value in (("authority_sha256",digest(99)),("new_unit_pins_sha256",digest(99)),("destination",{"ipv4":"1.1.1.1","interface":"eth0"})):
            with self.subTest(key=key):
                with self.assertRaises(C.ContinuityError):C.verify_receipt(raw,C.sha(raw),**{**f,key:value})
        changed=copy.deepcopy(f["new_profile"]);changed["db_identity"]=[3,4]
        with self.assertRaises(C.ContinuityError):C.receipt(**{**f,"new_profile":changed})
        with self.assertRaises(C.ContinuityError):C.receipt(**{**f,"new_server_leaf_sha256":digest(99)})
    def test_units_do_not_drop_hardening_or_auto_enable(self):
        old=b"[Unit]\nDescription=fixture\n[Service]\nRuntimeMaxSec=90min\nRestart=no\nNoNewPrivileges=yes\nExecStart=/old\n"
        new=P.child_unit(old,old_exec="ExecStart=/old",new_exec="ExecStart=/new")
        self.assertIn(b"RuntimeMaxSec=infinity",new)
        self.assertIn(b"NoNewPrivileges=yes",new)
        self.assertIn(b"StopPropagatedFrom=montara-h44-persistent.service",new)
        self.assertNotIn(b"After=montara-h44-persistent.service",new)
        unit=P.persistent_unit(Path("/root/fixture/ops"))
        self.assertIn(b"ExecStopPost=",unit);self.assertIn(b"WatchdogSec=120s",unit)
    def test_proof_bound_no_renewal_reuse(self):
        f=fixture();r=f["new_release"];cf={"origin_sha256":digest(97),"tunnel_sha256":digest(98)}
        cfg={"edge":{"source_sha256":digest(99),"policy":"access-retained-v1"}}
        proof={"schema":1,"status":"VERIFIED_EXCLUSIVE_INGRESS","mode":"persistent-v1","candidate_sha256":r["candidate_sha256"],"slot_seal_sha256":r["slot_seal_sha256"],"policy":"access-retained-v1","edge_source_sha256":digest(99),**cf,"valid_until":200000}
        self.assertEqual(H.proof_bound(cfg,proof,r,cf,150000,100000),150000)
        with self.assertRaises(Stopped):H.proof_bound(cfg,{**proof,"mode":"renewal"},r,cf,150000,100000)
    def test_cleanup_independent_of_start_proof(self):
        with patch.object(H.os.path,"lexists",side_effect=[True,False]),patch.object(H,"private",return_value=C.encode(release(40))),patch.object(H,"current_context",return_value=(Path("/root/fixture"),{})) as context,patch.object(H,"read_start",side_effect=AssertionError("proof must not be required")),patch.object(H.O,"close_window") as close:
            H.close_current(H.START)
            self.assertIsNone(context.call_args.args[0])
            close.assert_called_once_with(Path("/root/fixture"))

if __name__=="__main__":unittest.main(verbosity=2)
