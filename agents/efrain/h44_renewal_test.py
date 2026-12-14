"""Focal trust-epoch admission delta; no actual network, service or previous suites."""
import sys,time,json,unittest,dataclasses
from pathlib import Path
from uuid import UUID
sys.path.insert(0,str(Path(__file__).resolve().parent))
import h44_admission_supervisor as S
import h44_window_runtime as W
import h44_admission_ipc as IPC

def u(n):return str(UUID(int=n,version=4))
FP="a"*64;NEW="b"*64;EPOCH=u(9)
SCOPE=S.Scope(u(1),u(2),u(3));DEV=u(4);WINDOW=u(5)
class Net:
    def __init__(self):self.calls=[];self.closed=0
    def reconcile(self,desired):self.calls.append(dict(desired));return set(desired)
    def deny(self):self.closed+=1
    def stop_origin(self):self.closed+=1
class Tests(unittest.TestCase):
    def setUp(self):
        self.wall=1000;self.mono=100;self.n=Net()
        self.plan=S.Plan(SCOPE,"renewal",DEV,FP,EPOCH)
    def make(self,plans=None):
        return S.Supervisor(window_id=WINDOW,plans=[self.plan] if plans is None else plans,
            cutoff=1500,network=self.n,wall=lambda:self.wall,mono=lambda:self.mono)
    def admit(self,**changes):
        e=S.Admission(WINDOW,u(10),"c"*64,SCOPE,"renewal",DEV,NEW,"d"*64,"8.8.8.8",1000,1100)
        return dataclasses.replace(e,**changes)
    def confirm(self,**changes):
        e=S.Confirmation(WINDOW,u(11),"c"*64,SCOPE,"renewal",DEV,NEW,"d"*64,1000,1400,1300,1450)
        return dataclasses.replace(e,**changes)
    def retire(self):
        return S.Retirement(WINDOW,u(12),"c"*64,SCOPE,DEV,NEW,1000)
    def deny(self,s,e):
        before=list(self.n.calls)
        with self.assertRaises(S.Rejected):s.admit(e)
        self.assertEqual(self.n.calls,before)
    def test_exact_rotation_and_single_consumption(self):
        s=self.make()
        self.deny(s,self.admit(certificate_sha256=FP))
        self.deny(s,self.admit(device_id=u(20)))
        self.deny(s,self.admit(mode="existing"))
        self.assertEqual(s.admit(self.admit()),"pending")
        with self.assertRaises(S.Rejected):s.confirm(self.confirm(certificate_sha256=FP))
        self.assertEqual(s.confirm(self.confirm()),"active")
        self.assertEqual(s.leases[SCOPE].epoch_until,1300)
        self.assertEqual(s.retire(self.retire()),"retired")
        self.assertEqual(self.n.calls[-1],{})
        self.deny(s,self.admit(event_id=u(30),challenge="e"*64,certificate_sha256="f"*64))
    def test_expired_pending_consumed(self):
        s=self.make();s.admit(self.admit())
        self.wall=1101;self.mono=201;s.tick()
        self.assertEqual(self.n.calls[-1],{})
        self.deny(s,self.admit(event_id=u(30),challenge="e"*64,issued_at=1101,expires_at=1200))
    def test_reject_bad_plan_before_network(self):
        bad=[S.Plan(SCOPE,"renewal",DEV,None,EPOCH),S.Plan(SCOPE,"renewal",DEV,FP,None),
             S.Plan(SCOPE,"existing",DEV,FP,EPOCH),S.Plan(SCOPE,"initial",None,FP,EPOCH)]
        for p in bad:
            with self.assertRaises(S.Rejected):self.make([p])
        with self.assertRaises(S.Rejected):self.make([self.plan,S.Plan(S.Scope(u(21),u(22),u(23)),"initial")])
        self.assertEqual(self.n.calls,[])
    def test_root_profile_epoch_exact_and_no_wire_change(self):
        q={"owner":SCOPE.owner,"project":SCOPE.project,"association_id":SCOPE.association_id,
           "mode":"renewal","device_id":DEV,"predecessor":FP,"epoch_id":EPOCH}
        p={"schema":1,"window_id":WINDOW,"ingress":"exclusive-vpc-v1","plans":[q]}
        t={"schema":1,"epoch_id":EPOCH,"policy":"h44-180d-v1","server_ca":"/private/server-ca.pem","server_ca_sha256":"e"*64}
        end=int(time.time())+600
        profile={"authority_mode":"private-beta-v1","environment":"h43-physical","close_at":end,"admission":p,"trust_epoch":t}
        self.assertEqual(W.load_plan(profile,p,end),(WINDOW,(self.plan,)))
        with self.assertRaises(S.Stopped):W.load_plan({**profile,"trust_epoch":{**t,"epoch_id":u(40)}},p,end)
        with self.assertRaises(S.Stopped):W.load_plan({**profile,"trust_epoch":{**t,"policy":"legacy"}},p,end)
        bad={**p,"plans":[{**q,"mode":"existing"}]}
        with self.assertRaises(S.Stopped):W.load_plan({**profile,"admission":bad},bad,end)
        evt=dataclasses.asdict(self.admit());scope=evt.pop("scope");evt.update(scope)
        op,e=IPC.decode(json.dumps({"schema":1,"op":"admit","event":evt}).encode())
        self.assertEqual((op,e),("admit",self.admit()))
        with self.assertRaises(S.Rejected):IPC.decode(json.dumps({"schema":1,"op":"admit","event":{**evt,"predecessor":FP}}).encode())
        # Existing/initial wire and sealed plan shape are unchanged.
        old={**p,"plans":[{k:v for k,v in {**q,"mode":"existing"}.items() if k not in ("predecessor","epoch_id")}]}
        self.assertEqual(W.load_plan({**profile,"admission":old},old,end)[1],(S.Plan(SCOPE,"existing",DEV),))
if __name__=="__main__":
    unittest.main(verbosity=2)
