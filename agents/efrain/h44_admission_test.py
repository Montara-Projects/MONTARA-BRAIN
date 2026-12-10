"""Differential gate, no historical model or AV tests."""
import dataclasses, math, sys, time, unittest
from pathlib import Path
from unittest.mock import patch
# -I excludes script dir; use exact checkout location, never a user path.
sys.path.insert(0,str(Path(__file__).resolve().parent))
import h44_admission_supervisor as S
import h44_admission_network as N

def u(n):return f"00000000-0000-4000-8000-{n:012x}"
def d(n):return f"{n:064x}"
A=S.Scope(u(1),u(2),u(3)); B=S.Scope(u(4),u(5),u(6)); W=u(7)
# Synthetic IPv4-shaped constants, no external traffic.
X="8.8.8.8";Y="9.9.9.9"

class Clock:
    def __init__(self):self.w=1000;self.m=100
    def advance(self,seconds):self.w+=seconds;self.m+=seconds
class Network:
    def __init__(self):self.live={};self.calls=[];self.failure=False;self.missing=False
    def reconcile(self,desired):
        self.calls.append(("reconcile",dict(desired)))
        if self.failure:raise OSError()
        self.live=dict(desired)
        return frozenset() if self.missing else frozenset(desired)
    def deny(self):self.calls.append(("deny",));self.live={}
    def stop_origin(self):self.calls.append(("stop",))

class SupervisorTests(unittest.TestCase):
    def setUp(self):
        self.c=Clock();self.n=Network()
        self.s=S.Supervisor(window_id=W,plans=[S.Plan(A,"existing",u(10)),
            S.Plan(B,"initial")],cutoff=1500,network=self.n,
            wall=lambda:self.c.w,mono=lambda:self.c.m)
    def event(self,scope=A,ip=X,i=20,**kw):
        return dataclasses.replace(S.Admission(W,u(i),d(i),scope,
            "existing" if scope==A else "initial",u(10 if scope==A else 11),
            d(100),d(101),ip,self.c.w,self.c.w+120),**kw)
    def confirm(self,a,i=30,**kw):
        return dataclasses.replace(S.Confirmation(W,u(i),a.challenge,a.scope,a.mode,
            a.device_id,a.certificate_sha256,a.session_hash,self.c.w,
            1460,1450,1490),**kw)
    def retire(self,a,i=40,**kw):
        return dataclasses.replace(S.Retirement(W,u(i),a.challenge,a.scope,
            a.device_id,a.certificate_sha256,self.c.w),**kw)
    def test_exact_ack_and_credential_bound(self):
        a=self.event()
        self.assertEqual(self.s.admit(a),"pending")
        self.assertEqual(self.n.live,{X:220})
        self.assertEqual(self.s.confirm(self.confirm(a)),"active")
        self.assertEqual(self.n.live,{X:550})
        self.c.advance(443);self.s.tick()
        self.assertEqual(self.n.live,{})
    def test_exact_fields_denied_before_effect(self):
        a=self.event()
        for kw in ({"window_id":u(9)},{"event_id":"not-uuid"},
                   {"scope":S.Scope(A.owner,B.project,A.association_id)},
                   {"challenge":"a"},{"device_id":u(99)},
                   {"certificate_sha256":"a"},{"session_hash":"a"},
                   {"issued_at":True},{"expires_at":True},
                   {"expires_at":1301},{"observed_ipv4":"10.0.0.1"},
                   {"observed_ipv4":"::ffff:8.8.8.8"},
                   {"observed_ipv4":"8.8.8.8/32"}):
            with self.assertRaises(S.Rejected):self.s.admit(dataclasses.replace(a,**kw))
        self.assertEqual(self.n.calls,[("reconcile",{})])
    def test_confirm_rejects_wrong_fingerprint_and_session(self):
        a=self.event();self.s.admit(a)
        for kw in ({"certificate_sha256":d(999)},{"session_hash":d(999)},
                   {"device_id":u(99)},{"challenge":d(999)},
                   {"registry_until":True},{"ca_until":self.c.w},
                   {"mode":"initial"},{"scope":B}):
            with self.assertRaises(S.Rejected):self.s.confirm(self.confirm(a,**kw))
        self.assertEqual(self.s.leases[A].phase,"pending")
    def test_joint_shared_nat_retirement(self):
        a=self.event();self.s.admit(a);self.s.confirm(self.confirm(a))
        self.c.advance(1);b=self.event(B,X,21)
        self.s.admit(b);self.s.confirm(self.confirm(b,31,registry_until=1400))
        self.assertEqual(self.n.live,{X:550})
        self.s.retire(self.retire(a));self.assertEqual(self.n.live,{X:500})
        self.s.retire(self.retire(b,41));self.assertEqual(self.n.live,{})
        with self.assertRaises(S.Rejected):self.s.admit(self.event(B,Y,22))
    def test_joint_distinct_serial_and_replay(self):
        a=self.event();self.s.admit(a)
        b=self.event(B,Y,21)
        with self.assertRaises(S.Rejected):self.s.admit(b)
        self.s.confirm(self.confirm(a));self.s.admit(b)
        self.s.confirm(self.confirm(b,31))
        self.assertEqual(set(self.n.live),{X,Y})
        self.s.retire(self.retire(a));self.assertEqual(set(self.n.live),{Y})
        with self.assertRaises(S.Rejected):self.s.admit(a)
        with self.assertRaises(S.Rejected):self.s.admit(self.event(i=22,challenge=a.challenge))
    def test_clock_regression_and_cutoff(self):
        self.s.admit(self.event());self.c.w-=1
        with self.assertRaises(S.Stopped):self.s.tick()
        self.assertEqual(self.n.calls[-2:],[("deny",),("stop",)])
        with self.assertRaises(S.Stopped):self.s.admit(self.event(i=22))
    def test_monotonic_cutoff_independent_of_wall(self):
        self.s.admit(self.event());self.c.m=600
        with self.assertRaises(S.Stopped):self.s.tick()
        self.assertFalse(self.n.live)
    def test_missing_ack_fails_closed(self):
        self.n.missing=True
        with self.assertRaises(S.Stopped):self.s.admit(self.event())
        self.assertTrue(self.s.closed);self.assertEqual(self.n.calls[-2:],[("deny",),("stop",)])
    def test_uncertain_mutation_both_closure_attempts(self):
        self.n.failure=True
        def fail_deny():self.n.calls.append(("deny",));raise OSError()
        self.n.deny=fail_deny
        with self.assertRaises(S.Stopped):self.s.admit(self.event())
        self.assertTrue(self.s.closed);self.assertEqual(self.n.calls[-2:],[("deny",),("stop",)])
    def test_pending_expiration_no_replay(self):
        a=self.event();self.s.admit(a)
        self.c.advance(121);self.s.tick()
        self.assertEqual(self.n.live,{})
        with self.assertRaises(S.Rejected):self.s.confirm(self.confirm(a))
        with self.assertRaises(S.Rejected):self.s.admit(self.event(i=22,challenge=a.challenge))
    def test_near_expiry_no_open(self):
        a=self.event(expires_at=1005)
        with self.assertRaises(S.Rejected):self.s.admit(a)
        self.assertFalse(self.n.live)

class NetworkTests(unittest.TestCase):
    def test_atomic_command_same_batch_and_bounded_timeout(self):
        with patch.object(N,"run",return_value="") as run:
            N.set_replace({X:200,Y:250},lambda:100)
        self.assertEqual(run.call_count,2)
        a,b=run.call_args_list
        self.assertEqual(a.args,("nft","-c","-f","-"))
        self.assertEqual(b.args,("nft","-f","-"))
        self.assertEqual(a.kwargs["input"],b.kwargs["input"])
        self.assertEqual(b.kwargs["input"].splitlines(),[
            f"flush set inet {N.TABLE} {N.SET}",
            f"add element inet {N.TABLE} {N.SET} {{ {X} timeout 96s }}",
            f"add element inet {N.TABLE} {N.SET} {{ {Y} timeout 146s }}"])
    def test_reject_arbitrary_and_oversized_set(self):
        with patch.object(N,"run") as run:
            for desired in ({X:200,Y:200,"1.1.1.1":200},
                            {"8.8.8.8; flush ruleset":200},{X:103},{X:4000}):
                with self.assertRaises((AssertionError,S.Rejected)):
                    N.set_replace(desired,lambda:100)
            run.assert_not_called()
    def test_near_kernel_expiry_not_acknowledgeable(self):
        s={"elem":[{"elem":{"val":X,"timeout":10,"expires":0}}]}
        self.assertEqual(N.elements(s),{X:0})
    def test_exact_order_preservation(self):
        self.assertEqual(N.ordered_extra([1,2,3],[1,4,2,3,5]),[4,5])
        with self.assertRaises(AssertionError):N.ordered_extra([1,2],[2,1])
    def test_ufw_rule_only_exact_source(self):
        n={"src":X,"dst":Y,"iface":"test0","iu":101,"ru":102}
        self.assertTrue(N.exact_added(["ufw",*N.spec(n)],n))
        self.assertFalse(N.exact_added(["ufw",*N.spec(dict(n,src="1.1.1.1"))],n))
        kernel=["-s",X+"/32","-d",Y+"/32","-i","test0","-p","tcp",
                "-m","tcp","--dport",str(N.PORT),"-j","ACCEPT"]
        self.assertTrue(N.exact_kernel(kernel,n))
        self.assertFalse(N.exact_kernel(kernel+["--sport","123"],n))
    def test_network_order_and_no_refresh(self):
        n=object.__new__(N.RootNetwork)
        n.armed=True;n.rules={X};n.requested={X};n.desired={X:300}
        n.n={"dst":"1.1.1.1","iface":"test0","iu":101,"ru":102}
        n.mono=lambda:100;n.guard=lambda:True
        trace=[]
        n._journal=lambda:trace.append(("journal",set(n.requested)))
        n._verify=lambda desired,ips:dict(desired)
        n._own=lambda:({"elem":[{"elem":{"val":ip,"timeout":int(d-100),"expires":int(d-100)}} for ip,d in n.desired.items()]},[])
        n._verify_ufw=lambda ips:[]
        n._route=n._params
        def run(*a,**kw):trace.append(a);return ""
        def replace(desired,mono):trace.append(("nft",dict(desired)))
        with patch.object(N,"run",side_effect=run),patch.object(N,"set_replace",side_effect=replace),patch.object(N,"decision"):
            self.assertEqual(n.reconcile({X:300}),frozenset({X}))
            self.assertEqual(trace,[])
            self.assertEqual(n.reconcile({Y:400}),frozenset({Y}))
        self.assertEqual(trace[0],("nft",{}))
        self.assertEqual(trace[1][:4],("ufw","--force","delete","allow"))
        add=next(i for i,x in enumerate(trace) if x[:2]==("ufw","allow"))
        self.assertIn(Y,trace[add-1][1])
        self.assertEqual(trace[-1],("nft",{Y:400}))

def kernel():
    # Must be launched by hosted CI in an isolated network namespace.
    import os
    assert os.environ.get("H44_ISOLATED_NETNS")=="1"
    assert not N.run("ip","-4","route","show","default").strip()
    assert not N.run("ip","-6","route","show","default").strip()
    table=N.TABLE;name=N.SET
    n={"dst":"1.1.1.1","iface":"dummy0","iu":101,"ru":102}
    N.batch([f"add table inet {table}",
        f"add chain inet {table} local_input {{ type filter hook input priority -10; policy accept; }}",
        f"add chain inet {table} local_output {{ type filter hook output priority -10; policy accept; }}",
        f'add rule inet {table} local_input iifname != "lo" tcp dport {{ 28080, 28443, 28444 }} counter drop',
        f'add rule inet {table} local_input iifname != "lo" tcp dport 28445 counter drop',
        f'add rule inet {table} local_output oifname "lo" tcp dport 28080 meta skuid != {{ 0, 101 }} counter reject',
        f'add rule inet {table} local_output oifname "lo" tcp dport 28443 meta skuid != {{ 0, 102 }} counter reject',
        f'add rule inet {table} local_output oifname "lo" tcp dport 28444 meta skuid != 0 counter reject',
        f'add rule inet {table} local_output meta skuid 102 oifname "lo" ip daddr 127.0.0.1 tcp dport 28443 ct state {{ new, established }} ct direction original counter accept',
        f'add rule inet {table} local_output meta skuid 102 oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport 28444 ct state established ct direction reply counter accept',
        f'add rule inet {table} local_output meta skuid 102 counter reject',
        f'add rule inet {table} local_output oifname "lo" tcp dport 28445 meta skuid != 0 counter reject'])
    baseline=N.nft_table();N.base_check(baseline,n)
    N.batch([f"add set inet {table} {name} {{ type ipv4_addr; flags timeout; size 2; }}",
        f'insert rule inet {table} local_input iifname "dummy0" ip saddr @{name} ip daddr 1.1.1.1 tcp dport 28444 ct state {{ new, established }} ct direction original counter return comment "{N.ITAG}"',
        f'insert rule inet {table} local_output meta skuid 102 oifname "dummy0" ip saddr 1.1.1.1 ip daddr @{name} tcp sport 28444 ct state established ct direction reply counter return comment "{N.OTAG}"'])
    def observed():
        s,_=N.verify_aug(N.nft_table(),n,baseline)
        return N.elements(s)
    assert observed()=={}
    now=time.monotonic()
    N.set_replace({X:now+30,Y:now+12})
    assert set(observed())=={X,Y}
    N.set_replace({Y:now+12})
    assert set(observed())=={Y}
    end=time.monotonic()+14
    while time.monotonic()<end:
        # Near expiry kernel may report expires=0; check actual set after TTL.
        s,_=N.verify_aug(N.nft_table(),n,baseline)
        if not s.get("elem"):break
        time.sleep(.25)
    else:raise AssertionError("kernel timeout not observed")
    N.set_replace({})
    assert observed()=={}
    print("H44_KERNEL_NFT=PASS EXACT_9_BASE TWO_SOURCES ATOMIC_REPLACE TIMEOUT EMPTY_BARRIER")
    print("ISOLATED_NETNS=1 REAL_NFT=1 REAL_UFW=0 CONTABO=0 WAN=0 AV=0")

if __name__=="__main__":
    if sys.argv[1:]==["--kernel"]:kernel()
    else:
        assert len(sys.argv)==1
        result=unittest.main(exit=False,verbosity=2).result
        if not result.wasSuccessful():raise SystemExit(1)
        print("H44_SUPERVISOR_DELTA=PASS EXACT_EVENTS ACK_READBACK CREDENTIAL_CUTOFF SHARED_NAT REPLAY INITIAL_ONCE FAIL_CLOSED COMMAND_ORDER")
