"""H4.4 admission policy fixture. NOT a firewall/Edge/Core implementation.
No socket, DNS, subprocess, IP discovery, credentials or live resources.
Trusted observation, verified Core consent and mTLS results are explicit
model inputs, NOT trust assertions about arbitrary client JSON.
"""
from dataclasses import dataclass
from ipaddress import IPv4Address
import unittest

class Denied(Exception): pass
def need(v):
    if not v: raise Denied()
def ipv4(text):
    try:
        a=IPv4Address(text)
        need(type(text) is str and str(a)==text and a.is_global
             and not (a.is_multicast or a.is_reserved or a.is_loopback))
        return str(a)
    except (ValueError,TypeError): raise Denied() from None

@dataclass(frozen=True)
class Scope:
    owner: str
    project: str
    association: str

@dataclass(frozen=True)
class Grant:
    scope: Scope
    candidate: str
    expiry: int
    challenge: str
    phase: str

class Model:
    def __init__(self, planned, cutoff):
        need(1<=len(planned)<=2 and len({s.owner for s in planned})==len(planned))
        need(len({s.project for s in planned})==len(planned)
             and len({s.association for s in planned})==len(planned))
        self.planned=frozenset(planned)
        self.cutoff=cutoff
        self.leases={}
        self.used=set()
        self.closed=False
    def admit(self,scope,challenge,observed_ip,now,expires,*,
              verified_access,verified_core_consent,verified_ready,
              direct_edge_observation):
        need(not self.closed and scope in self.planned and scope not in self.leases)
        need(verified_access is True and verified_core_consent is True
             and verified_ready is True and direct_edge_observation is True)
        need(type(challenge) is str and challenge and challenge not in self.used)
        need(type(now) is int and type(expires) is int
             and now<expires<=min(self.cutoff,now+300))
        ip=ipv4(observed_ip)
        # One bounded pending admission; other scope is not overwritten.
        need(not any(g.phase=="pending" and g.expiry>now for g in self.leases.values()))
        self.used.add(challenge)
        self.leases[scope]=Grant(scope,ip,expires,challenge,"pending")
    def confirm(self,scope,challenge,now,until,*,verified_mtls,verified_scope,
                matching_pending):
        need(not self.closed and scope in self.leases)
        g=self.leases[scope]
        # Matching pending is a verified correlation from actual
        # Core/transport; not a claim that opaque relay proves exact IP.
        need(g.phase=="pending" and challenge==g.challenge
             and verified_mtls is True and verified_scope==scope
             and matching_pending is True and now<g.expiry
             and now<until<=self.cutoff)
        self.leases[scope]=Grant(scope,g.candidate,until,g.challenge,"active")
    def retire(self,scope):
        self.leases.pop(scope,None)
    def close(self):
        self.closed=True
        self.leases.clear()
    def sources(self,now):
        if self.closed or now>=self.cutoff:return {}
        result={}
        for g in self.leases.values():
            if now<g.expiry:
                result[g.candidate]=max(result.get(g.candidate,0),g.expiry)
        return result

JM=Scope("synthetic-jm","pj-jm","a-jm")
FER=Scope("synthetic-fer","pj-fer","a-fer")
OTHER=Scope("synthetic-other","pj-other","a-other")
# Synthetic public IPv4-shaped constants. No connections are made.
IP_A="8.8.8.8";IP_B="9.9.9.9"
GOOD=dict(verified_access=True,verified_core_consent=True,verified_ready=True,direct_edge_observation=True)

class AdmissionTests(unittest.TestCase):
    def admit(self,m,s=JM,nonce="n1",ip=IP_A,now=100,until=200,**changes):
        return m.admit(s,nonce,ip,now,until,**(GOOD|changes))
    def confirm(self,m,s=JM,nonce="n1",now=110,until=500,**changes):
        return m.confirm(s,nonce,now,until,**(dict(verified_mtls=True,verified_scope=s,matching_pending=True)|changes))
    def test_individual(self):
        m=Model([JM],500)
        self.assertEqual(m.sources(100),{})
        self.admit(m)
        self.assertEqual(m.sources(100),{IP_A:200})
        self.confirm(m)
        self.assertEqual(m.sources(110),{IP_A:500})
        self.assertEqual(m.sources(500),{})
        m.close()
        self.assertEqual(m.sources(100),{})
    def test_joint_serial_admission_distinct(self):
        m=Model([JM,FER],500)
        self.admit(m);self.confirm(m)
        self.admit(m,FER,"n2",IP_B,120,220)
        self.confirm(m,FER,"n2",130,480)
        self.assertEqual(m.sources(130),{IP_A:500,IP_B:480})
        m.retire(JM)
        self.assertEqual(m.sources(131),{IP_B:480})
    def test_joint_shared_nat(self):
        m=Model([JM,FER],500)
        self.admit(m);self.confirm(m)
        self.admit(m,FER,"n2",IP_A,120,220)
        self.confirm(m,FER,"n2",130,480)
        self.assertEqual(m.sources(130),{IP_A:500})
        m.retire(JM)
        self.assertEqual(m.sources(130),{IP_A:480})
        m.retire(FER)
        self.assertEqual(m.sources(130),{})
    def test_wrong_owner_and_scope(self):
        m=Model([JM],500)
        for s in (FER,OTHER,Scope(JM.owner,FER.project,JM.association),
                  Scope(JM.owner,JM.project,FER.association)):
            with self.assertRaises(Denied): self.admit(m,s)
        self.assertEqual(m.sources(100),{})
    def test_untrusted_or_unconsented(self):
        m=Model([JM],500)
        for key in GOOD:
            with self.assertRaises(Denied):self.admit(m,**{key:False})
        self.assertEqual(m.sources(100),{})
    def test_invalid_ip_and_ipv6(self):
        m=Model([JM],500)
        for ip in ("127.0.0.1","10.0.0.1","100.64.0.1","169.254.1.1",
                   "192.0.2.1","224.0.0.1","0.0.0.0","255.255.255.255",
                   "::ffff:8.8.8.8","2001:4860::1","8.8.8.8/24",
                   "8.8.8.8,9.9.9.9"," 8.8.8.8"):
            with self.assertRaises(Denied):self.admit(m,ip=ip)
        self.assertEqual(m.sources(100),{})
    def test_route_uncertain_no_widen(self):
        m=Model([JM],500);self.admit(m)
        for changes in ({"verified_mtls":False},{"verified_scope":FER},
                        {"matching_pending":False}):
            with self.assertRaises(Denied):self.confirm(m,**changes)
        # Pending element expires independently. No arbitrary IP fallback.
        self.assertEqual(m.sources(199),{IP_A:200})
        self.assertEqual(m.sources(200),{})
        m.retire(JM)
        self.assertEqual(m.sources(201),{})
    def test_serial_pending_and_replay(self):
        m=Model([JM,FER],500);self.admit(m)
        with self.assertRaises(Denied):self.admit(m,FER,"n2",IP_B)
        m.retire(JM)
        with self.assertRaises(Denied):self.admit(m)
        self.admit(m,nonce="fresh")
        with self.assertRaises(Denied):self.confirm(m,nonce="n1")
    def test_deadlines_and_close(self):
        m=Model([JM],500)
        for until in (99,100,401,501):
            with self.assertRaises(Denied):self.admit(m,until=until)
        self.admit(m)
        with self.assertRaises(Denied):self.confirm(m,now=200)
        with self.assertRaises(Denied):self.confirm(m,until=501)
        m.close()
        with self.assertRaises(Denied):self.admit(m,nonce="fresh")
        self.assertEqual(m.sources(101),{})
    def test_no_scope_overwrite_or_third_owner(self):
        with self.assertRaises(Denied):Model([JM,FER,OTHER],500)
        with self.assertRaises(Denied):Model([JM,Scope(JM.owner,"x","y")],500)
        m=Model([JM,FER],500);self.admit(m);self.confirm(m)
        with self.assertRaises(Denied):self.admit(m,nonce="new",ip=IP_B)
        self.assertEqual(m.sources(120),{IP_A:500})

if __name__=="__main__":
    result=unittest.main(exit=False,verbosity=2).result
    if not result.wasSuccessful():raise SystemExit(1)
    print("H44_ADMISSION_MODEL=PASS INDIVIDUAL JOINT_DISTINCT JOINT_SHARED_NAT OWNER_SCOPE_DENIED UNTRUSTED_DENIED IPV4_ONLY NO_ROUTE_FALLBACK SERIAL_PENDING ONE_SHOT CUTOFF CLOSE")
    print("MODEL_ONLY=1 REAL_CF=0 REAL_OIDC=0 REAL_MTLS=0 REAL_IP_DISCOVERY=0 ROOT_COMMANDS=0 FIREWALL_CHANGED=0 CORE_CHANGED=0 WAN=0")
