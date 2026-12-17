"""Only new first-rotation seams. No real host, network, previous suites."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

HERE=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(HERE/"h44-release"),str(HERE)]
import h44_first_renewal as R
import h44_persistent_host as H
import h44_release_continuity as C
from h44_admission_supervisor import Stopped

def uid():return str(uuid4())
def d(n):return format(n,"064x")
def fixture():
    scope={k:uid() for k in ("owner","project","device_id","association_id")}
    ep=uid();wid=uid()
    release={"candidate_sha256":d(1),"slot_seal_sha256":d(2)}
    old={"name":"after-h44-"+uid(),"manifest_sha256":d(3)}
    dest={"ipv4":"8.8.4.4","interface":"eth0"}
    receipt={"baseline":old,"destination":dest,"anchor":{"scope":scope,"epoch_id":ep}}
    profile={"environment":"h43-physical","allowed_subjects":["a","b"],"authority_dir":"/fixture/ca","ca_sha256":d(4),
        "client_ca":"/fixture/client.pem","server_cert":"/fixture/server.pem","server_key":"/fixture/server.key",
        "service_name":"fixture.invalid","service_port":28444,"remote_port":28443,"db_identity":[1,2],"close_at":0,
        "authority_mode":"private-beta-v1","trust_epoch":{"schema":1,"epoch_id":ep,"policy":"h44-180d-v1",
        "server_ca":str(R.I.C/"core/server-ca.pem"),"server_ca_sha256":d(5)},
        "service_mode":"persistent-v1","session_seconds":28800,"leaf_policy":"leaf-7d-v1","song_original_bytes":8*1024**3,
        "song_scopes":[{"owner":scope["owner"],"project":scope["project"],"device":scope["device_id"],"historical_bytes":123}]}
    plan={"schema":1,"mode":"renewal","window_id":wid,**release,"profile_sha256":d(6),"unit_pins_sha256":d(7),
        "prior":old,"destination":dest,"admission":{"schema":1,"window_id":wid,"ingress":"exclusive-vpc-v1",
        "plans":[{**scope,"mode":"renewal","predecessor":d(8),"epoch_id":ep}]},
        "edge":{"proof_sha256":d(9),"source_sha256":d(10),"policy":"access-retained-v1"}}
    wrapper={"schema":1,"mode":R.MODE,"receipt_sha256":C.sha(C.encode(receipt)),"plan":plan}
    cf={"origin_sha256":d(11),"tunnel_sha256":d(12)}
    proof={"schema":1,"status":"VERIFIED_EXCLUSIVE_INGRESS","mode":R.MODE,"window_id":wid,**release,
        "receipt_sha256":wrapper["receipt_sha256"],"policy":"access-retained-v1","edge_source_sha256":d(10),
        **cf,"valid_until":200000}
    status={"schema":1,"window_id":wid,"epoch_id":ep,"association_id":scope["association_id"],
        "scope":{"owner":scope["owner"],"project":scope["project"],"device":scope["device_id"],
            "origin":"https://fixture.invalid","environment":"h43-physical"},"previous_fingerprint":d(8),
        "certificate_sha256":d(13),"expires_at":700000,"state":"confirmed","hello_verified":True}
    return wrapper,release,profile,receipt,cf,proof,status

class Delta(unittest.TestCase):
    def test_plan_proof_and_profile_same_epoch(self):
        w,r,p,c,cf,proof,status=fixture()
        plan=R.validate_plan(w,r,p,c)
        self.assertEqual(R.validate_proof(proof,w,r,cf,100000),proof)
        for key,val in (("mode","renewal"),("slot_seal_sha256",d(90)),("window_id",uid()),("receipt_sha256",d(91)),("valid_until",99999)):
            with self.assertRaises(C.ContinuityError):R.validate_proof({**proof,key:val},w,r,cf,100000)
        opened=R.maintenance_profile(p,plan,100000)
        self.assertEqual(opened["service_mode"],R.MODE)
        self.assertEqual(opened["trust_epoch"],p["trust_epoch"])
        self.assertEqual(opened["song_scopes"],p["song_scopes"])
        self.assertEqual(p["close_at"],0)
        self.assertEqual({k:v for k,v in opened.items() if k not in ("service_mode","close_at","admission")},
                         {k:v for k,v in p.items() if k not in ("service_mode","close_at")})
        wrong=copy.deepcopy(w);wrong["plan"]["admission"]["plans"][0]["device_id"]=uid()
        with self.assertRaises(C.ContinuityError):R.validate_plan(wrong,r,p,c)
    def test_authenticated_status_exact(self):
        w,r,p,c,cf,proof,status=fixture()
        self.assertTrue(R.validated_status(status,w["plan"],"https://fixture.invalid",d(13),700000))
        for key,val in (("hello_verified",False),("previous_fingerprint",d(13)),("expires_at",700001),("epoch_id",uid()),("window_id",uid())):
            with self.assertRaises(C.ContinuityError):R.validated_status({**status,key:val},w["plan"],"https://fixture.invalid",d(13),700000)
    def test_first_start_requires_new_receipt_and_baseline(self):
        w,r,p,c,cf,proof,status=fixture()
        raw_proof=C.encode(proof)
        config={"schema":1,"approval":H.APPROVAL,"receipt_sha256":w["receipt_sha256"],
            **r,"rotation_sha256":d(99),"edge":{"source_sha256":d(10),"proof_sha256":C.sha(raw_proof),"policy":"access-retained-v1"},
            "destination":c["destination"]}
        raw=C.encode(config)
        self.assertEqual(H.validate_start(raw,raw_proof,C.sha(raw))[0],config)
        old={k:v for k,v in config.items() if k!="rotation_sha256"};old_raw=C.encode(old)
        with self.assertRaises(Stopped):H.validate_start(old_raw,raw_proof,C.sha(old_raw))
        rotated={"name":"after-h44-"+w["plan"]["window_id"],"manifest_sha256":d(100)}
        with patch.object(H,"current_context",return_value=None):
            self.assertEqual(H.latest_baseline("fixture",r,rotated),rotated)
            self.assertNotEqual(rotated,c["baseline"])
        receipt={"accepted_at":100000,"baseline":rotated}
        enc=C.encode(receipt)
        with patch.object(R,"private",side_effect=[b"PASS\n",enc,b"status"]),patch.object(R,"rotation_evidence",return_value=receipt):
            self.assertEqual(R.accepted_baseline(C.sha(enc),r,c,p,"https://fixture.invalid"),rotated)
        with patch.object(R,"private",side_effect=[b"PASS\n",enc]):
            with self.assertRaises(C.ContinuityError):R.accepted_baseline(d(101),r,c,p,"https://fixture.invalid")
        with patch.object(R,"private",return_value=b"REVIEW\n"):
            with self.assertRaises(C.ContinuityError):R.accepted_baseline(C.sha(enc),r,c,p,"https://fixture.invalid")

if __name__=="__main__":unittest.main(verbosity=2)
