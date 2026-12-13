"""Focal recipe/epoch delta. Synthetic storage model, exact Core material source.
No host paths used; no product listener, build, AV or previous suites.
"""
import base64,hashlib,io,json,os,pwd,sqlite3,ssl,subprocess,sys,tarfile,tempfile,unittest
from pathlib import Path
from uuid import UUID
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent)]
import h44_install as I
import h44_backup as B
import h44_operation as O
import h44_epoch_transition as T
import verify_input as V
import accept_candidate as A
import zipfile,csv,base64

def u(n):return str(UUID(int=n,version=4))
OWNER,PROJECT,ASSOC,DEV,EPOCH,WIN=[u(n) for n in range(1,7)]
ORIGIN="https://fixture.invalid";ENV="h43-physical"
OLD=ssl.DER_cert_to_PEM_cert(b"fixture-old");NEW=ssl.DER_cert_to_PEM_cert(b"fixture-new")
PREV=hashlib.sha256(ssl.PEM_cert_to_DER_cert(OLD)).hexdigest();FP=hashlib.sha256(ssl.PEM_cert_to_DER_cert(NEW)).hexdigest()
Q={"owner":OWNER,"project":PROJECT,"association_id":ASSOC,"mode":"renewal","device_id":DEV,"predecessor":PREV,"epoch_id":EPOCH}
P={"schema":1,"window_id":WIN,"ingress":"exclusive-vpc-v1","plans":[Q]}
RELEASE={"candidate_sha256":"a"*64,"slot_seal_sha256":"b"*64}
PRIOR={"name":"after-08","manifest_sha256":"c"*64}
BASELINE={"name":"after-h44-"+EPOCH,"manifest_sha256":"d"*64}
E={"schema":1,"epoch_id":EPOCH,"policy":"h44-180d-v1","server_ca":str(I.C/"core/server-ca.pem"),"server_ca_sha256":"e"*64}
CLOSED={"trust_epoch":E,"allowed_subjects":["FER-fixture","JM-fixture"],"environment":ENV}
REC={"schema":1,"epoch_id":EPOCH,"policy":E["policy"],**RELEASE,"previous":PRIOR,"baseline":BASELINE,"renewal":Q}
PLAN={"schema":1,"epoch_id":EPOCH,"policy":E["policy"],**RELEASE,"prior":PRIOR,
      "profile_sha256":"f"*64,"unit_pins_sha256":"1"*64,"subjects":CLOSED["allowed_subjects"],"renewal":Q}

class Test(unittest.TestCase):
    def test_epoch_plan_and_fence(self):
        old={"close_at":0,"allowed_subjects":["FER-fixture"]}
        self.assertEqual(T.epoch_plan(PLAN,RELEASE,old),Q)
        for bad in ({**PLAN,"policy":"h43-7d-v1"},{**PLAN,"prior":BASELINE},{**PLAN,"renewal":{**Q,"epoch_id":u(9)}}):
            with self.assertRaises(RuntimeError):T.epoch_plan(bad,RELEASE,old)
        run={"mode":"renewal","prior":BASELINE,"admission":P}
        O.epoch_fence(run,RELEASE,CLOSED,REC,None)
        for bad in ({**run,"prior":PRIOR},{**run,"mode":"ordinary"}):
            with self.assertRaises(RuntimeError):O.epoch_fence(bad,RELEASE,CLOSED,REC,None)
        done={"schema":1,"epoch_id":EPOCH,"window_id":WIN,"candidate_sha256":RELEASE["candidate_sha256"],"state":"confirmed","hello_verified":True,"closed":True,"status_sha256":"2"*64,"baseline":{"name":"after-h44-"+WIN,"manifest_sha256":"3"*64}}
        O.epoch_fence({"mode":"ordinary"},RELEASE,CLOSED,REC,done)
        with self.assertRaises(RuntimeError):O.epoch_fence(run,RELEASE,CLOSED,REC,done)
        with self.assertRaises(RuntimeError):O.epoch_fence({"mode":"ordinary"},RELEASE,CLOSED,REC,{**done,"hello_verified":False})
    def test_publish_partial_exact_and_unknown_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);p=d/"pin";uid,gid=os.geteuid(),os.getegid()
            T.exclusive(p,b"old",uid,gid,0o600)
            pending=d/".pin.h44-epoch-new"
            T.exclusive(pending,b"new",uid,gid,0o600)
            self.assertTrue(T.publish(p,b"old",b"new",uid,gid,0o600))
            self.assertFalse(T.publish(p,b"old",b"new",uid,gid,0o600))
            self.assertEqual(p.read_bytes(),b"new")
            with self.assertRaises(RuntimeError):T.publish(p,b"foreign",b"other",uid,gid,0o600)
            self.assertEqual(p.read_bytes(),b"new")
    def test_candidate_transfer_delta(self):
        blob=(HERE/"install_no_cache.sh").read_bytes()
        files={n:("fixture:"+n).encode() for n in V.BUNDLE_NAMES}
        ops={n:("fixture:"+n).encode() for n in V.OP_NAMES}
        def rows(d):return {n:{"size":len(b),"sha256":V.sha(b)} for n,b in d.items()}
        bm={"format":1,"scope":"h43-physical-synthetic-attended","core_commit":V.SERVER,"core_tree":V.TREE,"python":"3.12.12","files":rows(files)}
        raw=json.dumps(bm).encode();wheel=bm["files"]["wheels/montara_core-0.1.0-py3-none-any.whl"]
        m={"format":1,"role":"server-private-beta-v1","activation":"NOT_AUTHORIZED","server_commit":V.SERVER,"server_tree":V.TREE,"wheel_sha256":wheel["sha256"],"wheel_size":wheel["size"],"manifest_sha256":V.sha(raw),"ops":rows(ops),"install_sha256":V.sha(blob)}
        def pack(m):
            doc=json.dumps(m).encode();data={"candidate.json":doc,"install.sh":blob,"bundle/manifest.json":raw,**{"bundle/"+n:b for n,b in files.items()},**{"ops/"+n:b for n,b in ops.items()}}
            out=io.BytesIO()
            with tarfile.open(fileobj=out,mode="w") as t:
                for n,b in data.items():z=tarfile.TarInfo(n);z.size=len(b);t.addfile(z,io.BytesIO(b))
            return out.getvalue(),V.sha(doc),data
        packed,h,data=pack(m)
        self.assertEqual(len(data),29);self.assertEqual(V.verify(packed,h),data)
        old,h,_=pack({**m,"server_commit":V.SUPERSEDED})
        with self.assertRaises(RuntimeError):V.verify(old,h)
    def test_independent_wheel_sources_and_record(self):
        src={"montara_core/__init__.py":b"fixture\n"};dist="montara_core-0.1.0.dist-info/"
        def make(payload):
            data={**payload,dist+"METADATA":b"fixture metadata\n"};out=io.StringIO();w=csv.writer(out)
            for n,b in data.items():w.writerow((n,"sha256="+base64.urlsafe_b64encode(hashlib.sha256(b).digest()).decode().rstrip("="),str(len(b))))
            rp=dist+"RECORD";w.writerow((rp,"",""));data[rp]=out.getvalue().encode()
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,"w") as z:
                for n,b in data.items():z.writestr(n,b)
            return buf.getvalue()
        A.wheel_sources(make(src),src)
        with self.assertRaises(RuntimeError):A.wheel_sources(make({"montara_core/__init__.py":b"changed"}),src)
        with self.assertRaises(RuntimeError):A.wheel_sources(make({**src,"unexpected.py":b"extra"}),src)
    def test_backup_donor_explicit_policy_only(self):
        donor=subprocess.check_output(["git","show","3334c90acbc6f9b115b300e6a03dec84380b54b6:agents/efrain/H43-CONTABO-WINDOW-08.sh"],text=True)
        raw=donor.split('cat >"$T/backup.py" <<\'PYBACKUP\'\n',1)[1].split("\nPYBACKUP\n",1)[0]+"\n"
        with tempfile.TemporaryDirectory() as d:
            old=B.HERE
            try:
                B.HERE=Path(d);(B.HERE/"h43_backup_donor.py").write_text(raw)
                a=B.donor_source();b=B.donor_source("h44-180d-v1")
                self.assertEqual(b,a.replace('copy_authority(d/"authority",stage/"authority",expected_ca_sha256=pin,now=int(time.time()))','copy_authority(d/"authority",stage/"authority",expected_ca_sha256=pin,now=int(time.time()),policy="h44-180d-v1")'))
                self.assertNotEqual(a,b);compile(b,"donor","exec")
                with self.assertRaises(RuntimeError):B.donor_source("unknown")
            finally:B.HERE=old
    def test_rotation_storage_delta(self):
        import shutil
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);before=d/"before";after=d/"after";before.mkdir();after.mkdir()
            for n in ("media","work","artifacts"):(d/n).mkdir(mode=0o700)
            oldD,oldUser=B.D,B.USER
            try:
                B.D=d;B.USER=pwd.getpwuid(os.geteuid()).pw_name
                with sqlite3.connect(before/"core.sqlite") as db:
                    defs={"accounts":"id","projects":"id,owner_id","oidc_identities":"issuer,subject,account_id","jobs":"id,state","attempts":"id,state",
                    "channel_devices":"id,owner_id,project_id,origin,environment,revoked","channel_credentials":"fingerprint,device_id,expires,revoked",
                    "remote_issued_keys":"fingerprint,spki_sha256,expires","remote_invitations":"code_hash,owner_id,session_hash,project_id,device_id,previous_fingerprint,expires,csr_sha256,confirmation_hash,certificate_sha256,certificate,confirmed",
                    "companion_deliveries":"attempt_id,receipt","companion_grants":"attempt_id,revoked,expires","lifecycle_clock":"singleton,high_water"}
                    for name in set(B.IMMUTABLE)|set(defs):
                        db.execute("CREATE TABLE "+name+"("+defs.get(name,"id")+")")
                    db.execute("PRAGMA user_version=12")
                    db.execute("INSERT INTO accounts VALUES (?)",(OWNER,));db.execute("INSERT INTO projects VALUES (?,?)",(PROJECT,OWNER))
                    db.execute("INSERT INTO oidc_identities VALUES (?,?,?)",("https://accounts.google.com","FER-fixture",OWNER))
                    db.execute("INSERT INTO channel_devices VALUES (?,?,?,?,?,0)",(DEV,OWNER,PROJECT,ORIGIN,ENV))
                    db.execute("INSERT INTO channel_credentials VALUES (?,?,?,0)",(PREV,DEV,1))
                    db.execute("INSERT INTO remote_issued_keys VALUES (?,?,?)",(PREV,"old-key",1))
                    db.execute("INSERT INTO remote_invitations VALUES (?,?,?,?,?,?,?,?,?,?,?,1)",("old",""+OWNER,"session",PROJECT,DEV,None,1,"csr","confirmation",PREV,OLD))
                    db.execute("INSERT INTO lifecycle_clock VALUES (1,0)");db.execute("INSERT INTO companion_deliveries VALUES (?,?)",("a",b"receipt"))
                    db.commit()
                    B.cohort_and_plan(db,CLOSED,P,1000,"renewal",ORIGIN)
                    with self.assertRaises(RuntimeError):B.cohort_and_plan(db,CLOSED,{**P,"plans":[{**Q,"predecessor":FP}]},1000,"renewal",ORIGIN)
                    with self.assertRaises(RuntimeError):B.cohort_and_plan(db,CLOSED,{**P,"plans":[{**Q,"mode":"existing"}]},1000,"ordinary",ORIGIN)
                shutil.copyfile(before/"core.sqlite",after/"core.sqlite")
                with sqlite3.connect(after/"core.sqlite") as db:
                    db.execute("UPDATE channel_credentials SET revoked=1 WHERE fingerprint=?",(PREV,))
                    db.execute("INSERT INTO channel_credentials VALUES (?,?,?,0)",(FP,DEV,2000))
                    db.execute("INSERT INTO remote_issued_keys VALUES (?,?,?)",(FP,"new-key",2000))
                    db.execute("INSERT INTO remote_invitations VALUES (?,?,?,?,?,?,?,?,?,?,?,1)",("new",OWNER,"session",PROJECT,DEV,PREV,2000,"csr2","confirmation2",FP,NEW))
                    db.commit()
                self.assertEqual(B.renewal_history(before,after,CLOSED,P),"PASS")
                with sqlite3.connect(after/"core.sqlite") as db:db.execute("INSERT INTO projects VALUES (?,?)",(u(44),OWNER))
                with self.assertRaises(RuntimeError):B.renewal_history(before,after,CLOSED,P)
            finally:B.D,B.USER=oldD,oldUser
if __name__=="__main__":
    unittest.main(verbosity=2)
