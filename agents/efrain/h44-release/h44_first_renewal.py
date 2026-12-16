"""First attended seven-day rotation after closed song publication.

One operation, same installed release/epoch/CA/database/device. Reuse the
existing finite renewal-v1 host, network, cutoff and backup. No CA creation,
no auto-rotation, no new browser protocol. Root only on later explicit GO.
"""
import argparse
import os
from pathlib import Path
import signal
import ssl
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import h44_install as I
import h44_backup as B
import h44_operation as O
import h44_release_continuity as C
import h44_persistent_host as H
from h44_song_promotion import SONG,PERSIST

ROT=SONG/"first-renewal-7d"
MODE="renewal-7d-v1"
RUN_APPROVAL="FER_JM_H44_FIRST_LEAF7D_WINDOW_APPROVED"
ACCEPT_APPROVAL="FER_JM_H44_FIRST_LEAF7D_ACCEPTED"

def need(ok):
    if not ok:raise C.ContinuityError("first 7d rotation review; preserve closed state")

def private(path):
    I.root_file(path,0o600)
    return path.read_bytes()

def sealed(path,expected):
    need(C.digest(expected))
    raw=private(path);need(C.sha(raw)==expected)
    return C.document(raw),raw

def validate_plan(wrapper,release,closed,receipt):
    need(type(wrapper) is dict and set(wrapper)=={"schema","mode","receipt_sha256","plan"}
         and type(wrapper["schema"]) is int and wrapper["schema"]==1 and wrapper["mode"]==MODE
         and C.digest(wrapper["receipt_sha256"]) and wrapper["receipt_sha256"]==C.sha(C.encode(receipt)))
    plan=wrapper["plan"]
    # Reuse the exact renewal plan schema; the outer root envelope discriminates
    # the new transition, never a browser request or an epoch reset.
    extra={"service_mode","session_seconds","leaf_policy","song_scopes","song_original_bytes"}
    need(type(closed) is dict and extra<=set(closed) and closed["service_mode"]=="persistent-v1"
         and closed["close_at"]==0 and closed["leaf_policy"]=="leaf-7d-v1"
         and "service_until" not in closed and "admission" not in closed)
    O.private_plan(plan,release,{k:v for k,v in closed.items() if k not in extra})
    need(plan["mode"]=="renewal" and plan["prior"]==receipt["baseline"]
         and plan["destination"]==receipt["destination"] and plan["edge"]["policy"]=="access-retained-v1")
    q=plan["admission"]["plans"][0];a=receipt["anchor"]
    need({k:q[k] for k in a["scope"]}==a["scope"] and q["epoch_id"]==a["epoch_id"]
         and C.digest(q["predecessor"]) and q["mode"]=="renewal")
    return plan

def validate_proof(proof,wrapper,release,cf,deadline):
    p=wrapper["plan"];edge=p["edge"]
    need(type(proof) is dict and set(proof)=={"schema","status","mode","window_id","candidate_sha256",
         "slot_seal_sha256","receipt_sha256","policy","edge_source_sha256","origin_sha256","tunnel_sha256","valid_until"})
    need(type(proof["schema"]) is int and proof["schema"]==1 and proof["status"]=="VERIFIED_EXCLUSIVE_INGRESS"
         and proof["mode"]==MODE and proof["window_id"]==p["window_id"]
         and proof["candidate_sha256"]==release["candidate_sha256"] and proof["slot_seal_sha256"]==release["slot_seal_sha256"]
         and proof["receipt_sha256"]==wrapper["receipt_sha256"] and proof["policy"]==edge["policy"]=="access-retained-v1"
         and proof["edge_source_sha256"]==edge["source_sha256"]
         and proof["origin_sha256"]==cf["origin_sha256"] and proof["tunnel_sha256"]==cf["tunnel_sha256"]
         and type(proof["valid_until"]) is int and proof["valid_until"]>=deadline)
    return proof

def maintenance_profile(closed,plan,deadline):
    need(closed["service_mode"]=="persistent-v1" and closed["close_at"]==0 and
         "admission" not in closed and "service_until" not in closed and type(deadline) is int)
    return {**closed,"service_mode":MODE,"close_at":deadline,"admission":plan["admission"]}

def closed_continuity(wrapper,release,closed_raw):
    p=wrapper["plan"]
    return H.continuity({"candidate_sha256":p["candidate_sha256"],"slot_seal_sha256":p["slot_seal_sha256"],
        "receipt_sha256":wrapper["receipt_sha256"],"destination":p["destination"]},release,closed_raw)

def stopped_persistent():
    need(O.show(H.UNIT,"MainPID")=="0" and O.show(H.UNIT,"ActiveState")=="inactive")
    need(not any(os.path.lexists(p) for p in (H.START,H.START_PIN,H.PROOF,H.CURRENT)))

class Host(O.Host):
    def __init__(self,plan_path,edge_path,expected):
        super().__init__(plan_path,edge_path)
        self.expected=expected
    def preflight(self):
        need(I.song_recipe() and not os.path.lexists(ROT))
        stopped_persistent()
        release=I.verify_slot()
        I.root_private(self.plan_path.parent);I.root_private(self.edge_path.parent)
        wrapper,raw=sealed(self.plan_path,self.expected)
        closed_raw=I.PROFILE.read_bytes()
        closed=O.read_profile()
        receipt=closed_continuity(wrapper,release,closed_raw)
        p=validate_plan(wrapper,release,closed,receipt)
        need(p["profile_sha256"]==C.sha(closed_raw) and p["unit_pins_sha256"]==I.sha(I.UNIT_PINS))
        self.plan,self.closed=p,closed
        self.users=O.units_and_frontier(promoted=True)
        need(not O.listeners() and not os.path.lexists(O.CONF));O.no_live_connections()
        cf,origin=O.readback_authority(closed)
        self.deadline=int(time.time())+O.WINDOW_SECONDS
        self.mono_end=time.monotonic()+O.WINDOW_SECONDS
        need(H.certificate_end(I.C/"core/client-ca.pem")>=self.deadline+604800)
        proof,proof_raw=sealed(self.edge_path,p["edge"]["proof_sha256"])
        self.proof=validate_proof(proof,wrapper,release,cf,self.deadline)
        self.prepare_window(p,closed,origin)
        # One-shot intent is durable before first effect. A partial write or
        # interrupted operation blocks ordinary and retry; no automatic recovery.
        ROT.mkdir(mode=0o700);I.fsync_dir(ROT.parent)
        I.newfile(ROT/"plan.json",raw);I.newfile(ROT/"proof.json",proof_raw)
        I.newfile(ROT/"attempt.json",C.encode({"schema":1,"plan_sha256":self.expected,
            "window_id":p["window_id"],"workdir":str(self.t),"deadline":self.deadline}))
    def opened_profile(self):
        return maintenance_profile(self.closed,self.plan,self.deadline)
    def ready(self):
        need(self.guard())
        print("H44_FIRST_LEAF7D_READY=PASS EMPTY_ADMISSION",flush=True)

def validated_status(status,plan,origin,successor,expiry):
    q=plan["admission"]["plans"][0]
    need(type(status) is dict and set(status)=={"schema","window_id","epoch_id","scope","association_id",
        "previous_fingerprint","certificate_sha256","expires_at","state","hello_verified"})
    need(type(status["schema"]) is int and status["schema"]==1 and status["window_id"]==plan["window_id"]
         and status["epoch_id"]==q["epoch_id"] and status["association_id"]==q["association_id"]
         and status["scope"]=={"owner":q["owner"],"project":q["project"],"device":q["device_id"],
             "origin":origin,"environment":"h43-physical"}
         and status["previous_fingerprint"]==q["predecessor"] and C.digest(successor) and successor!=q["predecessor"]
         and status["certificate_sha256"]==successor and type(status["expires_at"]) is int and status["expires_at"]==expiry
         and status["state"]=="confirmed" and status["hello_verified"] is True)
    return True

def verify_leaf(pem,successor,expiry,deadline,ca,*,at):
    # Real ledger certificate, not a duration claimed by the browser.
    need(C.sha(ssl.PEM_cert_to_DER_cert(pem))==successor)
    raw=pem.encode("ascii")
    dates=I.run("openssl","x509","-noout","-startdate","-enddate",input=raw,stdout=subprocess.PIPE,timeout=3).stdout.decode("ascii").splitlines()
    need(len(dates)==2 and dates[0].startswith("notBefore=") and dates[1].startswith("notAfter="))
    start,end=(int(ssl.cert_time_to_seconds(x.split("=",1)[1])) for x in dates)
    need(end==expiry and end-start==604860 and deadline-O.WINDOW_SECONDS<=start+60<=deadline
         and start<=at<end)
    I.run("openssl","verify","-purpose","sslclient","-attime",str(at),"-CAfile",str(ca),
          "/dev/stdin",input=raw,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3)

def rotation_evidence(release,receipt,closed,origin,status_raw,*,at):
    """Pure reads of pinned closed evidence; no mutation or re-admission."""
    I.root_private(ROT)
    raw=private(ROT/"plan.json");wrapper=C.document(raw);plan=validate_plan(wrapper,release,closed,receipt)
    attempt=C.document(private(ROT/"attempt.json"))
    need(type(attempt) is dict and set(attempt)=={"schema","plan_sha256","window_id","workdir","deadline"}
         and attempt["schema"]==1 and attempt["plan_sha256"]==C.sha(raw) and attempt["window_id"]==plan["window_id"]
         and type(attempt["deadline"]) is int)
    t=Path(attempt["workdir"]);I.root_private(t)
    need(t.parent==Path("/root") and t.name.startswith("montara-h44-window."))
    context=private(t/"context.json")
    need(C.document(context)=={"schema":1,"plan":plan,"deadline":attempt["deadline"]})
    need(private(t/"profile.closed")==I.enc(closed) and
         private(t/"profile.open")==I.enc(maintenance_profile(closed,plan,attempt["deadline"])))
    for f in ("closure.ok","backup-after.ok","history-after.status"):need(private(t/f)==b"PASS\n")
    need(private(ROT/"attended.ok")==b"PASS\n")
    need(C.sha(private(ROT/"proof.json"))==plan["edge"]["proof_sha256"])
    before=B.BK/("before-h44-"+plan["window_id"]);after=B.BK/("after-h44-"+plan["window_id"])
    pin,ident=closed["ca_sha256"],closed["db_identity"]
    old=B.checked_snapshot(before,pin,ident);new=B.checked_snapshot(after,pin,ident)
    need(old["phase"]=="before" and new["phase"]=="after" and old["logical_sha256"]==receipt["logical_sha256"])
    need(B.sha(before/"authority/authority.json")==B.sha(after/"authority/authority.json")==receipt["authority_sha256"])
    need(B.renewal_history(before,after,closed,plan["admission"])=="PASS")
    q=plan["admission"]["plans"][0]
    with B.database(after/"core.sqlite") as db:
        rows=db.execute("SELECT c.fingerprint,c.expires,i.certificate FROM channel_credentials c "
            "JOIN remote_invitations i ON i.certificate_sha256=c.fingerprint "
            "WHERE c.device_id=? AND c.revoked=0 AND i.confirmed=1 AND i.previous_fingerprint=?",
            (q["device_id"],q["predecessor"])).fetchall()
    need(len(rows)==1);successor,expiry,pem=rows[0]
    validated_status(C.document(status_raw),plan,origin,successor,expiry)
    verify_leaf(pem,successor,expiry,attempt["deadline"],I.C/"core/client-ca.pem",at=at)
    return {"schema":1,"kind":"first-renewal-7d-v1","receipt_sha256":wrapper["receipt_sha256"],
        "candidate_sha256":release["candidate_sha256"],"slot_seal_sha256":release["slot_seal_sha256"],
        "epoch_id":q["epoch_id"],"window_id":plan["window_id"],"scope":receipt["anchor"]["scope"],
        "predecessor":q["predecessor"],"successor":successor,"expires_at":expiry,"accepted_at":at,
        "plan_sha256":C.sha(raw),"context_sha256":C.sha(context),"status_sha256":C.sha(status_raw),
        "previous_baseline":receipt["baseline"],"baseline":{"name":after.name,"manifest_sha256":B.sha(after/"snapshot.json")}}

def accept(status_path,status_sha,receipt_sha):
    I.closed_guard();stopped_persistent();O.no_live_connections()
    need(not os.path.lexists(ROT/"complete") and not os.path.lexists(ROT/"receipt.json") and not os.path.lexists(ROT/"status.json"))
    wrapper=C.document(private(ROT/"plan.json"));need(wrapper["receipt_sha256"]==receipt_sha)
    release=I.verify_slot();closed=O.read_profile()
    receipt=closed_continuity(wrapper,release,I.PROFILE.read_bytes())
    _,origin=O.readback_authority(closed)
    _,status_raw=sealed(status_path,status_sha)
    result=rotation_evidence(release,receipt,closed,origin,status_raw,at=int(time.time()))
    expected=B.prior(result["baseline"],closed["ca_sha256"],closed["db_identity"])
    with B.database(I.D/"db/core.sqlite") as db:need(B.logical(db)==expected)
    I.newfile(ROT/"status.json",status_raw)
    raw=C.encode(result);I.newfile(ROT/"receipt.json",raw);I.newfile(ROT/"complete",b"PASS\n")
    print("H44_FIRST_LEAF7D_ACCEPTANCE=PASS SAME_EPOCH SAME_DEVICE CLOSED",flush=True)
    print("ROTATION_RECEIPT_SHA256="+C.sha(raw),flush=True)

def accepted_baseline(expected,release,receipt,closed,origin):
    # Start configuration supplies the independently retained receipt digest.
    # Later restarts validate immutable historical proof at acceptance time,
    # not a false assertion that the old leaf is still valid today.
    need(private(ROT/"complete")==b"PASS\n")
    r,raw=sealed(ROT/"receipt.json",expected)
    need(type(r["accepted_at"]) is int and r["accepted_at"]<=int(time.time()))
    want=rotation_evidence(release,receipt,closed,origin,private(ROT/"status.json"),at=r["accepted_at"])
    need(raw==C.encode(want))
    return want["baseline"]

def main():
    need(os.geteuid()==0 and __debug__ and I.song_recipe())
    os.umask(0o077)
    ap=argparse.ArgumentParser(allow_abbrev=False);ap.add_argument("mode",choices=("run","accept"))
    ap.add_argument("--approval",required=True);ap.add_argument("--plan",type=Path);ap.add_argument("--plan-sha")
    ap.add_argument("--edge-proof",type=Path);ap.add_argument("--status",type=Path)
    ap.add_argument("--status-sha");ap.add_argument("--receipt-sha")
    a=ap.parse_args();fd=H.lock_global()
    try:
        if a.mode=="run":
            need(a.approval==RUN_APPROVAL and a.plan is not None and a.edge_proof is not None and C.digest(a.plan_sha)
                 and a.status is None and a.status_sha is None and a.receipt_sha is None)
            def stop(*_):raise C.ContinuityError("emergency signal")
            signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGHUP,stop)
            O.orchestrate(Host(a.plan,a.edge_proof,a.plan_sha))
            I.newfile(ROT/"attended.ok",b"PASS\n")
        else:
            need(a.approval==ACCEPT_APPROVAL and a.status is not None and C.digest(a.status_sha) and C.digest(a.receipt_sha)
                 and a.plan is None and a.plan_sha is None and a.edge_proof is None)
            accept(a.status,a.status_sha,a.receipt_sha)
    finally:os.close(fd)

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt):
        print("H44_FIRST_LEAF7D=STOP PRESERVE CLOSED NO_RETRY",flush=True)
        raise SystemExit(1) from None
