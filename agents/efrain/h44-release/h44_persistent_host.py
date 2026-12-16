"""Future systemd-owned persistent H44 host runner.

Uses the verified closed promotion, existing network/IPC/units/backup and a
fresh generation on each start. No new data service, no automatic recovery
of ambiguous work, no browser input to this process.
"""
import argparse
import fcntl
import json
import math
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import h44_install as I
import h44_backup as B
import h44_operation as O
import h44_admission_network as N
import h44_release_continuity as C
from h44_persistent_window import PersistentWindow,load_persistent
from h44_admission_supervisor import Stopped,public_ipv4
from h44_song_promotion import SONG,PERSIST,J

START=PERSIST/"start.json"
START_PIN=PERSIST/"start.sha256"
PROOF=PERSIST/"edge-proof.json"
CURRENT=PERSIST/"current.json"
APPROVAL="FER_JM_H44_PERSISTENT_START_APPROVED"
UNIT=I.PERSISTENT_UNIT.name

def need(ok):
    if not ok:raise Stopped("persistent host review; preserve closed state")

def lock_global():
    fd=os.open(I.LOCK,os.O_RDWR|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o022)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return fd
    except BaseException:os.close(fd);raise

def private(path):
    I.root_file(path,0o600)
    return path.read_bytes()

def proof_bound(config,proof,release,cf,certificate_until,now):
    need(type(config) is dict and type(proof) is dict
         and set(proof)=={"schema","status","mode","candidate_sha256","slot_seal_sha256",
            "policy","edge_source_sha256","origin_sha256","tunnel_sha256","valid_until"})
    edge=config["edge"]
    need(proof["schema"]==1 and proof["status"]=="VERIFIED_EXCLUSIVE_INGRESS"
         and proof["mode"]=="persistent-v1" and proof["candidate_sha256"]==release["candidate_sha256"]
         and proof["slot_seal_sha256"]==release["slot_seal_sha256"]
         and proof["policy"]==edge["policy"]=="access-retained-v1"
         and proof["edge_source_sha256"]==edge["source_sha256"]
         and proof["origin_sha256"]==cf["origin_sha256"] and proof["tunnel_sha256"]==cf["tunnel_sha256"]
         and type(proof["valid_until"]) is int and type(certificate_until) is int)
    until=min(proof["valid_until"],certificate_until)
    need(until>now+90)
    return until

def validate_start(raw,proof_raw,expected_sha):
    need(C.digest(expected_sha) and C.sha(raw)==expected_sha)
    p=C.document(raw)
    need(type(p) is dict and set(p)=={"schema","approval","receipt_sha256","candidate_sha256",
         "slot_seal_sha256","rotation_sha256","edge","destination"} and p["schema"]==1 and p["approval"]==APPROVAL
         and all(C.digest(p[k]) for k in ("receipt_sha256","candidate_sha256","slot_seal_sha256","rotation_sha256")))
    e=p["edge"];need(type(e) is dict and set(e)=={"source_sha256","proof_sha256","policy"}
         and C.digest(e["source_sha256"]) and C.digest(e["proof_sha256"]) and e["policy"]=="access-retained-v1")
    d=p["destination"];need(type(d) is dict and set(d)=={"ipv4","interface"})
    public_ipv4(d["ipv4"]);need(type(d["interface"]) is str and d["interface"]!="lo")
    need(C.sha(proof_raw)==e["proof_sha256"])
    return p,C.document(proof_raw),C.sha(raw)

def read_start(path=START):
    need(path==START)
    I.root_private(PERSIST)
    raw=private(START);pin=private(START_PIN)
    need(pin==(C.sha(raw)+"\n").encode())
    return validate_start(raw,private(PROOF),C.sha(raw))

def certificate_end(path):
    raw=I.run("openssl","x509","-in",str(path),"-noout","-enddate",stdout=subprocess.PIPE,text=True,timeout=3).stdout.strip()
    need(raw.startswith("notAfter=") and "\n" not in raw)
    return int(ssl.cert_time_to_seconds(raw.removeprefix("notAfter=")))

def continuity(config,release,closed_raw):
    I.root_private(SONG);need(private(SONG/"complete")==b"PASS\n")
    raw=private(SONG/"receipt.json");intent=C.document(private(SONG/"intent.json"))
    need(intent["receipt_sha256"]==config["receipt_sha256"]==C.sha(raw))
    r=C.document(raw)
    need(config["candidate_sha256"]==release["candidate_sha256"] and config["slot_seal_sha256"]==release["slot_seal_sha256"])
    old_raw=private(SONG/"previous/profile.json");old_pin=private(SONG/"previous/release.json")
    new_raw=private(SONG/"next/profile.json");new_pin=private(SONG/"next/release.json")
    need(closed_raw==new_raw and I.PIN.read_bytes()==new_pin and I.UNIT_PINS.read_bytes()==private(SONG/"next/units.sha256"))
    u=pwd.getpwnam(I.CORE)
    authority=I.D/"authority/authority.json";leaf=I.C/"core/server-leaf.pem"
    B.check(authority,u.pw_uid,0o600);B.check(leaf,u.pw_uid,0o600)
    need(C.sha(private(J/"epoch.json"))==r["anchor"]["epoch_sha256"] and
         C.sha(private(J/"renewal-complete.json"))==r["anchor"]["renewal_sha256"])
    need(C.sha(old_pin)==I.P["continuity"]["previous_record_sha256"])
    C.verify_receipt(raw,config["receipt_sha256"],epoch_raw=private(J/"epoch.json"),renewal_raw=private(J/"renewal-complete.json"),
        old_release=C.document(old_pin),new_release=release,old_profile=C.document(old_raw),new_profile=C.document(new_raw),
        old_unit_pins_sha256=C.sha(private(SONG/"previous/units.sha256")),new_unit_pins_sha256=I.sha(I.UNIT_PINS),
        old_profile_sha256=C.sha(old_raw),new_profile_sha256=C.sha(new_raw),baseline=r["baseline"],
        logical_sha256=r["logical_sha256"],authority_sha256=I.sha(authority),
        old_server_leaf_sha256=r["server_leaf_sha256"],new_server_leaf_sha256=I.sha(leaf),destination=config["destination"])
    need(config["destination"]==r["destination"])
    return r

def current_context(start_sha,release):
    if not os.path.lexists(CURRENT):return None
    d=C.document(private(CURRENT))
    need(type(d) is dict and set(d)=={"schema","start_sha256","generation","workdir","context_sha256"}
         and d["schema"]==1 and C.digest(d["start_sha256"]) and C.digest(d["context_sha256"])
         and (start_sha is None or d["start_sha256"]==start_sha) and C.identifier(d["generation"]))
    t=Path(d["workdir"]);I.root_private(t)
    need(t.parent==Path("/root") and t.name.startswith("montara-h44-window."))
    raw=private(t/"context.json");need(C.sha(raw)==d["context_sha256"])
    ctx=C.document(raw);p=ctx["plan"]
    need(ctx["schema"]==1 and p["window_id"]==d["generation"] and p["mode"]=="persistent-v1"
         and p["candidate_sha256"]==release["candidate_sha256"] and p["slot_seal_sha256"]==release["slot_seal_sha256"])
    return t,ctx

def latest_baseline(start_sha,release,rotation_baseline):
    x=current_context(start_sha,release)
    if x is None:return rotation_baseline
    t,ctx=x
    # Refuse an ambiguous previous generation. Never adopt live sockets,
    # restore leases or continue an unresolved Job/Attempt.
    need(not os.path.lexists(t/"restart.block"))
    for name in ("closure.ok","backup-after.ok","history-after.status"):need(private(t/name)==b"PASS\n")
    name="after-h44-"+ctx["plan"]["window_id"]
    manifest=B.BK/name/"snapshot.json"
    I.root_file(manifest,0o600)
    return {"name":name,"manifest_sha256":I.sha(manifest)}

def users_and_frontier():
    I.closed_guard()
    need(O.show(UNIT,"MainPID")==str(os.getpid()))
    need(I.run("timedatectl","show","-p","NTPSynchronized","--value",stdout=subprocess.PIPE,text=True).stdout.strip()=="yes")
    users=[pwd.getpwnam(n) for n in ("montara-wan-core","montara-wan-ingress","montara-wan-relay")]
    need(all(u.pw_uid>0 for u in users) and len({u.pw_uid for u in users})==3)
    for service,user in zip((O.CORE,O.ING,O.RELAY),users):
        for k,v in (("User",user.pw_name),("Group",user.pw_name),("Restart","no"),("NoNewPrivileges","yes"),("RuntimeMaxUSec","infinity")):
            need(O.show(service,k)==v)
    need("AF_UNIX" in O.show(O.CORE,"RestrictAddressFamilies").split())
    status=N.run("ufw","status","verbose")
    need("Status: active" in status.splitlines() and "Default: deny (incoming), allow (outgoing)" in status)
    return users

def notify(message):
    target=os.environ.get("NOTIFY_SOCKET")
    need(type(target) is str and 1<len(target)<108 and target[0] in ("@","/"))
    address="\0"+target[1:] if target[0]=="@" else target
    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as s:
        s.settimeout(1);s.connect(address);s.sendall(message.encode("ascii"))

class Host(O.Host):
    def __init__(self,config_path):
        super().__init__(config_path,PROOF)
        self.config_path=config_path;self.next_watchdog=0;self.pointer=False

    def preflight(self):
        need(I.song_recipe() and os.environ.get("NOTIFY_SOCKET"))
        config,proof,start_sha=read_start(self.config_path)
        self.config,self.start_sha=config,start_sha
        release=I.verify_slot();self.release=release
        self.users=users_and_frontier()
        need(not O.listeners() and not os.path.lexists(O.CONF))
        O.no_live_connections()
        closed=O.read_profile();self.closed=closed
        closed_raw=I.PROFILE.read_bytes()
        need(closed["service_mode"]=="persistent-v1" and closed["close_at"]==0 and
             "admission" not in closed and "service_until" not in closed and closed["leaf_policy"]=="leaf-7d-v1")
        self.receipt=continuity(config,release,closed_raw)
        cf,origin=O.readback_authority(closed)
        cert_bound=min(certificate_end(I.C/"core/client-ca.pem")-86400,
                       certificate_end(I.C/"core/server-ca.pem")-86400,
                       certificate_end(I.C/"core/server-leaf.pem")-300)
        self.deadline=proof_bound(config,proof,release,cf,cert_bound,int(time.time()))
        self.mono_end=time.monotonic()+max(0,self.deadline-time.time())
        from h44_first_renewal import accepted_baseline
        rotated=accepted_baseline(config["rotation_sha256"],release,self.receipt,closed,origin)
        prior=latest_baseline(start_sha,release,rotated)
        q=self.receipt["anchor"]["scope"]
        wid=str(uuid4())
        admission={"schema":1,"window_id":wid,"ingress":"exclusive-vpc-v1","plans":[{**q,"mode":"existing"}]}
        scopes=closed["song_scopes"]
        need(type(scopes) is list and len(scopes)==1 and
             {k:scopes[0][k] for k in ("owner","project","device")}==
             {"owner":q["owner"],"project":q["project"],"device":q["device_id"]})
        opened={**closed,"close_at":None,"service_until":self.deadline,"admission":admission}
        self.generation,plans,self.session_seconds=load_persistent(opened,admission,self.deadline)
        self.plans=plans
        self.plan={"schema":1,"window_id":wid,"mode":"persistent-v1","candidate_sha256":release["candidate_sha256"],
            "slot_seal_sha256":release["slot_seal_sha256"],"profile_sha256":C.sha(closed_raw),
            "unit_pins_sha256":I.sha(I.UNIT_PINS),"prior":prior,"admission":admission,
            "edge":config["edge"],"destination":config["destination"]}
        logical=B.prior(prior,closed["ca_sha256"],closed["db_identity"])
        with B.database(I.D/"db/core.sqlite") as db:
            need(B.logical(db)==logical)
            # Startup requires a currently eligible association, not a leaf
            # that lasts for the whole availability horizon. Actual session
            # and work bounds are enforced later by Core/Companion.
            B.cohort_and_plan(db,closed,admission,int(time.time()),"ordinary",origin)
        self.t=Path(tempfile.mkdtemp(prefix="montara-h44-window.",dir="/root"))
        for name,raw in (("close.lock",b""),("marker",(wid+"\n").encode()),
                         ("profile.closed",closed_raw),("profile.open",I.enc(opened)),
                         ("context.json",I.enc({"schema":1,"plan":self.plan,"deadline":self.deadline}))):
            I.newfile(self.t/name,raw)
        # Reuse the same closed backup and network baseline as LAB.
        N.base_check(N.nft_table(),{"iu":self.users[1].pw_uid,"ru":self.users[2].pw_uid})
        N.preflight_hooks(N.nft_all())
        I.newfile(self.t/"network.before",I.enc({"nft":N.clean(N.nft_all()),"v4":N.ipt_save(),"v6":N.ipt_save(6),"ufw":N.ufw_added()}))
        B.snapshot(self.t,I.SLOT,wid,"before",closed["ca_sha256"],closed["db_identity"],logical,policy=closed["trust_epoch"]["policy"])
        d=config["destination"];O.relay_material(self.t,d["ipv4"])
        self.net=N.RootNetwork(workdir=self.t,destination=d["ipv4"],interface=d["interface"],
            ingress_uid=self.users[1].pw_uid,relay_uid=self.users[2].pw_uid,guard=self.guard,
            persistent=True,ttl_limit=self.session_seconds)
        # Independent ExecStopPost can now locate exact owned resources, before effects.
        I.atomic(CURRENT,I.enc({"schema":1,"start_sha256":start_sha,"generation":wid,"workdir":str(self.t),
                                "context_sha256":I.sha(self.t/"context.json")}))
        self.pointer=True
        print("H44_PERSISTENT_PREFLIGHT=PASS FRESH_GENERATION CLOSED_BASELINE",flush=True)

    def guard(self):
        try:
            if not (self.armed and time.time()<self.deadline and time.monotonic()<self.mono_end
                    and not os.path.lexists(self.t/"closing") and all(O.alive(p) for p in self.pids)):
                return False
            if C.sha(private(START))!=self.start_sha or I.sha(PROOF)!=self.config["edge"]["proof_sha256"]:
                return False
            if I.sha(I.UNIT_PINS)!=self.plan["unit_pins_sha256"] or I.PIN.read_bytes()!=private(SONG/"next/release.json"):
                return False
            if self.profile_open:
                return (I.PROFILE.read_bytes()==(self.t/"profile.open").read_bytes() and
                        O.MARK.read_bytes()==(self.t/"marker").read_bytes() and
                        (not self.relay_started or O.MTLS.read_bytes()==(self.t/"marker").read_bytes()))
            return True
        except Exception:return False

    def open_supervisor(self):
        u=self.users[0]
        self.window=PersistentWindow(workdir=self.t,network=self.net,plans=self.plans,window_id=self.generation,
            service_until=self.deadline,max_session_seconds=self.session_seconds,core_uid=u.pw_uid,core_gid=u.pw_gid,
            guard=self.guard,ready=lambda:None)
        self.window.start()
        need(self.net.desired=={} and self.net.rules==set())

    def start_relay_before_ingress(self):
        with O.close_lock(self.t):
            need(self.guard() and self.net.desired=={} and not self.net.rules)
            I.newfile(O.MTLS,(self.t/"marker").read_bytes())
        self.start_unit(O.RELAY,self.users[2],["127.0.0.1:28080","127.0.0.1:28443",self.net.n["dst"]+":28444"])
        self.relay_started=True;need(self.guard())

    def start_ingress_last(self):
        self.start_unit(O.ING,self.users[1],["127.0.0.1:28080","127.0.0.1:28443","127.0.0.1:28445",self.net.n["dst"]+":28444"],metric=True)
        need(self.net.desired=={} and not self.net.rules)

    def close(self):
        failed=False
        if self.window:
            try:self.window.close()
            except Exception:failed=True
        if self.pointer:
            O.close_window(self.t)
        if failed:raise Stopped("persistent supervisor closure review")

    def run(self):
        self.preflight()
        try:
            self.armed=True;self.open_supervisor();self.install_profile()
            self.start_core();self.start_relay_before_ingress();self.start_ingress_last()
            need(self.guard())
            notify("READY=1\nSTATUS=Montara private persistent; empty admission")
            print("H44_PERSISTENT_READY=PASS EMPTY_ADMISSION NO_REPLAY",flush=True)
            while self.guard():
                self.step()
                if time.monotonic()>=self.next_watchdog:
                    notify("WATCHDOG=1");self.next_watchdog=time.monotonic()+30
            raise Stopped("persistent service authority expired or guard failed")
        except KeyboardInterrupt:pass
        except BaseException:
            if self.pointer and not os.path.lexists(self.t/"restart.block"):
                I.newfile(self.t/"restart.block",b"REVIEW\n")
            raise
        finally:self.close()

def close_current(path):
    # ExecStopPost runs after the main process has released the global lock.
    # No effects if preflight never published a generation.
    if not os.path.lexists(CURRENT):return
    need(path==START)
    try:
        release=C.document(private(SONG/"next/release.json"))
        t,ctx=current_context(None,release)
    except Exception:
        # Even with a damaged pointer, stop the exact origin units. Do not
        # guess ownership of firewall rules or restore a profile blindly.
        for unit in (O.ING,O.RELAY,O.CORE):
            try:I.run("systemctl","stop",unit,timeout=45)
            except Exception:pass
        raise
    if os.path.lexists(t/"closure.ok"):
        need(private(t/"closure.ok")==b"PASS\n")
        B.closed_units();I.h2_guard();I.validate_units()
        need(not O.listeners() and not os.path.lexists(O.CONF) and not os.path.lexists(O.W.PATH.parent))
        return
    O.close_window(t)

def seal_start(config_path,proof_path,expected_sha):
    # Separate closed action: only later, with external acceptance of the
    # exact integrated release and Edge evidence. Never start a service.
    I.closed_guard();I.root_private(PERSIST)
    need(not any(os.path.lexists(p) for p in (START,START_PIN,PROOF,CURRENT)))
    raw=private(config_path);proof_raw=private(proof_path)
    config,proof,start_sha=validate_start(raw,proof_raw,expected_sha)
    release=I.verify_slot();closed=O.read_profile()
    receipt=continuity(config,release,I.PROFILE.read_bytes())
    cf,origin=O.readback_authority(closed)
    from h44_first_renewal import accepted_baseline
    rotated=accepted_baseline(config["rotation_sha256"],release,receipt,closed,origin)
    logical=B.prior(rotated,closed["ca_sha256"],closed["db_identity"])
    with B.database(I.D/"db/core.sqlite") as db:need(B.logical(db)==logical)
    cert_bound=min(certificate_end(I.C/"core/client-ca.pem")-86400,
                   certificate_end(I.C/"core/server-ca.pem")-86400,
                   certificate_end(I.C/"core/server-leaf.pem")-300)
    proof_bound(config,proof,release,cf,cert_bound,int(time.time()))
    I.newfile(PROOF,proof_raw);I.newfile(START,raw)
    I.newfile(START_PIN,(start_sha+"\n").encode())
    need(read_start()[2]==start_sha)
    print("H44_PERSISTENT_START_SEALED=PASS CLOSED",flush=True)

def main():
    need(os.geteuid()==0 and __debug__ and I.song_recipe())
    os.umask(0o077)
    ap=argparse.ArgumentParser(allow_abbrev=False);ap.add_argument("mode",choices=("run","close","seal-start"))
    ap.add_argument("--config",type=Path,required=True);ap.add_argument("--proof",type=Path)
    ap.add_argument("--config-sha");a=ap.parse_args()
    if a.mode=="seal-start":need(a.proof is not None and C.digest(a.config_sha))
    else:need(a.config==START and a.proof is None and a.config_sha is None)
    fd=lock_global()
    try:
        if a.mode=="close":close_current(a.config);return
        if a.mode=="seal-start":seal_start(a.config,a.proof,a.config_sha);return
        signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
        signal.signal(signal.SIGHUP,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
        Host(a.config).run()
    finally:os.close(fd)

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt):
        print("H44_PERSISTENT=STOP_OR_CLOSED PRESERVE NO_REPLAY",file=sys.stderr,flush=True)
        raise SystemExit(1) from None
