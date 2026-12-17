"""Ordinary B host orchestration. Future authorized root operation only.
Uses the integrated supervisor/window runtime, existing units, lock, network
frontier and backup donor. No new daemon, CA, DB, privilege, or user IP prompt.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import pwd
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import tomllib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import h44_backup as B
import h44_install as I
import h44_admission_network as N
import h44_window_runtime as W
from h44_admission_supervisor import Stopped,public_ipv4

C,D,SLOT=I.C,I.D,I.SLOT
CORE,ING,RELAY=("montara-h43-"+n+".service" for n in ("core","ingress","relay"))
MARK,MTLS=B.MARKERS
CONF=C/"relay/h43-window-b.conf"
DROP=Path("/run/systemd/system/montara-h43-relay.service.d")
DROPFILE=DROP/"90-h44-b.conf"
PORTS={"28080","28443","28444","28445"}
WINDOW_SECONDS=3000
CUTOFF_SECONDS=3000
PLAN_KEYS={"schema","window_id","mode","candidate_sha256","slot_seal_sha256",
           "profile_sha256","unit_pins_sha256","prior","admission","edge","destination"}

def need(ok):
    if not ok:raise Stopped("H44 operation review; preserve state")

def sha(path):return I.sha(path)
def show(unit,prop):
    return I.run("systemctl","show",unit,"-p",prop,"--value",stdout=subprocess.PIPE,text=True,timeout=3).stdout.strip()
def sysactive(unit):
    return subprocess.run(["/usr/bin/systemctl","is-active","--quiet",unit],env=I.ENV,
                          timeout=3).returncode==0
def read_profile():
    u=pwd.getpwnam(B.USER)
    return B.read_json(I.PROFILE,u.pw_uid)
def private_plan(plan,release,closed_profile):
    need(type(plan) is dict and set(plan)==PLAN_KEYS and type(plan["schema"]) is int and plan["schema"]==1)
    need(B.uuid4(plan["window_id"]) and plan["mode"] in ("ordinary","provision","renewal"))
    need(plan["candidate_sha256"]==release["candidate_sha256"] and plan["slot_seal_sha256"]==release["slot_seal_sha256"])
    need(all(B.digest(plan[k]) for k in ("profile_sha256","unit_pins_sha256")))
    need(type(closed_profile) is dict and set(closed_profile)=={"environment","allowed_subjects",
        "authority_dir","ca_sha256","client_ca","server_cert","server_key","service_name","service_port",
        "remote_port","db_identity","close_at","authority_mode","trust_epoch"} and
         closed_profile["authority_mode"]=="private-beta-v1" and closed_profile["environment"]=="h43-physical" and closed_profile["close_at"]==0)
    t=closed_profile["trust_epoch"]
    need(type(t) is dict and set(t)=={"schema","epoch_id","policy","server_ca","server_ca_sha256"} and
         type(t["schema"]) is int and t["schema"]==1 and B.uuid4(t["epoch_id"]) and t["policy"]=="h44-180d-v1" and
         t["server_ca"]==str(C/"core/server-ca.pem") and B.digest(t["server_ca_sha256"]))
    subjects=closed_profile["allowed_subjects"]
    need(type(subjects) is list and len(subjects)==len(set(subjects))==2 and all(
        type(x) is str and 1<=len(x)<=255 and all(33<=ord(c)<=126 for c in x) for x in subjects))
    edge=plan["edge"]
    need(type(edge) is dict and set(edge)=={"proof_sha256","source_sha256","policy"} and
         B.digest(edge["proof_sha256"]) and B.digest(edge["source_sha256"]) and
         edge["policy"] in ("google-core-v1","access-retained-v1"))
    # Edge choice is explicit, never an automatic downgrade/fallback.
    # No actual Cloudflare verification is inferred from this JSON.
    if plan["mode"]=="provision":
        need(plan["admission"] is None and plan["destination"] is None)
    else:
        n=plan["destination"]
        need(type(n) is dict and set(n)=={"ipv4","interface"})
        public_ipv4(n["ipv4"])
        need(type(n["interface"]) is str and n["interface"]!="lo")
        a=plan["admission"]
        need(type(a) is dict and a.get("window_id")==plan["window_id"])
        _,plans=W.load_plan({**closed_profile,"close_at":int(time.time())+WINDOW_SECONDS,"admission":a},a,int(time.time())+WINDOW_SECONDS-1)
        need((plan["mode"]=="renewal" and len(plans)==1 and plans[0].mode=="renewal") or
             (plan["mode"]=="ordinary" and all(q.mode in ("initial","existing") for q in plans)))
    return plan

def epoch_fence(plan,release,closed,record,done):
    need(type(record) is dict and set(record)=={"schema","epoch_id","policy","candidate_sha256","slot_seal_sha256","previous","baseline","renewal"} and record["schema"]==1 and record["policy"]=="h44-180d-v1")
    need(record["epoch_id"]==closed["trust_epoch"]["epoch_id"] and record["candidate_sha256"]==release["candidate_sha256"] and record["slot_seal_sha256"]==release["slot_seal_sha256"])
    if plan["mode"]=="renewal":
        need(done is None and plan["prior"]==record["baseline"] and plan["admission"]["plans"]==[record["renewal"]])
    else:
        need(type(done) is dict and set(done)=={"schema","epoch_id","window_id","candidate_sha256","state","hello_verified","closed","status_sha256","baseline"} and done["schema"]==1 and B.uuid4(done["window_id"]) and B.digest(done["status_sha256"]) and done["candidate_sha256"]==release["candidate_sha256"] and done["epoch_id"]==record["epoch_id"] and done["state"]=="confirmed" and done["hello_verified"] is True and done["closed"] is True)
        need(type(done["baseline"]) is dict and set(done["baseline"])=={"name","manifest_sha256"} and done["baseline"]["name"]=="after-h44-"+done["window_id"] and B.digest(done["baseline"]["manifest_sha256"]))

def readback_authority(profile):
    """Reuse exact independent authority pins, not any browser assertions."""
    u=pwd.getpwnam(B.USER)
    a=B.read_json(C/"pins/authority-ca.json")
    dbpin=B.read_json(C/"pins/authority-db.json")
    cf=B.read_json(C/"pins/cloudflare.json")
    legacy=B.read_json(Path("/etc/montara-wan/pins/authority-ca.json"))
    need(a=={k:dbpin[k] for k in ("client_ca_sha256","server_ca_sha256","server_leaf_sha256")})
    need(a["client_ca_sha256"]!=a["server_ca_sha256"] and not
         {a["client_ca_sha256"],a["server_ca_sha256"]}&{legacy["client_ca_sha256"],legacy["server_ca_sha256"]})
    for key,name,margin in (("client_ca_sha256","client-ca.pem",WINDOW_SECONDS+86400),
                             ("server_ca_sha256","server-ca.pem",WINDOW_SECONDS+86400),
                             ("server_leaf_sha256","server-leaf.pem",WINDOW_SECONDS+300)):
        p=C/"core"/name;B.check(p,u.pw_uid,0o600)
        need(hashlib.sha256(ssl.PEM_cert_to_DER_cert(p.read_text())).hexdigest()==a[key])
        I.run("openssl","x509","-in",str(p),"-noout","-checkend",str(margin),
              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    need(profile["trust_epoch"]["server_ca_sha256"]==a["server_ca_sha256"] and profile["trust_epoch"]["server_ca"]==str(C/"core/server-ca.pem"))
    need(profile["ca_sha256"]==a["client_ca_sha256"] and profile["db_identity"]==dbpin["db_identity"] and
         dbpin["environment"]=="h43-physical")
    need(profile["authority_dir"]==str(D/"authority") and profile["client_ca"]==str(C/"core/client-ca.pem") and
         profile["server_cert"]==str(C/"core/server-leaf.pem") and profile["server_key"]==str(C/"core/server-leaf.key"))
    need(profile["service_name"]==dbpin["service_name"]=="montara-wan-pilot.invalid" and
         profile["service_port"]==dbpin["service_port"]==28444 and profile["remote_port"]==dbpin["remote_port"]==28443)
    db=D/"db/core.sqlite";s=B.check(db,u.pw_uid,0o600)
    need([s.st_dev,s.st_ino]==profile["db_identity"])
    B.check(C/"core/core.toml",u.pw_uid,0o600)
    cfg=tomllib.loads((C/"core/core.toml").read_text())
    need(set(cfg)=={"http","storage","oidc"} and cfg["http"]=={"port":28080})
    need(cfg["storage"]=={"sqlite_path":str(db),"media_root":str(D/"media"),
          "workspace_root":str(D/"work"),"artifact_root":str(D/"artifacts")})
    o=cfg["oidc"];need(o["issuer"]=="https://accounts.google.com" and o["client_secret_file"]==str(C/"core/client-secret"))
    need(hashlib.sha256(o["public_origin"].encode("ascii")).hexdigest()==cf["origin_sha256"])
    return cf,o["public_origin"]

def verify_edge_proof(path,plan,cf):
    # External proof by Alfred/QA and explicit FER/JM authorization, root-only.
    # A self-asserted status or header does not prove exclusivity.
    I.root_file(path,0o600);need(sha(path)==plan["edge"]["proof_sha256"])
    proof=B.read_json(path)
    need(type(proof) is dict and set(proof)=={"schema","status","window_id","mode","policy","edge_source_sha256",
         "origin_sha256","tunnel_sha256","valid_until"})
    need(proof["schema"]==1 and proof["status"]=="VERIFIED_EXCLUSIVE_INGRESS" and
         proof["window_id"]==plan["window_id"] and proof["mode"]==plan["mode"] and
         proof["policy"]==plan["edge"]["policy"] and proof["edge_source_sha256"]==plan["edge"]["source_sha256"])
    need(proof["origin_sha256"]==cf["origin_sha256"] and proof["tunnel_sha256"]==cf["tunnel_sha256"] and
         type(proof["valid_until"]) is int and proof["valid_until"]>=int(time.time())+WINDOW_SECONDS)
    return proof

def units_and_frontier(*,promoted=False):
    I.closed_guard()
    need(I.exec_start(SLOT) in I.UNIT.read_text().splitlines())
    need(I.run("timedatectl","show","-p","NTPSynchronized","--value",stdout=subprocess.PIPE,text=True).stdout.strip()=="yes")
    users=[pwd.getpwnam(n) for n in ("montara-wan-core","montara-wan-ingress","montara-wan-relay")]
    need(all(u.pw_uid>0 for u in users) and len({u.pw_uid for u in users})==3)
    for service,user in zip((CORE,ING,RELAY),users):
        for key,value in (("User",user.pw_name),("Group",user.pw_name),("Restart","no"),("NoNewPrivileges","yes")):
            need(show(service,key)==value)
        need(show(service,"RuntimeMaxUSec") in (("infinity",) if promoted else ("1h 30min","90min")))
    need("AF_UNIX" in show(CORE,"RestrictAddressFamilies").split())
    status=N.run("ufw","status","verbose")
    need("Status: active" in status.splitlines() and "Default: deny (incoming), allow (outgoing)" in status)
    return users

def listeners():
    out=I.run("ss","-H","-ltn",stdout=subprocess.PIPE,text=True).stdout
    return sorted(x.split()[3] for x in out.splitlines() if len(x.split())>=5 and x.split()[3].rsplit(":",1)[-1] in PORTS)
def no_live_connections():
    end=time.monotonic()+8
    while True:
        rows=[x.split() for x in I.run("ss","-H","-tan",stdout=subprocess.PIPE,text=True).stdout.splitlines()]
        live=[x for x in rows if len(x)>=5 and x[0] not in ("TIME-WAIT","CLOSE") and
              any(y.rsplit(":",1)[-1] in PORTS for y in x[3:5])]
        if not live:return
        need(time.monotonic()<end);time.sleep(.2)

def proc_identity(pid,uid):
    p=Path("/proc")/str(pid)
    raw=(p/"stat").read_text();tail=raw[raw.rfind(")")+2:].split()
    need(tail[0] not in ("Z","X"))
    fields={k:v.split() for k,v in (x.split(":",1) for x in (p/"status").read_text().splitlines() if ":" in x)}
    need(fields["Uid"]==[str(uid)]*4 and fields["NoNewPrivs"]==["1"])
    need(all(int(fields[k][0],16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb")))
    return (pid,uid,tail[19])

def alive(identity):
    try:return proc_identity(identity[0],identity[1])==identity
    except (OSError,ValueError,KeyError,IndexError,Stopped):return False

def wait_ready(unit,uid,expected,metric=False,health=False):
    import http.client
    end=time.monotonic()+25
    while time.monotonic()<end:
        pid=int(show(unit,"MainPID"))
        if pid<=0:raise Stopped("service exited")
        if listeners()==sorted(expected):
            try:
                if metric or health:
                    conn=http.client.HTTPConnection("127.0.0.1",28445 if metric else 28080,timeout=2)
                    try:
                        conn.request("GET","/ready" if metric else "/health")
                        response=conn.getresponse();raw=response.read(4096)
                        if response.status!=200 or (health and json.loads(raw)!={"status":"ok"}):
                            time.sleep(.2);continue
                    finally:conn.close()
                return proc_identity(pid,uid)
            except OSError:pass
        time.sleep(.2)
    raise Stopped("service readiness review")

@contextlib.contextmanager
def close_lock(t,seconds=30):
    fd=os.open(t/"close.lock",os.O_RDWR|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600)
        end=time.monotonic()+seconds
        while True:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);break
            except BlockingIOError:
                need(time.monotonic()<end);time.sleep(.05)
        yield
    finally:os.close(fd)

@contextlib.contextmanager
def cutoff_lock(t):
    acquired=False
    try:
        with close_lock(t):
            acquired=True
            yield
    except Exception:
        if not acquired:
            for unit in (RELAY,ING,CORE):
                try:I.run("systemctl","stop",unit,timeout=20,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                except Exception:pass
            print("H44_CUTOFF_LOCK=REVIEW ORIGIN_STOP_ATTEMPTED NO_REOPEN",flush=True)
        raise

def relay_material(t,destination):
    p=Path("/opt/montara-wan/stage/recipe/nginx.conf.in")
    I.root_file(p)
    raw=p.read_bytes()
    need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="462b56d4af14c00e276ebe4722b16535b67d0e91")
    closed=raw.decode()
    for k,v in {"MODULE":"/opt/montara-wan/nginx/modules/ngx_stream_module.so",
                "RUN_DIR":"/run/montara-h43-relay","LISTEN_IP":"127.0.0.1","LISTEN_PORT":"28444","CORE_PORT":"28443"}.items():
        closed=closed.replace("@"+k+"@",v)
    need("@" not in closed and (C/"relay/closed.conf").read_text()==closed)
    old="listen 127.0.0.1:28444 backlog=16;"
    need(closed.count(old)==1)
    I.newfile(t/"relay.conf",closed.replace(old,"listen "+destination+":28444 backlog=16;",1).encode())
    cmd="/opt/montara-wan/nginx/bin/nginx -e stderr -p /run/montara-h43-relay -c "+str(CONF)
    drop="[Unit]\nConditionPathExists="+str(MTLS)+"\n[Service]\nExecStart=\nExecStartPre="+cmd+" -t\nExecStart="+cmd+"\n"
    I.newfile(t/"relay-dropin",drop.encode())

def exact_profile(t,open_window):
    u=pwd.getpwnam(B.USER)
    B.check(I.PROFILE,u.pw_uid,0o600)
    closed=(t/"profile.closed").read_bytes();opened=(t/"profile.open").read_bytes()
    current=I.PROFILE.read_bytes()
    if open_window:
        need(current==closed)
        I.atomic(I.PROFILE,opened,u.pw_uid,u.pw_gid)
    else:
        need(current in (closed,opened))
        if current==opened:I.atomic(I.PROFILE,closed,u.pw_uid,u.pw_gid)

def close_window(t):
    """Independent systemd timer or manual close; same lock and own journal.
    All steps attempt closure even after a prior failure. No automatic replay.
    """
    I.root_private(t)
    need(t.parent==Path("/root") and t.name.startswith("montara-h44-window."))
    ctx=B.read_json(t/"context.json")
    plan=ctx["plan"];window_id=plan["window_id"]
    result=[]
    def attempt(fn):
        try:fn()
        except Exception as e:result.append(type(e).__name__)
    # Fence new effects before lock acquisition. If a command stalls under
    # the lock, stop origins independently; do not retire ambiguous rules.
    (t/"closing").touch(mode=0o600,exist_ok=True)
    with cutoff_lock(t):
        has_net=os.path.lexists(t/"h44-baseline.json")
        if has_net:attempt(lambda:N.RootNetwork.for_closure(t).deny())
        def clear_marker(p):
            if os.path.lexists(p):
                I.root_file(p,0o600);need(p.read_bytes()==(t/"marker").read_bytes());p.unlink()
        for p in (MTLS,MARK):attempt(lambda p=p:clear_marker(p))
        for unit in (RELAY,ING,CORE):
            attempt(lambda unit=unit:I.run("systemctl","stop",unit,timeout=20,
                                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL))
        closed=False
        try:B.closed_units();no_live_connections();closed=True
        except Exception as e:result.append(type(e).__name__)
        if closed:
            attempt(lambda:exact_profile(t,False))
            if has_net:attempt(lambda:W.retire_network_only(t))
            else:
                # A partially armed socket without a valid journal is a review.
                attempt(lambda:need(not os.path.lexists(W.PATH.parent)))
            def clear_relay():
                if os.path.lexists(CONF):
                    I.root_file(CONF);need(CONF.read_bytes()==(t/"relay.conf").read_bytes());CONF.unlink()
                if os.path.lexists(DROP):
                    need(DROP.resolve()==DROP and DROP.stat().st_uid==0 and set(p.name for p in DROP.iterdir())=={DROPFILE.name})
                    I.root_file(DROPFILE);need(DROPFILE.read_bytes()==(t/"relay-dropin").read_bytes())
                    DROPFILE.unlink();DROP.rmdir()
                    I.run("systemctl","daemon-reload",timeout=30)
            attempt(clear_relay)
        def final_network():
            initial=W._private_json(t/"network.before",2*1024*1024)
            need(N.clean(N.nft_all())==initial["nft"] and N.ipt_save()==initial["v4"] and
                 N.ipt_save(6)==initial["v6"] and N.ufw_added()==initial["ufw"])
            I.h2_guard();I.validate_units()
        attempt(final_network)
        # Snapshot even if a separate network/history check requires review,
        # provided actual services/markers are closed and source inode/CA match.
        if closed:
            def backup_after():
                before=B.BK/("before-h44-"+window_id);after=B.BK/("after-h44-"+window_id)
                profile=json.loads((t/"profile.closed").read_bytes())
                pin,ident=profile["ca_sha256"],profile["db_identity"]
                if not os.path.lexists(t/"backup-after.ok"):
                    B.snapshot(t,SLOT,window_id,"after",pin,ident,policy=profile["trust_epoch"]["policy"])
                    I.newfile(t/"backup-after.ok",b"PASS\n")
                else:
                    need((t/"backup-after.ok").read_bytes()==b"PASS\n")
                    B.checked_snapshot(after,pin,ident)
                if not os.path.lexists(t/"history-after.status"):
                    status="REVIEW"
                    try:
                        p=B.read_json(t/"context.json")["plan"]
                        status=B.renewal_history(before,after,profile,p["admission"]) if p["mode"]=="renewal" else B.history(before,after,profile)
                    except Exception:pass
                    I.newfile(t/"history-after.status",(status+"\n").encode())
                # History is separate from network closure and backup.
                need((t/"history-after.status").read_bytes()==b"PASS\n")
            attempt(backup_after)
        if result:
            print("H44_WINDOW_CLOSURE=REVIEW PRESERVE NO_REOPEN",flush=True)
            raise Stopped("closure review")
        if not os.path.lexists(t/"closure.ok"):I.newfile(t/"closure.ok",b"PASS\n")
        print("H44_WINDOW_CLOSURE=PASS NETWORK_SERVICES_PROFILE_BACKUP_HISTORY H2_UNCHANGED",flush=True)

class Host:
    def __init__(self,plan_path,edge_path):
        self.plan_path,self.edge_path=plan_path,edge_path
        self.t=None;self.window=None;self.pids=[];self.armed=False
        self.profile_open=False;self.relay_started=False;self.deadline=None;self.timer=None
        self.failure=False
    def preflight(self):
        release=I.verify_slot()
        I.root_private(self.plan_path.parent);I.root_private(self.edge_path.parent)
        I.root_file(C/"pins/h44-promotion/complete",0o600)
        need((C/"pins/h44-promotion/complete").read_bytes()==b"PASS\n")
        epoch_record=B.read_json(C/"pins/h44-promotion/epoch.json")
        p=B.read_json(self.plan_path)
        closed=read_profile()
        self.plan=private_plan(p,release,closed);self.closed=closed
        done_path=C/"pins/h44-promotion/renewal-complete.json"
        done=B.read_json(done_path) if os.path.lexists(done_path) else None
        epoch_fence(p,release,closed,epoch_record,done)
        need(sha(I.PROFILE)==p["profile_sha256"] and sha(I.UNIT_PINS)==p["unit_pins_sha256"])
        self.users=units_and_frontier()
        need(not listeners() and not os.path.lexists(CONF))
        cf,origin=readback_authority(closed)
        self.deadline=int(time.time())+WINDOW_SECONDS
        self.mono_end=time.monotonic()+WINDOW_SECONDS
        self.proof=verify_edge_proof(self.edge_path,p,cf)
        self.prepare_window(p,closed,origin)

    def prepare_window(self,p,closed,origin):
        # Shared closed backup/network preparation; no origin or rule opened.
        self.t=Path(tempfile.mkdtemp(prefix="montara-h44-window.",dir="/root"))
        I.newfile(self.t/"close.lock",b"")
        I.newfile(self.t/"marker",(p["window_id"]+"\n").encode())
        I.newfile(self.t/"profile.closed",I.PROFILE.read_bytes())
        n=p["destination"]
        self.net=N.RootNetwork(workdir=self.t,destination=n["ipv4"],interface=n["interface"],
              ingress_uid=self.users[1].pw_uid,relay_uid=self.users[2].pw_uid,guard=self.guard) if n is not None else None
        # The exact base verifier uses only ingress/relay UIDs in base rules.
        nbase=self.net.n if self.net else {"iu":self.users[1].pw_uid,"ru":self.users[2].pw_uid}
        N.base_check(N.nft_table(),nbase);N.preflight_hooks(N.nft_all())
        I.newfile(self.t/"network.before",I.enc({"nft":N.clean(N.nft_all()),"v4":N.ipt_save(),"v6":N.ipt_save(6),"ufw":N.ufw_added()}))
        prior=B.prior(p["prior"],closed["ca_sha256"],closed["db_identity"])
        with B.database(D/"db/core.sqlite") as db:
            need(B.logical(db)==prior)
            B.cohort_and_plan(db,closed,p["admission"],self.deadline,p["mode"],origin)
        B.snapshot(self.t,SLOT,p["window_id"],"before",closed["ca_sha256"],closed["db_identity"],prior,policy=closed["trust_epoch"]["policy"])
        if self.net:relay_material(self.t,n["ipv4"])
        # No user IP has been supplied and no rule/listener changed.
        print("H44_CLOSED_PREFLIGHT_BACKUP=PASS",flush=True)
    def opened_profile(self):
        profile={**self.closed,"close_at":self.deadline}
        if self.plan["mode"] in ("ordinary","renewal"):profile["admission"]=self.plan["admission"]
        return profile

    def arm_cutoff(self):
        # Common Core/supervisor cutoff. No mismatch between pending TTL and root cutoff.
        remaining=math.floor(min(self.deadline-time.time(),self.mono_end-time.monotonic(),CUTOFF_SECONDS))
        need(remaining>90 and self.proof["valid_until"]>=self.deadline)
        open_profile=self.opened_profile()
        I.newfile(self.t/"profile.open",I.enc(open_profile))
        I.newfile(self.t/"context.json",I.enc({"schema":1,"plan":self.plan,"deadline":self.deadline}))
        self.timer="montara-h44-cutoff-"+self.plan["window_id"]
        # Arm before first effect. Independent timer has no network listener.
        self.armed=True
        I.run("systemd-run","--unit="+self.timer,"--on-active="+str(remaining)+"s",
              "--timer-property=AccuracySec=1s","/usr/bin/python3","-I","-B",str(HERE/"h44_operation.py"),
              "close","--workdir",str(self.t),timeout=15,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        need(sysactive(self.timer+".timer"))
    def guard(self):
        try:
            if not (self.armed and self.deadline is not None and time.time()<self.deadline and
                 time.monotonic()<self.mono_end and not os.path.lexists(self.t/"closing") and
                 sysactive(self.timer+".timer") and all(alive(p) for p in self.pids)):
                return False
            if self.profile_open:
                return (I.PROFILE.read_bytes()==(self.t/"profile.open").read_bytes() and
                        MARK.read_bytes()==(self.t/"marker").read_bytes() and
                        (not self.relay_started or MTLS.read_bytes()==(self.t/"marker").read_bytes()))
            return True
        except Exception:return False
    def open_supervisor(self):
        need(self.net is not None)
        profile=json.loads((self.t/"profile.open").read_bytes())
        window,plans=W.load_plan(profile,self.plan["admission"],self.deadline)
        u=self.users[0]
        self.window=W.Window(workdir=self.t,network=self.net,plans=plans,window_id=window,cutoff=self.deadline,
                 core_uid=u.pw_uid,core_gid=u.pw_gid,guard=self.guard,ready=lambda:None)
        self.window.start()
        need(self.net.desired=={} and self.net.rules==set())
    def install_profile(self):
        with close_lock(self.t):
            need(self.guard())
            exact_profile(self.t,True)
            I.newfile(MARK,(self.t/"marker").read_bytes())
            self.profile_open=True
            if self.net:
                g=self.users[2].pw_gid
                I.newfile(CONF,(self.t/"relay.conf").read_bytes(),0o440);os.chown(CONF,0,g)
                DROP.mkdir(mode=0o755)
                I.newfile(DROPFILE,(self.t/"relay-dropin").read_bytes(),0o644)
                I.run("systemctl","daemon-reload",timeout=30)
    def start_unit(self,unit,user,expected,**kw):
        with close_lock(self.t):
            need(self.guard() and self.deadline-time.time()>90)
            I.run("systemctl","start",unit,timeout=15,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        # Do not hold the cutoff lock while awaiting network readiness.
        identity=wait_ready(unit,user.pw_uid,expected,**kw)
        self.pids.append(identity)
        need(self.guard())
    def start_core(self):
        self.start_unit(CORE,self.users[0],["127.0.0.1:28080","127.0.0.1:28443"],health=True)
        # Real local ACL, not a header or just a unit file assertion.
        I.run("runuser","-u","montara-wan-ingress","--","/usr/bin/curl","--noproxy","*","-fsS","--max-time","3",
              "http://127.0.0.1:28080/health",stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        bad=subprocess.run(["/usr/sbin/runuser","-u","nobody","--","/usr/bin/curl","--noproxy","*","-sS","--max-time","2",
              "http://127.0.0.1:28080/health"],env=I.ENV,timeout=4,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        need(bad.returncode!=0)
    def start_ingress(self):
        self.start_unit(ING,self.users[1],["127.0.0.1:28080","127.0.0.1:28443","127.0.0.1:28445"],metric=True)
    def start_relay(self):
        with close_lock(self.t):
            need(self.guard() and self.net.desired=={} and not self.net.rules)
            I.newfile(MTLS,(self.t/"marker").read_bytes())
        self.start_unit(RELAY,self.users[2],["127.0.0.1:28080","127.0.0.1:28443","127.0.0.1:28445",
                                           self.net.n["dst"]+":28444"])
        self.relay_started=True
        need(self.guard() and self.net.desired=={} and not self.net.rules)
    def ready(self):
        need(self.guard())
        # Alfred alone enables the reviewed Edge policy after this marker.
        # Provisioning: browser only, relay never started. Ordinary: no lease
        # before the actual authenticated, consented admission event.
        print("H44_WINDOW_READY="+("ORDINARY_EMPTY_ADMISSION" if self.net else "PROVISION_WEB_ONLY"),flush=True)
    def step(self):
        if self.window:self.window.server.step()
        else:time.sleep(.25)
    def close(self):
        if self.window:
            try:self.window.close()
            except Exception:self.failure=True
        if self.armed:
            close_window(self.t)
            # Never disarm independent cutoff before full closure readback.
            I.run("systemctl","stop",self.timer+".timer",timeout=15,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            need(not sysactive(self.timer+".timer"))
        if self.failure:raise Stopped("supervisor closure review")

def orchestrate(host):
    host.preflight()
    ready=False
    try:
        host.arm_cutoff()
        ordinary=host.plan["mode"] in ("ordinary","renewal")
        if ordinary:host.open_supervisor()
        host.install_profile()
        host.start_core()
        host.start_ingress()
        if ordinary:host.start_relay()
        host.ready();ready=True
        while host.guard():host.step()
        raise Stopped("window ended or service stopped")
    except KeyboardInterrupt:
        if not ready:raise
        # Operator INT is only a request to close, not audiovisual acceptance.
    finally:host.close()
    print("H44_ATTENDED_CLOSE=PASS HUMAN_RESULT_SEPARATE",flush=True)

def main():
    need(os.geteuid()==0 and __debug__)
    os.umask(0o077)
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument("mode",choices=("run","close"))
    p.add_argument("--approval");p.add_argument("--plan",type=Path);p.add_argument("--edge-proof",type=Path)
    p.add_argument("--workdir",type=Path)
    a=p.parse_args()
    if a.mode=="close":
        need(a.workdir is not None and a.plan is None and a.edge_proof is None and a.approval is None)
        close_window(a.workdir);return
    need(a.approval=="FER_JM_H44_EPOCH_WINDOW_APPROVED" and a.plan is not None and a.edge_proof is not None and a.workdir is None)
    fd=os.open(I.LOCK,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and st.st_mode&0o022==0)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        # SIGTERM follows the same finally path. SIGKILL still leaves cutoff.
        def stop(*_):raise Stopped("emergency signal")
        signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGHUP,stop)
        orchestrate(Host(a.plan,a.edge_proof))
    finally:os.close(fd)
if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt):
        print("H44_OPERATION=STOP_OR_CLOSED PRESERVE NO_RETRY",file=sys.stderr,flush=True)
        raise SystemExit(1) from None
