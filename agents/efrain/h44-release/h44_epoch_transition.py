"""Integrated closed epoch transition. Requires a later explicit operator GO.
Reuses existing slot, locks, backup donor, unit pin and Core policy.
No call to old initialize, no DB writes, no listener, no rollback/restore.
"""
import argparse,fcntl,hashlib,json,os,pwd,re,shutil,ssl,stat,subprocess,sys,time,tomllib
from pathlib import Path
import h44_install as I
import h44_backup as B
import h44_operation as O
import h44_admission_network as N
import h44_window_runtime as W

C,D=I.C,I.D
J=C/"pins/h44-promotion"
POLICY="h44-180d-v1"
APPROVAL="FER_JM_H44_EPOCH_TRANSITION_APPROVED"
FINAL_APPROVAL="FER_JM_H44_RENEWAL_CLOSED_ACCEPTED"
def need(ok):
    if not ok:raise RuntimeError("epoch transition refused; preserve closed state")
def mark(x):print(x,flush=True)
def digest(b):return hashlib.sha256(b).hexdigest()
def present(p):return os.path.lexists(p)
def read(p,uid,gid,mode):
    s=p.lstat()
    need(p.resolve(strict=True)==p and stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_gid==gid and
         s.st_nlink==1 and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=64*1024**2)
    raw=p.read_bytes();z=p.lstat();need((z.st_ino,z.st_dev,z.st_size,z.st_mtime_ns)==(s.st_ino,s.st_dev,s.st_size,s.st_mtime_ns) and len(raw)==s.st_size)
    return raw
def exclusive(p,raw,uid,gid,mode):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:
        os.fchown(f.fileno(),uid,gid);os.fchmod(f.fileno(),mode)
        f.write(raw);f.flush();os.fsync(f.fileno())
    I.fsync_dir(p.parent)
def publish(p,old,new,uid,gid,mode):
    """Only exact old -> new or already complete. Never overwrite unknown bytes."""
    current=read(p,uid,gid,mode);pending=p.with_name("."+p.name+".h44-epoch-new")
    if current==new:
        need(not present(pending));return False
    need(current==old)
    if present(pending):need(read(pending,uid,gid,mode)==new)
    else:exclusive(pending,new,uid,gid,mode)
    need(read(p,uid,gid,mode)==old)
    os.replace(pending,p);I.fsync_dir(p.parent)
    need(read(p,uid,gid,mode)==new)
    return True
def epoch_plan(p,release,old):
    keys={"schema","epoch_id","policy","candidate_sha256","slot_seal_sha256","prior","profile_sha256","unit_pins_sha256","subjects","renewal"}
    need(type(p) is dict and set(p)==keys and type(p["schema"]) is int and p["schema"]==1)
    need(p["policy"]==POLICY and B.uuid4(p["epoch_id"]) and p["candidate_sha256"]==release["candidate_sha256"] and p["slot_seal_sha256"]==release["slot_seal_sha256"])
    need(type(p["prior"]) is dict and set(p["prior"])=={"name","manifest_sha256"} and p["prior"]["name"]=="after-08" and B.digest(p["prior"]["manifest_sha256"]))
    need(B.digest(p["profile_sha256"]) and B.digest(p["unit_pins_sha256"]))
    q=p["renewal"];need(type(q) is dict and set(q)=={"owner","project","association_id","mode","device_id","predecessor","epoch_id"})
    need(q["mode"]=="renewal" and q["epoch_id"]==p["epoch_id"] and all(B.uuid4(q[k]) for k in ("owner","project","association_id","device_id")) and B.digest(q["predecessor"]))
    # Existing promotion_delta checks exact old profile and subjects and old unit.
    need(type(old) is dict and old["close_at"]==0 and len(old["allowed_subjects"])==1)
    return q
def private_doc(p,expected):
    I.root_private(p.parent);I.root_file(p,0o600)
    need(B.digest(expected) and I.sha(p)==expected)
    return B.read_json(p)
def network():
    return N.clean(N.nft_all()),N.ipt_save(),N.ipt_save(6),N.ufw_added(),N.run("ufw","status","verbose")
def der(pem):return digest(ssl.PEM_cert_to_DER_cert(pem.decode("ascii")))
def material(stage,core):
    """One offline transient, no old state/credentials/network accessible."""
    need(stage.parent==D and not present(stage))
    stage.mkdir(mode=0o700);os.chown(stage,core.pw_uid,core.pw_gid)
    hidden="/opt/montara-pilot /etc/montara-pilot /var/lib/montara-pilot /var/lib/montara-v2-backups /etc/montara-wan /var/lib/montara-wan /var/lib/montara-wan-backups /etc/montara-h43 /var/lib/montara-h43-backups "+\
           " ".join(str(D/n) for n in ("db","authority","media","work","artifacts"))
    cmd=["systemd-run","--quiet","--wait","--collect","--pipe","-p","User="+I.CORE,"-p","Group="+I.CORE,
         "-p","UMask=0077","-p","NoNewPrivileges=yes","-p","CapabilityBoundingSet=","-p","AmbientCapabilities=",
         "-p","ProtectSystem=strict","-p","ProtectHome=yes","-p","PrivateTmp=yes","-p","PrivateDevices=yes","-p","PrivateNetwork=yes",
         "-p","RestrictSUIDSGID=yes","-p","RuntimeMaxSec=45s","-p","MemoryMax=512M","-p","TasksMax=32",
         "-p","InaccessiblePaths="+hidden,"-p","ReadWritePaths="+str(stage),
         "/usr/bin/env","-i","PATH=/usr/bin:/bin","LC_ALL=C.UTF-8","HOME=/nonexistent",
         str(I.SLOT/"venv/bin/python"),"-I","-B","-",str(I.SLOT),str(stage),POLICY]
    mark("H44_EPOCH_MATERIAL_STAGE=BEGIN OFFLINE_UID_CORE")
    import threading
    stop=threading.Event()
    def heartbeat():
        start=time.monotonic()
        while not stop.wait(5):mark("H44_EPOCH_MATERIAL_PROGRESS elapsed_s="+str(int(time.monotonic()-start)))
    thread=threading.Thread(target=heartbeat,daemon=True);thread.start()
    try:
        with (J/"material-private.log").open("xb") as log:
            I.run(*cmd,input=(I.HERE/"h44_epoch_material.py").read_bytes(),stdout=log,stderr=log,timeout=60)
    finally:stop.set();thread.join()
    need((J/"material-private.log").read_bytes().splitlines().count(b"H44_NEW_EPOCH_MATERIAL=PASS CORE_POLICY_EXACT NO_STATE NO_LISTENER")==1)
    expected={"authority","client-ca.pem","server-ca.pem","server-ca.key","server-leaf.pem","server-leaf.key","pins.json"}
    need({p.name for p in stage.iterdir()}==expected)
    B.check(stage,core.pw_uid,0o700,True);B.check(stage/"authority",core.pw_uid,0o700,True)
    need({p.name for p in (stage/"authority").iterdir()}=={"authority.json"})
    names=expected-{"authority"}|{"authority/authority.json"}
    raw={n:read(stage/n,core.pw_uid,core.pw_gid,0o600) for n in names}
    pins=json.loads(raw["pins.json"])
    need(pins=={"client_ca_sha256":der(raw["client-ca.pem"]),"server_ca_sha256":der(raw["server-ca.pem"]),"server_leaf_sha256":der(raw["server-leaf.pem"])})
    need(len(set(pins.values()))==3 and der(json.loads(raw["authority/authority.json"])["certificate"].encode("ascii"))==pins["client_ca_sha256"])
    # Do not leave a second selectable key directory under the service UID.
    # Preserve it intact in root-private journal (same filesystem, no cleanup).
    need(stage.stat().st_dev==J.stat().st_dev and not present(J/"material"))
    for p in (*stage.rglob("*"),stage):os.chown(p,0,0,follow_symlinks=False)
    os.rename(stage,J/"material");I.fsync_dir(D);I.fsync_dir(J)
    return pins,raw
def transition(path,expected):
    I.closed_guard();release=I.verify_slot()
    core=pwd.getpwnam(I.CORE);uid,gid=core.pw_uid,core.pw_gid
    need(not present(J) and not O.listeners())
    O.no_live_connections()
    need(I.run("timedatectl","show","-p","NTPSynchronized","--value",stdout=subprocess.PIPE,text=True).stdout.strip()=="yes")
    users=[pwd.getpwnam(n) for n in ("montara-wan-ingress","montara-wan-relay")]
    N.base_check(N.nft_table(),{"iu":users[0].pw_uid,"ru":users[1].pw_uid});N.preflight_hooks(N.nft_all())
    net=network()
    p=private_doc(path,expected)
    old=json.loads(read(I.PROFILE,uid,gid,0o600))
    q=epoch_plan(p,release,old)
    need(I.sha(I.PROFILE)==p["profile_sha256"] and I.sha(I.UNIT_PINS)==p["unit_pins_sha256"])
    closed,newunit=I.promotion_delta(old,I.UNIT.read_text(),p["subjects"])
    closed["trust_epoch"]={"schema":1,"epoch_id":p["epoch_id"],"policy":POLICY,"server_ca":str(C/"core/server-ca.pem"),"server_ca_sha256":""}
    oldca=B.read_json(C/"pins/authority-ca.json");dbpin=B.read_json(C/"pins/authority-db.json")
    need(oldca=={k:dbpin[k] for k in ("client_ca_sha256","server_ca_sha256","server_leaf_sha256")} and old["ca_sha256"]==oldca["client_ca_sha256"] and old["db_identity"]==dbpin["db_identity"])
    for k,n in (("client_ca_sha256","client-ca.pem"),("server_ca_sha256","server-ca.pem"),("server_leaf_sha256","server-leaf.pem")):
        need(der(read(C/"core"/n,uid,gid,0o600))==oldca[k])
    auth=D/"authority/authority.json";need(der(json.loads(read(auth,uid,gid,0o600))["certificate"].encode("ascii"))==oldca["client_ca_sha256"])
    db=D/"db/core.sqlite";s=B.check(db,uid,0o600)
    need(old["db_identity"]==[s.st_dev,s.st_ino] and not any(present(str(db)+x) for x in ("-wal","-shm","-journal")))
    prior=B.prior(p["prior"],old["ca_sha256"],old["db_identity"])
    cfg=tomllib.loads(read(C/"core/core.toml",uid,gid,0o600).decode())
    origin=cfg["oidc"]["public_origin"];cf=B.read_json(C/"pins/cloudflare.json")
    need(digest(origin.encode("ascii"))==cf["origin_sha256"])
    with B.database(db) as conn:
        B.healthy(conn);need(B.logical(conn)==prior)
        need(conn.execute("SELECT issuer,subject,account_id FROM oidc_identities").fetchall()==[("https://accounts.google.com",old["allowed_subjects"][0],q["owner"])])
        B.cohort_and_plan(conn,closed,{"plans":[q]},int(time.time())+3000,"renewal",origin)
    # No ordinary old credential authorization; only historical identity check.
    before=B.BK/"after-08";newbaseline=B.BK/("after-h44-"+p["epoch_id"])
    need(not present(newbaseline) and shutil.disk_usage(D).free>=20736*1024**2 and D.stat().st_dev==J.parent.stat().st_dev)
    preserved=(I.sha(db),s.st_dev,s.st_ino,I.sha(before/"snapshot.json"),I.sha(before/"core.sqlite"),I.sha(before/"authority/authority.json"),I.sha(C/"core/core.toml"))
    J.mkdir(mode=0o700);I.fsync_dir(J.parent)
    I.newfile(J/"approved-plan.json",I.enc(p))
    for n in ("old","new"):(J/n).mkdir(mode=0o700)
    I.fsync_dir(J)
    mark("H44_EPOCH_PREDECESSOR=PASS AFTER08_EXACT OLD_PINS DB_UNCHANGED")
    stage=D/(".h44-epoch-"+p["epoch_id"])
    pins,raw=material(stage,core)
    need(not set(pins.values())&set(oldca.values()))
    closed["ca_sha256"]=pins["client_ca_sha256"];closed["trust_epoch"]["server_ca_sha256"]=pins["server_ca_sha256"]
    # Fixed paths only. Old bytes preserved before any publish. New profile and
    # unit are closed; ordinary admission remains fenced by renewal-complete.
    updates={
        "authority.json":(auth,raw["authority/authority.json"],uid,gid,0o600),
        **{n:(C/"core"/n,raw[n],uid,gid,0o600) for n in ("client-ca.pem","server-ca.pem","server-leaf.pem","server-leaf.key")},
        "server-ca.key":(C/"pins/server-ca.key",raw["server-ca.key"],0,0,0o600),
        "authority-ca.json":(C/"pins/authority-ca.json",I.enc(pins),0,0,0o600),
        "authority-db.json":(C/"pins/authority-db.json",I.enc({**dbpin,**pins}),0,0,0o600),
        "profile.json":(I.PROFILE,I.enc(closed),uid,gid,0o600),
        "core.service":(I.UNIT,newunit.encode(),0,0,0o644),
        "unit-files.sha256":(I.UNIT_PINS,"".join((digest(newunit.encode()) if f==I.UNIT else I.sha(f))+"  "+str(f)+"\n" for f in I.FILES).encode(),0,0,0o600)
    }
    oldbytes={}
    for n,(f,value,u,g,m) in updates.items():
        oldbytes[n]=read(f,u,g,m)
        I.newfile(J/"old"/n,oldbytes[n]);I.newfile(J/"new"/n,value)
    intent={n:{"old_sha256":digest(oldbytes[n]),"new_sha256":digest(value)} for n,(f,value,u,g,m) in updates.items()}
    I.newfile(J/"intent.json",I.enc({"schema":1,"epoch_id":p["epoch_id"],"entries":intent,"prior":p["prior"],"logical_sha256":prior}))
    need(network()==net and not O.listeners());I.closed_guard()
    mark("H44_EPOCH_INTENT=PASS OLD_NEW_PRIVATE JOURNAL_DURABLE")
    for n,(f,value,u,g,m) in updates.items():
        need(I.sha(J/"old"/n)==intent[n]["old_sha256"] and I.sha(J/"new"/n)==intent[n]["new_sha256"])
        publish(f,oldbytes[n],value,u,g,m)
        mark("H44_EPOCH_PUBLISH=PASS "+n)
    I.run("systemctl","daemon-reload",timeout=30)
    I.closed_guard();O.readback_authority(closed)
    need(network()==net and not O.listeners() and preserved==(I.sha(db),db.stat().st_dev,db.stat().st_ino,I.sha(before/"snapshot.json"),I.sha(before/"core.sqlite"),I.sha(before/"authority/authority.json"),I.sha(C/"core/core.toml")))
    with B.database(db) as conn:B.healthy(conn);need(B.logical(conn)==prior)
    mark("H44_EPOCH_NEW_BASELINE=BEGIN SAME_DB")
    B.snapshot(J,I.SLOT,p["epoch_id"],"after",pins["client_ca_sha256"],old["db_identity"],policy=POLICY)
    baseline={"name":newbaseline.name,"manifest_sha256":I.sha(newbaseline/"snapshot.json")}
    need(B.prior(baseline,pins["client_ca_sha256"],old["db_identity"])==prior)
    rec={"schema":1,"epoch_id":p["epoch_id"],"policy":POLICY,"candidate_sha256":release["candidate_sha256"],
         "slot_seal_sha256":release["slot_seal_sha256"],"previous":p["prior"],"baseline":baseline,"renewal":q}
    I.newfile(J/"epoch.json",I.enc(rec));I.newfile(J/"complete",b"PASS\n")
    I.closed_guard();need(network()==net and not O.listeners())
    mark("H44_EPOCH_CLOSED=PASS SAME_DB NEW_BASELINE OLD_EPOCH_PRESERVED ORDINARY_FENCED NO_WAN")
def finalize(path,expected):
    """Separate operator acceptance only after real hello/status and closed window."""
    I.closed_guard();release=I.verify_slot();need(not O.listeners())
    need((J/"complete").read_bytes()==b"PASS\n" and not present(J/"renewal-complete.json"))
    rec=B.read_json(J/"epoch.json");p=private_doc(path,expected)
    need(set(p)=={"schema","window_dir","status","status_sha256"} and p["schema"]==1)
    t=Path(p["window_dir"]);need(t.parent==Path("/root") and t.name.startswith("montara-h44-window."));I.root_private(t)
    for n in ("closure.ok","backup-after.ok","history-after.status"):need(B.check(t/n,0,0o600) and (t/n).read_bytes()==b"PASS\n")
    context=B.read_json(t/"context.json")["plan"]
    need(context["mode"]=="renewal" and context["admission"]["plans"]==[rec["renewal"]] and context["prior"]==rec["baseline"])
    status=p["status"]
    need(B.digest(p["status_sha256"]) and digest(I.enc(status))==p["status_sha256"] and set(status)=={"schema","window_id","epoch_id","scope","association_id","previous_fingerprint","certificate_sha256","expires_at","state","hello_verified"})
    q=rec["renewal"]
    need(status["schema"]==1 and status["window_id"]==context["window_id"] and status["epoch_id"]==rec["epoch_id"] and status["association_id"]==q["association_id"] and status["previous_fingerprint"]==q["predecessor"] and status["state"]=="confirmed" and status["hello_verified"] is True)
    closed=O.read_profile();_,origin=O.readback_authority(closed)
    need(status["scope"]=={"owner":q["owner"],"project":q["project"],"device":q["device_id"],"origin":origin,"environment":closed["environment"]})
    before=B.BK/("before-h44-"+context["window_id"]);after=B.BK/("after-h44-"+context["window_id"])
    baseline={"name":after.name,"manifest_sha256":I.sha(after/"snapshot.json")}
    logical=B.prior(baseline,closed["ca_sha256"],closed["db_identity"])
    need(B.renewal_history(before,after,closed,context["admission"])=="PASS")
    with B.database(D/"db/core.sqlite") as db:
        B.healthy(db);need(B.logical(db)==logical)
        need(db.execute("SELECT fingerprint,expires FROM channel_credentials WHERE device_id=? AND revoked=0",(q["device_id"],)).fetchall()==[(status["certificate_sha256"],status["expires_at"])])
        need(db.execute("SELECT revoked FROM channel_credentials WHERE fingerprint=?",(q["predecessor"],)).fetchall()==[(1,)])
    # Status is independently approved from the real authenticated session and
    # client data maintenance; no inference of hello solely from SQLite.
    I.newfile(J/"renewal-complete.json",I.enc({"schema":1,"epoch_id":rec["epoch_id"],"window_id":context["window_id"],
        "candidate_sha256":release["candidate_sha256"],"state":"confirmed","hello_verified":True,"closed":True,"status_sha256":p["status_sha256"],"baseline":baseline}))
    mark("H44_RENEWAL_CLOSED_ACCEPTANCE=PASS ORDINARY_FENCE_RELEASED NO_WAN")
def main():
    need(os.geteuid()==0 and __debug__ and I.P["status"]=="SOURCE_RECIPE_RENEWAL_PINNED")
    os.umask(0o077)
    parser=argparse.ArgumentParser(allow_abbrev=False);parser.add_argument("mode",choices=("transition","finalize"))
    parser.add_argument("--plan",type=Path,required=True);parser.add_argument("--plan-sha",required=True);parser.add_argument("--approval",required=True);a=parser.parse_args()
    need(a.approval==(APPROVAL if a.mode=="transition" else FINAL_APPROVAL))
    fd=os.open(I.LOCK,os.O_RDWR|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o022)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        (transition if a.mode=="transition" else finalize)(a.plan,a.plan_sha)
    finally:os.close(fd)
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("H44_EPOCH_TRANSITION=STOP "+type(e).__name__+" PRESERVE CLOSED NO_RETRY",file=sys.stderr)
        raise SystemExit(1) from None
