#!/usr/bin/python3 -I
"""Montara observer v1. Root-owned shared reader, not a sudo target.
Two fixed wrappers supply a literal operation; no caller-selected paths/SQL.
"""
import fcntl, hashlib, json, os, pwd, re, signal, sqlite3, ssl, stat, subprocess, sys, time
from contextlib import ExitStack, closing
from pathlib import Path

VERSION="observer-ro-v1"
D=Path("/var/lib/montara-h43")
C=Path("/etc/montara-h43")
BK=Path("/var/lib/montara-h43-backups")
LOCK=Path("/run/lock/montara-wan-web.lock")
OPERATIONS=frozenset(("estado","conciliacion"))
UNITS=tuple("montara-"+p+"-"+n+".service" for p in ("h43","wan") for n in ("core","ingress","relay"))
INTERLOCKS=tuple(Path("/run/montara-"+p+s) for p in ("h43","wan") for s in ("-authorized","-mtls-authorized"))+(Path("/run/systemd/system/montara-h43-relay.service.d"),)
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","HOME":"/root"}
MAX_DB=64*1024*1024
COUNT_SQL={
 "revoked_devices":"SELECT count(*) FROM channel_devices WHERE revoked=1",
 "active_devices":"SELECT count(*) FROM channel_devices WHERE revoked=0",
 "active_credentials":"SELECT count(*) FROM channel_credentials WHERE revoked=0",
 "unrevoked_grants":"SELECT count(*) FROM companion_grants WHERE revoked=0",
 "unsettled_jobs":"SELECT count(*) FROM jobs WHERE state IN ('queued','running')",
 "running_attempts":"SELECT count(*) FROM attempts WHERE state='running'",
 "issued_keys":"SELECT count(*) FROM remote_issued_keys",
 "invitations":"SELECT count(*) FROM remote_invitations",
 "deliveries":"SELECT count(*) FROM companion_deliveries",
 "receipts":"SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL",
 "accounts":"SELECT count(*) FROM accounts","projects":"SELECT count(*) FROM projects",
 "mix_revisions":"SELECT count(*) FROM mix_revisions","mix_tasks":"SELECT count(*) FROM mix_tasks",
 "unconfirmed_invitations":"SELECT count(*) FROM remote_invitations WHERE confirmed=0"}
QUIET=("active_devices","active_credentials","unrevoked_grants","unsettled_jobs","running_attempts","unconfirmed_invitations")
DURABLE=("accounts","projects","oidc_identities","channel_devices","channel_credentials","remote_invitations","remote_issued_keys","assets","representations","media_locations","lifecycle_originals","recipe_revisions","recipe_inputs","mix_revisions","mix_tasks","jobs","tasks","attempts","companion_tasks","channel_assignments","companion_deliveries","export_snapshots","artifact_publications","pairing_scope")
EPHEMERAL=("pairing_requests","pairing_nonce_history","channel_nonces","lifecycle_nonces","companion_grants","lifecycle_clock")
TABLES=set(DURABLE+EPHEMERAL)

class Guard(Exception):pass
class Busy(Exception):pass
def need(ok):
    if not ok:raise Guard()
def bounded_entries(p,limit=512):
    with os.scandir(p) as scan:
        result=[]
        for entry in scan:
            need(len(result)<limit);result.append(entry.name)
        return result
def fingerprint(st):
    return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns
def directory(p,owner):
    s=p.lstat()
    need(p.resolve()==p and stat.S_ISDIR(s.st_mode) and s.st_uid==owner and stat.S_IMODE(s.st_mode)==0o700)
def regular(p,owner,limit):
    s=p.lstat()
    need(p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_uid==owner and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=limit)
    return s
def private(p,owner,limit=65536):
    s=regular(p,owner,limit)
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        need(fingerprint(s)==fingerprint(os.fstat(f.fileno())))
        raw=f.read(limit+1);need(len(raw)==s.st_size and fingerprint(s)==fingerprint(os.fstat(f.fileno())))
    need(fingerprint(s)==fingerprint(regular(p,owner,limit)))
    return raw
def json_private(p,owner,limit=65536):
    def pairs(xs):
        obj={}
        for k,v in xs:need(k not in obj);obj[k]=v
        return obj
    return json.loads(private(p,owner,limit),object_pairs_hook=pairs)
def lock_closed(stack):
    need(LOCK.resolve()==LOCK)
    f=stack.enter_context(os.fdopen(os.open(LOCK,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb"))
    s=os.fstat(f.fileno())
    need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o022 and fingerprint(s)==fingerprint(LOCK.lstat()))
    try:fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:raise Busy()
def unit_properties(name,keys):
    # Only callers with fixed unit names/keys, not any input from SSH.
    cmd=["/usr/bin/systemctl","show",name]+["-p"+key for key in keys]
    raw=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,cwd="/",timeout=3,check=True).stdout
    need(len(raw)<=512)
    data=dict(v.split("=",1) for v in raw.decode("ascii").strip().splitlines())
    need(set(data)==set(keys));return data
def services_closed():
    closed=all(unit_properties(u,("MainPID","ActiveState"))=={"MainPID":"0","ActiveState":"inactive"} for u in UNITS)
    return closed and not any(os.path.lexists(p) for p in INTERLOCKS)
def latest_pair(names):
    before=set();after=set()
    for n in names:
        # Exact sealed historical recovery04, consumed by window05.
        # It is not a numbered WAN pair; never open, move or select it here.
        if n=="after-recovery04":continue
        if n=="before-recovery04":
            # The physical inventory confirms the complete recovery04 pair.
            # Preserve the old rejection of an unpaired before-recovery04.
            need("after-recovery04" in names);continue
        m=re.fullmatch(r"(before|after)-([0-9]{2})",n)
        if m:
            bucket=before if m[1]=="before" else after
            number=int(m[2]);need(number not in bucket);bucket.add(number)
        elif n.startswith(("before-","after-")):raise Guard()
    need(bool(before|after))
    latest=max(before|after)
    need(latest in before and latest in after and latest>0)
    return f"{latest:02d}"
def root_report(window):
    # Root-owned closed report and two closure markers. No raw report emitted.
    matches=[]
    for name in bounded_entries(Path("/root"),1024):
        if not re.fullmatch(r"montara-h43-window\.[A-Za-z0-9]{8}",name):continue
        d=Path("/root")/name;directory(d,0)
        p=d/"report.txt"
        if not os.path.lexists(p):continue
        raw=private(p,0,32768)
        first=raw.splitlines()[0]
        if re.match(rb"H43_WAN_BEGIN attempt="+window.encode()+rb"(?: |$)",first):matches.append((d,raw))
    need(len(matches)==1)
    d,raw=matches[0]
    need(private(d/"backup-after.ok",0,128)==b"PASS\n")
    h=private(d/"history-after.status",0,128);need(h in (b"PASS\n",b"REVIEW\n"))
    c=d/"continuity-after.status"
    state=private(c,0,128) if os.path.lexists(c) else b"MISSING\n"
    need(state in (b"NO_NEW_EXPORT\n",b"EXPORT_COMMITTED_STRUCTURAL\n",b"REVIEW\n",b"MISSING\n"))
    # Attended or automatic cutoff; still verify actual closure independently.
    attended={b"WAN_ADMISSION_CLOSED_AND_OWN_UFW_NFT_RETIRED=PASS",b"H43_WINDOW_CLOSED_SERVICES_0_PROFILE_0=PASS",b"POST_WINDOW_DB_CA_BACKUP=PASS"}<=set(raw.splitlines())
    if not attended:
        cut=private(d/"cutoff.report",0,2048)
        need(b"H43_WAN_CUTOFF=PASS" in cut.splitlines() or b"H43_WAN_CUTOFF=REVIEW" in cut.splitlines())
        # REVIEW alone is not proof of network retirement.
        need(b"H43_WAN_CUTOFF=PASS" in cut.splitlines())
    return {"history":h.decode("ascii").strip(),"recorded_continuity":state.decode("ascii").strip(),"attended":attended}
def pins():
    uid=pwd.getpwnam("montara-wan-core").pw_uid
    directory(C/"pins",0);directory(C/"core",uid);directory(D/"db",uid)
    a=json_private(C/"pins/authority-ca.json",0);b=json_private(C/"pins/authority-db.json",0)
    p=json_private(C/"core/pilot.json",uid)
    need(a=={k:b[k] for k in ("client_ca_sha256","server_ca_sha256","server_leaf_sha256")})
    for k,name in (("client_ca_sha256","client-ca.pem"),("server_ca_sha256","server-ca.pem"),("server_leaf_sha256","server-leaf.pem")):
        need(hashlib.sha256(ssl.PEM_cert_to_DER_cert(private(C/"core"/name,uid).decode("ascii"))).hexdigest()==a[k])
    identity=b["db_identity"];ca=a["client_ca_sha256"]
    need(p["db_identity"]==identity and p["ca_sha256"]==ca and p["environment"]==b["environment"]=="h43-physical" and p["close_at"]==0 and len(p["allowed_subjects"])==1)
    return uid,identity,ca,p
def one(db,sql,args=()):
    row=db.execute(sql,args).fetchone();need(row is not None and len(row)==1 and type(row[0]) is int and row[0]>=0);return row[0]
def counts(db):return {k:one(db,q) for k,q in COUNT_SQL.items()}
def logical(db):
    h=hashlib.sha256()
    for line in db.iterdump():h.update(line.encode("utf-8")+b"\n")
    return h.hexdigest()
def schema(db):
    rows=tuple(db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"))
    need({r[1] for r in rows if r[0]=="table"}==TABLES and all(r[0] in ("table","index") for r in rows))
    need(all(r[0]!="table" or (type(r[3]) is str and r[3].lstrip().upper().startswith("CREATE TABLE")) for r in rows))
    return rows
def dbstat(p,uid):
    need(not any(os.path.lexists(str(p)+s) for s in ("-wal","-shm","-journal")))
    return fingerprint(regular(p,uid,MAX_DB))
def open_ro(stack,p,uid):
    old=dbstat(p,uid)
    db=stack.enter_context(closing(sqlite3.connect(p.as_uri()+"?mode=ro",uri=True,timeout=2)))
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA query_only=ON");db.execute("BEGIN")
    need(db.execute("PRAGMA user_version").fetchone()==(12,))
    schema(db)
    return db,old
def snapshot(stack,d,phase,identity,ca,authority):
    directory(d,0);directory(d/"authority",0)
    need(set(bounded_entries(d,4))=={"core.sqlite","authority","snapshot.json"} and bounded_entries(d/"authority",2)==["authority.json"])
    need(private(d/"authority/authority.json",0)==authority)
    m=json_private(d/"snapshot.json",0,8192)
    need(set(m)=={"format","phase","source_identity","ca_sha256","logical_sha256","counts","quiescent"} and m["format"]==1 and m["phase"]==phase and m["source_identity"]==identity and m["ca_sha256"]==ca)
    db,st=open_ro(stack,d/"core.sqlite",0)
    need(logical(db)==m["logical_sha256"] and counts(db)==m["counts"] and type(m["quiescent"]) is bool and m["quiescent"]==all(m["counts"][k]==0 for k in QUIET))
    return db,st,m
def scope(db,profile):
    project,owner=db.execute("SELECT id,owner_id FROM projects").fetchone()
    need(db.execute("SELECT id,owner_id FROM projects").fetchall()==[(project,owner)])
    need(db.execute("SELECT id FROM accounts").fetchall()==[(owner,)])
    need(db.execute("SELECT issuer,subject,account_id FROM oidc_identities").fetchall()==[("https://accounts.google.com",profile["allowed_subjects"][0],owner)])
    return project,owner
def deltas(before,after):
    # Fixed tables, bounded row cardinality. Never output rows, hashes or values.
    out={}
    for name in DURABLE+EPHEMERAL:
        need(one(before,"SELECT count(*) FROM "+name)<=16384 and one(after,"SELECT count(*) FROM "+name)<=16384)
        a=set(before.execute("SELECT * FROM "+name));b=set(after.execute("SELECT * FROM "+name))
        if a!=b:out[name]={"added":len(b-a),"removed":len(a-b),"before":len(a),"after":len(b)}
    return out
def recipe_delta(db,delta):
    if "recipe_revisions" not in delta:return {"classification":"UNCHANGED"}
    # Only latest pair metadata; not domain validation or acceptance.
    rows=db.execute("SELECT id,revision,parent_id,master_id,shots_json,profile_json FROM recipe_revisions ORDER BY revision DESC LIMIT 2").fetchall()
    if len(rows)!=2:return {"classification":"REVIEW"}
    a,b=rows
    if a[2]!=b[0] or a[1]!=b[1]+1:return {"classification":"REVIEW"}
    i=lambda rid:set(db.execute("SELECT representation_id FROM recipe_inputs WHERE recipe_id=?",(rid,)))
    same_master=a[3]==b[3];same_inputs=i(a[0])==i(b[0])
    same_shots=json.loads(a[4])==json.loads(b[4]);same_profile=json.loads(a[5])==json.loads(b[5])
    return {"classification":"EQUIVALENT_METADATA" if all((same_master,same_inputs,same_shots,same_profile)) else "CONTENT_CHANGED","latest_revision":a[1],"parent_adjacent":True,"same_master":same_master,"same_inputs":same_inputs,"same_shots":same_shots,"same_profile":same_profile,"requires_separate_acceptance":True}
def reconcile(window,proof,pin):
    uid,identity,ca,p=pin
    directory(BK,0)
    prior=BK/("before-"+window);after=BK/("after-"+window);live=D/"db/core.sqlite"
    authority=private(D/"authority/authority.json",uid)
    with ExitStack() as stack:
        b,bs,bm=snapshot(stack,prior,"before",identity,ca,authority)
        a,as_,am=snapshot(stack,after,"after",identity,ca,authority)
        l,ls=open_ro(stack,live,uid)
        need(list(ls[:2])==identity and schema(b)==schema(a)==schema(l) and scope(b,p)==scope(a,p)==scope(l,p))
        need(logical(l)==am["logical_sha256"] and counts(l)==am["counts"])
        diff=deltas(b,a);durable={k:v for k,v in diff.items() if k in DURABLE}
        q=counts(a);now=int(time.time())
        expiry=a.execute("SELECT min(expires) FROM channel_credentials WHERE revoked=0").fetchone()[0]
        margin=max(0,expiry-now) if type(expiry) is int else 0
        grants=one(a,"SELECT count(*) FROM companion_grants WHERE revoked=0 AND expires>?",(now,))
        export=one(a,"SELECT count(*) FROM tasks WHERE kind='export'")
        roots={}
        for name in ("media","work","artifacts"):
            directory(D/name,uid);roots[name]=len(bounded_entries(D/name,16384))
        result={"counts":q,"export_tasks":export,"live_grants":grants,"credential_min_remaining_s":margin,"roots":roots,"durable_delta":durable,"ephemeral_delta":{k:v for k,v in diff.items() if k in EPHEMERAL},"recipe":recipe_delta(a,diff),"live_matches_after":True,"history":proof["history"],"recorded_continuity":proof["recorded_continuity"]}
    need(dbstat(prior/"core.sqlite",0)==bs and dbstat(after/"core.sqlite",0)==as_ and dbstat(live,uid)==ls)
    need(json_private(prior/"snapshot.json",0,8192)==bm and json_private(after/"snapshot.json",0,8192)==am and private(D/"authority/authority.json",uid)==authority and all(private(d/"authority/authority.json",0)==authority for d in (prior,after)))
    need(all(len(bounded_entries(D/n,16384))==count for n,count in roots.items()))
    need(pins()==pin and services_closed() and root_report(window)==proof)
    result["classification"]="REVIEW" if durable or any(roots.values()) or grants or q["unsettled_jobs"] or q["running_attempts"] or q["unconfirmed_invitations"] or (q["active_credentials"] and margin<=3900) or proof["history"]!="PASS" or proof["recorded_continuity"] in ("REVIEW","MISSING") else "NO_NEW_DURABLE_EFFECTS"
    return result
def run(operation):
    with ExitStack() as stack:
        lock_closed(stack)
        if not services_closed():raise Busy()
        pin=pins()
        directory(BK,0);window=latest_pair(bounded_entries(BK,256))
        for suffix in ("timer","service"):
            need(unit_properties("montara-h43-cutoff-"+window+"."+suffix,("LoadState",))=={"LoadState":"not-found"})
        need(not any(os.path.lexists(path) for path in (C/"relay"/("h43-window-"+window+".conf"),C/"core"/(".h43-window-"+window))))
        proof=root_report(window)
        out={"window":int(window),"closed":True,"profile_closed":True,"pins_match":True,"backup_marker":"PASS","history":proof["history"],"recorded_continuity":proof["recorded_continuity"]}
        if operation=="conciliacion":out.update(reconcile(window,proof,pin))
        else:need(services_closed() and pins()==pin and root_report(window)==proof)
        return out
def emit(operation,status,details):
    out={"version":VERSION,"operation":operation,"status":status,"continuation_authorized":False,**details}
    raw=json.dumps(out,sort_keys=True,separators=(",",":"),allow_nan=False)
    need(len(raw)<=16384)
    print(raw,flush=True)
def main():
    if os.geteuid()!=0 or len(sys.argv)!=2 or sys.argv[1] not in OPERATIONS or not sys.flags.isolated or not sys.flags.dont_write_bytecode:return 2
    operation=sys.argv[1]
    os.umask(0o077);os.chdir("/");sys.dont_write_bytecode=True
    # Overall bounded resource/time budget, fail closed. No mutable state.
    signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(Guard()))
    signal.alarm(40)
    try:emit(operation,"READ_ONLY",run(operation));return 0
    except Busy:emit(operation,"BUSY",{});return 3
    except Exception:emit(operation,"STOP_PRESERVE",{});return 4
    finally:signal.alarm(0)
if __name__=="__main__":sys.exit(main())
