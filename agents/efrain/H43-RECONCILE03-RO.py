#!/usr/bin/env python3
"""H43 #93, closed-state private read-only reconciliation. No start, backup, repair or WAN."""
import fcntl,hashlib,json,os,pwd,sqlite3,ssl,stat,subprocess,sys
from contextlib import ExitStack,closing
from pathlib import Path
from uuid import UUID

D=Path("/var/lib/montara-h43")
C=Path("/etc/montara-h43")
BK=Path("/var/lib/montara-h43-backups")
REPORT03="H43_WAN_BEGIN attempt=03\nGUARD_STEP=COLLISIONS\nH43_PRIOR_CLOSED_REPORT_EXACT=PASS\nGUARD_STEP=H2_SERVICES\nGUARD_STEP=H43_AND_H3_UNIT_STATE\nGUARD_UNIT=montara-h43-core.service\nGUARD_UNIT=montara-h43-ingress.service\nGUARD_UNIT=montara-h43-relay.service\nGUARD_UNIT=montara-wan-core.service\nGUARD_UNIT=montara-wan-ingress.service\nGUARD_UNIT=montara-wan-relay.service\nGUARD_STEP=CLOCK_UFW_NFT\nGUARD_STEP=NFT_EXACT_CURRENT\nCURRENT_NFT_9_RULES_EXACT=PASS\nGUARD_STEP=H43_EFFECTIVE_UNIT_PROPERTIES\nGUARD_UNIT=montara-h43-core.service\nGUARD_UNIT=montara-h43-ingress.service\nGUARD_UNIT=montara-h43-relay.service\nGUARD_STEP=ROOT_PINS_AND_PROFILE\nGUARD_STEP=CERT_VALIDITY\nH43_IDENTITY_VALIDITY_GUARD_AND_UNITS=PASS\nCOMPANION_EXTERNAL_DENY=PASS\nGUARD_STEP=PRIVATE_NETWORK_INPUT\nNETWORK_AND_UFW_NEW_FLOW_PRECONDITIONS=PASS DESTINATION_REUSED=1\nCURRENT_DB_CLIENT_CA_REVOCATION_LEDGER_BACKUP=PASS\nH43_AFTER02_STATE_EXACT=PASS\nH43_EXISTING_OWNER_PROJECT_NO_PAIRING_OR_WORK=PASS\nCUTOFF_ARMED_EMPTY_ADMISSION=PASS max_minutes=60 cutoff_minutes=55\nCORE_REAL_READY_LOOPBACK_AND_INGRESS_ACL=PASS\nCLOUDFLARED_LOCAL_READY_CONNECTION=PASS\nH43_WEB_READY_COMPANION_DENIED=PASS\nWAN_CONTROL_CLOSE_AT_EPOCH=1796606946\nCORE_CLOSE_AT_EPOCH=1796607546\nH43_OWNER_PROJECT_EXACT_READBACK=PASS\nH43_INIT_READY_NO_EFFECTS_OPERATOR_CONFIRMED=PASS\nUFW_EXACT_RULE_AND_EMPTY_BARRIER=PASS RELAY_NOT_STARTED=1\nRELAY_REAL_IPV4_BIND_UID_NNP_CAP0=PASS ADMISSION_CLOSED=1\nWAN_IPV4_SINGLE_SOURCE_TIMEOUT=PASS\nH43_WAN_READY=PASS\nWAN_ADMISSION_CLOSED_AND_OWN_UFW_NFT_RETIRED=PASS\nH43_WINDOW_CLOSED_SERVICES_0_PROFILE_0=PASS\nH2_SLOT_SERVICES_UFW_NFT_UNCHANGED=PASS\nPOST_WINDOW_DB_CA_BACKUP=PASS\nDB_NO_ACTIVE_WORK_OR_CREDENTIALS=PASS PHYSICAL_RECONCILIATION=SEPARATE\nH43_WAN_HOST=PASS ATTENDED_INT=1\nAV_HUMAN_RECEIPT_EDGE_AND_DEVICE_RECONCILIATION=SEPARATE_EVIDENCE\n".encode("ascii")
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
TABLES=("accounts","projects","oidc_identities","channel_devices","channel_credentials","remote_invitations",
        "remote_issued_keys","pairing_requests","pairing_nonce_history","channel_nonces","lifecycle_nonces",
        "assets","representations","media_locations","lifecycle_originals","recipe_revisions","recipe_inputs",
        "mix_revisions","mix_tasks","jobs","tasks","attempts","companion_tasks","channel_assignments",
        "companion_deliveries","companion_grants","export_snapshots","artifact_publications")

def need(ok):
    if not ok:raise ValueError("guard")
def directory(p,owner):
    s=p.lstat()
    need(p.resolve()==p and stat.S_ISDIR(s.st_mode) and s.st_uid==owner and stat.S_IMODE(s.st_mode)==0o700)
def regular(p,owner,limit):
    s=p.lstat()
    need(p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_uid==owner and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=limit)
    return s
def unchanged(s,t):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns)
def read_private(p,owner,limit=65536):
    s=regular(p,owner,limit)
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        need(unchanged(s,os.fstat(f.fileno())))
        b=f.read(limit+1)
        need(len(b)==s.st_size and unchanged(s,os.fstat(f.fileno())))
    need(unchanged(s,regular(p,owner,limit)))
    return b
def one(db,sql,args=()):
    row=db.execute(sql,args).fetchone()
    need(row is not None and len(row)==1 and type(row[0]) is int and row[0]>=0)
    return row[0]
def counts(db):
    return {k:one(db,q) for k,q in COUNT_SQL.items()}
def logical(db):
    h=hashlib.sha256()
    for line in db.iterdump():h.update(line.encode("utf-8")+b"\n")
    return h.hexdigest()
def sidecars_absent(p):
    # No journal creation/recovery and no immutable shortcut over a live WAL.
    need(not any(os.path.lexists(str(p)+s) for s in ("-wal","-shm","-journal")))
def open_ro(stack,p,owner):
    before=regular(p,owner,MAX_DB);sidecars_absent(p)
    db=stack.enter_context(closing(sqlite3.connect(p.as_uri()+"?mode=ro",uri=True,timeout=2)))
    db.execute("PRAGMA query_only=ON")
    db.execute("BEGIN")
    need(db.execute("PRAGMA user_version").fetchone()==(12,))
    return db,before
def check_ro(p,owner,before):
    sidecars_absent(p);need(unchanged(before,regular(p,owner,MAX_DB)))
def scope(db):
    rows=db.execute("SELECT id,owner_id,name FROM projects").fetchall()
    need(len(rows)==1)
    project,owner,name=rows[0]
    need(name=="H4.3 Stage ensayo físico" and all(str(UUID(x))==x and UUID(x).version==4 for x in (project,owner)))
    need(db.execute("SELECT id FROM accounts").fetchall()==[(owner,)])
    identity=db.execute("SELECT issuer,subject,account_id FROM oidc_identities").fetchall()
    need(len(identity)==1 and identity[0][0]=="https://accounts.google.com" and identity[0][2]==owner)
    return (project,owner,identity[0][1])
def histogram(db,sql,keys):
    out={k:0 for k in keys}
    for key,n in db.execute(sql):
        need(key in out and type(n) is int and n>=0);out[key]=n
    return out
def summarize(db):
    project,owner,sub=scope(db)
    # Scope is checked in memory; no IDs, locators, hashes, session data or secret material emitted.
    need(not one(db,"SELECT count(*) FROM channel_devices WHERE owner_id<>? OR project_id<>? OR environment<>'h43-physical'",(owner,project)))
    need(not one(db,"SELECT count(*) FROM remote_invitations WHERE owner_id<>? OR project_id<>?",(owner,project)))
    for table in ("assets","jobs","recipe_revisions","mix_revisions"):
        need(not one(db,"SELECT count(*) FROM "+table+" WHERE project_id<>?",(project,)))
    need(not one(db,"SELECT count(*) FROM lifecycle_originals l JOIN representations r ON r.id=l.representation_id JOIN assets a ON a.id=r.asset_id JOIN channel_devices d ON d.id=l.device_id WHERE a.project_id<>d.project_id"))
    need(not one(db,"SELECT count(*) FROM mix_revisions m JOIN channel_devices d ON d.id=m.device_id WHERE m.project_id<>d.project_id"))
    need(not one(db,"SELECT count(*) FROM channel_assignments a JOIN attempts t ON t.id=a.attempt_id JOIN jobs j ON j.id=t.job_id JOIN channel_devices d ON d.id=a.device_id WHERE j.project_id<>d.project_id"))
    n={table:one(db,"SELECT count(*) FROM "+table) for table in TABLES}
    q=counts(db)
    job=histogram(db,"SELECT state,count(*) FROM jobs GROUP BY state",("queued","running","succeeded","failed","cancelled"))
    task=histogram(db,"SELECT kind,count(*) FROM tasks GROUP BY kind",("synthetic","export","mix"))
    attempt=histogram(db,"SELECT state,count(*) FROM attempts GROUP BY state",("running","succeeded","failed","cancelled","interrupted"))
    originals=histogram(db,"SELECT a.kind,count(*) FROM lifecycle_originals l JOIN representations r ON r.id=l.representation_id JOIN assets a ON a.id=r.asset_id GROUP BY a.kind",("audio","video"))
    matrix={"saved_no_task":0,"task_without_master":0,"task_with_master":0}
    for k,value in db.execute("SELECT CASE WHEN m.task_id IS NULL THEN 'saved_no_task' WHEN m.representation_id IS NULL THEN 'task_without_master' ELSE 'task_with_master' END,count(*) FROM mix_revisions r LEFT JOIN mix_tasks m ON m.mix_revision_id=r.id GROUP BY 1"):
        need(k in matrix and type(value) is int and value>=0);matrix[k]=value
    need(sum(matrix.values())==n["mix_revisions"] and matrix["task_with_master"]+matrix["task_without_master"]==n["mix_tasks"])
    # Structural evidence only: not the domain's full cryptographic receipt validation.
    derived_joined=one(db,"SELECT count(*) FROM mix_tasks m JOIN tasks t ON t.id=m.task_id JOIN jobs j ON j.id=t.job_id JOIN attempts a ON a.id=j.result AND a.task_id=t.id AND a.job_id=j.id AND a.generation=j.generation JOIN companion_deliveries d ON d.attempt_id=a.id JOIN channel_assignments x ON x.attempt_id=a.id JOIN mix_revisions r ON r.id=m.mix_revision_id AND x.device_id=r.device_id JOIN representations p ON p.id=m.representation_id JOIN assets asset ON asset.id=p.asset_id AND asset.project_id=r.project_id AND asset.kind='audio' WHERE m.representation_id IS NOT NULL AND m.manifest_json IS NOT NULL AND t.kind='mix' AND t.state='succeeded' AND j.state='succeeded' AND a.state='succeeded' AND d.receipt IS NOT NULL")
    flags={
      "all_devices_revoked":n["channel_devices"]>0 and q["active_devices"]==0 and q["revoked_devices"]==n["channel_devices"],
      "all_credentials_revoked":n["channel_credentials"]>0 and q["active_credentials"]==0,
      "confirmed_invitation_present":q["invitations"]>0 and q["unconfirmed_invitations"]==0,
      "issued_key_present":q["issued_keys"]>0,
      "no_active_work_or_grants":all(q[k]==0 for k in QUIET),
      "all_originals_on_revoked_devices":one(db,"SELECT count(*) FROM lifecycle_originals l JOIN channel_devices d ON d.id=l.device_id WHERE d.revoked=1")==n["lifecycle_originals"],
      "all_mix_revisions_on_revoked_devices":one(db,"SELECT count(*) FROM mix_revisions m JOIN channel_devices d ON d.id=m.device_id WHERE d.revoked=1")==n["mix_revisions"],
      "derived_structural_join_complete":derived_joined==matrix["task_with_master"]}
    out={"counts":n,"ledger_counts":q,"job_states":job,"task_kinds":task,"attempt_states":attempt,"original_kinds":originals,
         "mix_stage_counts":matrix,"derived_structural_join_count":derived_joined,"flags":flags}
    out["classification"]=classify(out)
    return out
def classify(out):
    n,q,f=out["counts"],out["ledger_counts"],out["flags"]
    if not all(f.values()):return "REVIEW_LEDGER_OR_SCOPE"
    if n["jobs"] or n["tasks"] or n["attempts"] or n["mix_tasks"] or n["channel_assignments"] or n["companion_deliveries"] or n["companion_grants"] or n["artifact_publications"] or n["export_snapshots"] or n["recipe_revisions"]:
        return "REVIEW_PERSISTED_WORK_OR_RECIPE"
    if n["mix_revisions"]>1:return "REVIEW_MULTIPLE_MIX_REVISIONS"
    if n["lifecycle_originals"]!=4 or out["original_kinds"]!={"audio":2,"video":2} or n["assets"]!=4 or n["representations"]!=4:
        return "REVIEW_ORIGINAL_REGISTRATION"
    if n["mix_revisions"]==1:return "MIX_SAVED_NO_PERSISTED_WORK"
    return "ORIGINALS_ONLY_NO_PERSISTED_MIX"

def manifest(p,owner,identity,ca):
    m=json.loads(read_private(p,owner,8192))
    need(set(m)=={"format","phase","source_identity","ca_sha256","logical_sha256","counts","quiescent"})
    need(m["format"]==1 and m["phase"]=="after" and m["source_identity"]==identity and m["ca_sha256"]==ca and m["quiescent"] is True)
    need(set(m["counts"])==set(COUNT_SQL) and all(type(x) is int and x>=0 for x in m["counts"].values()))
    need(all(m["counts"][k]==0 for k in QUIET))
    return m
def closed():
    for name in ("montara-h43-core","montara-h43-ingress","montara-h43-relay","montara-wan-core","montara-wan-ingress","montara-wan-relay"):
        v=subprocess.check_output(["/usr/bin/systemctl","show",name+".service","-p","MainPID","-p","ActiveState"],text=True,timeout=4)
        need(set(v.strip().splitlines())=={"MainPID=0","ActiveState=inactive"})
    for p in ("/run/montara-h43-authorized","/run/montara-h43-mtls-authorized","/run/montara-wan-authorized","/run/montara-wan-mtls-authorized","/run/systemd/system/montara-h43-relay.service.d"):
        need(not os.path.lexists(p))
def main():
    phase="CLOSED"
    try:
        need(os.geteuid()==0 and len(sys.argv)==2 and sys.argv[1]=="FER_JM_H43_RECONCILE03_RO_APPROVED" and sys.flags.optimize==0)
        # Existing lock only; no file creation, no service changes. Excludes authorized operator windows.
        lock=Path("/run/lock/montara-wan-web.lock")
        need(lock.resolve()==lock)
        with os.fdopen(os.open(lock,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as lk:
            st=os.fstat(lk.fileno());need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1)
            fcntl.flock(lk,fcntl.LOCK_EX|fcntl.LOCK_NB)
            closed()
            phase="PRIOR_REPORT"
            hits=0
            for p in Path("/root").glob("montara-h43-window.*"):
                s=p.lstat()
                if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or stat.S_IMODE(s.st_mode)!=0o700:continue
                q=p/"report.txt"
                if q.is_file() and not q.is_symlink() and read_private(q,0,8192)==REPORT03:hits+=1
            need(hits==1)
            phase="PINS"
            uid=pwd.getpwnam("montara-wan-core").pw_uid
            directory(C/"pins",0);directory(C/"core",uid);directory(D/"db",uid);directory(BK,0)
            a=json.loads(read_private(C/"pins/authority-ca.json",0))
            b=json.loads(read_private(C/"pins/authority-db.json",0))
            p=json.loads(read_private(C/"core/pilot.json",uid))
            need(a=={k:b[k] for k in ("client_ca_sha256","server_ca_sha256","server_leaf_sha256")})
            for k,name in (("client_ca_sha256","client-ca.pem"),("server_ca_sha256","server-ca.pem"),("server_leaf_sha256","server-leaf.pem")):
                need(hashlib.sha256(ssl.PEM_cert_to_DER_cert(read_private(C/"core"/name,uid).decode("ascii"))).hexdigest()==a[k])
            identity=b["db_identity"];ca=a["client_ca_sha256"]
            need(p["db_identity"]==identity and p["ca_sha256"]==ca and p["environment"]==b["environment"]=="h43-physical" and p["close_at"]==0 and len(p["allowed_subjects"])==1)
            live=D/"db/core.sqlite";s=regular(live,uid,MAX_DB);need([s.st_dev,s.st_ino]==identity)
            phase="SNAPSHOTS"
            prior=BK/"after-02";latest=BK/"after-03"
            for d in (prior,latest):
                directory(d,0);directory(d/"authority",0)
                need(set(x.name for x in d.iterdir())=={"core.sqlite","authority","snapshot.json"})
            live_authority=read_private(D/"authority/authority.json",uid)
            need(all(read_private(d/"authority/authority.json",0)==live_authority for d in (prior,latest)))
            m2=manifest(prior/"snapshot.json",0,identity,ca);m3=manifest(latest/"snapshot.json",0,identity,ca)
            need(m2["counts"]["accounts"]==m2["counts"]["projects"]==1 and all(v==0 for k,v in m2["counts"].items() if k not in ("accounts","projects")))
            phase="SQLITE_RO"
            with ExitStack() as stack:
                old,o_st=open_ro(stack,prior/"core.sqlite",0)
                after,a_st=open_ro(stack,latest/"core.sqlite",0)
                current,l_st=open_ro(stack,live,uid)
                need([l_st.st_dev,l_st.st_ino]==identity)
                need(logical(old)==m2["logical_sha256"] and counts(old)==m2["counts"])
                need(logical(after)==logical(current)==m3["logical_sha256"] and counts(after)==counts(current)==m3["counts"])
                need(scope(old)==scope(after)==scope(current) and p["allowed_subjects"]==[scope(after)[2]])
                need(after.execute("PRAGMA foreign_key_check").fetchall()==[])
                phase="COUNTS"
                result=summarize(after)
                for path,owner,before in ((prior/"core.sqlite",0,o_st),(latest/"core.sqlite",0,a_st),(live,uid,l_st)):
                    check_ro(path,owner,before)
            # No paths, contents or names enumerated. Merely direct entry counts; not physical Windows evidence.
            phase="FINAL"
            roots={}
            for name in ("media","work","artifacts"):
                d=D/name;directory(d,uid);roots[name]=sum(1 for _ in d.iterdir())
            closed()
            need(read_private(D/"authority/authority.json",uid)==live_authority and json.loads(read_private(C/"core/pilot.json",uid))==p)
            for path,owner,before in ((prior/"core.sqlite",0,o_st),(latest/"core.sqlite",0,a_st),(live,uid,l_st)):
                check_ro(path,owner,before)
            result["server_root_direct_entries"]=roots
            if any(roots.values()):result["classification"]="REVIEW_SERVER_ROOT_EFFECTS"
            result["scope_and_digest_match"]=True
            result["physical_cese_verified"]=False
            result["continuation_authorized"]=False
            print("H43_RECONCILE03_RO="+json.dumps(result,sort_keys=True,separators=(",",":")),flush=True)
            print("H43_RECONCILE03=PASS_READ_ONLY NO_WAN NO_MUTATION NO_REPLAY",flush=True)
        return 0
    except Exception as exc:
        # Never output exception details (may contain identifiers/paths/SQL values).
        print("H43_RECONCILE03=STOP phase="+phase+" kind="+type(exc).__name__+" PRESERVE NO_RETRY",flush=True)
        return 1
if __name__=="__main__":sys.exit(main())
