#!/usr/bin/env python3
"""H43 #94: differential after07, no repeat of 06 or mutation."""
import fcntl,hashlib,json,os,pwd,sqlite3,ssl,stat,subprocess,sys,time
from contextlib import ExitStack,closing
from pathlib import Path
from uuid import UUID

D=Path("/var/lib/montara-h43")
C=Path("/etc/montara-h43")
BK=Path("/var/lib/montara-h43-backups")
REPORT07="H43_WAN_BEGIN attempt=07 ordinary_format6=1 existing=1\nGUARD_STEP=COLLISIONS\nH43_PRIOR_CLOSED_REPORT_EXACT=PASS\nGUARD_STEP=H2_SERVICES\nGUARD_STEP=H43_AND_H3_UNIT_STATE\nGUARD_UNIT=montara-h43-core.service\nGUARD_UNIT=montara-h43-ingress.service\nGUARD_UNIT=montara-h43-relay.service\nGUARD_UNIT=montara-wan-core.service\nGUARD_UNIT=montara-wan-ingress.service\nGUARD_UNIT=montara-wan-relay.service\nGUARD_STEP=CLOCK_UFW_NFT\nGUARD_STEP=NFT_EXACT_CURRENT\nCURRENT_NFT_9_RULES_EXACT=PASS\nGUARD_STEP=H43_EFFECTIVE_UNIT_PROPERTIES\nGUARD_UNIT=montara-h43-core.service\nGUARD_UNIT=montara-h43-ingress.service\nGUARD_UNIT=montara-h43-relay.service\nGUARD_STEP=ROOT_PINS_AND_PROFILE\nGUARD_STEP=CERT_VALIDITY\nH43_IDENTITY_VALIDITY_GUARD_AND_UNITS=PASS\nCOMPANION_EXTERNAL_DENY=PASS\nGUARD_STEP=PRIVATE_NETWORK_INPUT\nNETWORK_AND_UFW_NEW_FLOW_PRECONDITIONS=PASS DESTINATION_REUSED=1\nCURRENT_DB_CLIENT_CA_REVOCATION_LEDGER_BACKUP=PASS\nH43_AFTER06_STATE_EXACT=PASS\nH43_R3_FRAME_EXISTING_LEDGER_EXACT=PASS\nCUTOFF_ARMED_EMPTY_ADMISSION=PASS max_minutes=60 cutoff_minutes=55\nCORE_REAL_READY_LOOPBACK_AND_INGRESS_ACL=PASS\nCLOUDFLARED_LOCAL_READY_CONNECTION=PASS\nH43_WEB_READY_COMPANION_DENIED=PASS\nWAN_CONTROL_CLOSE_AT_EPOCH=1796771606\nCORE_CLOSE_AT_EPOCH=1796772206\nH43_OWNER_PROJECT_EXACT_READBACK=PASS\nH43_AFTER06_DIGEST_UNCHANGED_BEFORE_ADMISSION=PASS\nH43_INIT_READY_NO_EFFECTS_OPERATOR_CONFIRMED=PASS\nUFW_EXACT_RULE_AND_EMPTY_BARRIER=PASS RELAY_NOT_STARTED=1\nRELAY_REAL_IPV4_BIND_UID_NNP_CAP0=PASS ADMISSION_CLOSED=1\nWAN_IPV4_SINGLE_SOURCE_TIMEOUT=PASS\nH43_WAN_READY=PASS\nWAN_ADMISSION_CLOSED_AND_OWN_UFW_NFT_RETIRED=PASS\nH43_WINDOW_CLOSED_SERVICES_0_PROFILE_0=PASS\nH2_SLOT_SERVICES_UFW_NFT_UNCHANGED=PASS\nPOST_WINDOW_DB_CA_BACKUP=PASS\nH43_HISTORICAL_ROWS_PRESERVED=PASS\nDB_RECONCILIATION=REVIEW_PRESERVE_STATE\nH43_WAN_HOST=STOP phase=ATTENDED_WAN rc=1\nPRIVATE_TRACE_LOCATIONS=UNAVAILABLE\nAV_HUMAN_RECEIPT_EDGE_AND_DEVICE_RECONCILIATION=SEPARATE_EVIDENCE\n".encode("ascii")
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
ALL_TABLES=set(TABLES)|{"pairing_scope","lifecycle_clock"}
DURABLE=set(TABLES)-{"pairing_requests","pairing_nonce_history","channel_nonces","lifecycle_nonces","companion_grants"}
def only(db,sql,args=()):
    rows=db.execute(sql,args).fetchall();need(len(rows)==1);return rows[0]
def image_schema(c):
    schema=tuple(c.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"))
    need({r[1] for r in schema if r[0]=="table"}==ALL_TABLES)
    return schema
def manifest(p,owner,identity,ca,phase):
    m=json.loads(read_private(p,owner,8192))
    need(set(m)=={"format","phase","source_identity","ca_sha256","logical_sha256","counts","quiescent"})
    need(m["format"]==1 and m["phase"]==phase and m["source_identity"]==identity and m["ca_sha256"]==ca)
    need(set(m["counts"])==set(COUNT_SQL) and all(type(x) is int and x>=0 for x in m["counts"].values()))
    need(type(m["quiescent"]) is bool and m["quiescent"]==all(m["counts"][k]==0 for k in QUIET))
    need(type(m["logical_sha256"]) is str and len(m["logical_sha256"])==64 and all(x in "0123456789abcdef" for x in m["logical_sha256"]))
    return m
def closed():
    for name in ("montara-h43-core","montara-h43-ingress","montara-h43-relay","montara-wan-core","montara-wan-ingress","montara-wan-relay"):
        v=subprocess.check_output(["/usr/bin/systemctl","show",name+".service","-p","MainPID","-p","ActiveState"],text=True,timeout=4)
        need(set(v.strip().splitlines())=={"MainPID=0","ActiveState=inactive"})
    for p in ("/run/montara-h43-authorized","/run/montara-h43-mtls-authorized","/run/montara-wan-authorized","/run/montara-wan-mtls-authorized","/run/systemd/system/montara-h43-relay.service.d"):
        need(not os.path.lexists(p))


# No R3 plan/manifest/receipt revalidation, media access or HMAC: their
# exact rows inherit the accepted before07 baseline (after06 4/4).
def rows(db,table):return set(db.execute("SELECT * FROM "+table))
def delta(a,b):
    return {"before":len(a),"after":len(b),"added":len(b-a),"removed":len(a-b)}

def compare07(before,after,now,roots,closure_status):
    need(image_schema(before)==image_schema(after) and scope(before)==scope(after))
    project,owner,_=scope(before)
    device,fp,expiry=only(before,"SELECT d.id,c.fingerprint,c.expires FROM channel_devices d JOIN channel_credentials c ON c.device_id=d.id WHERE d.revoked=0 AND c.revoked=0 AND d.project_id=? AND d.owner_id=?",(project,owner))
    need(only(before,"SELECT device_id FROM mix_revisions WHERE project_id=? AND revision=3",(project,))==(device,))
    attempt,=only(before,"SELECT a.id FROM attempts a JOIN mix_tasks m ON m.task_id=a.task_id JOIN mix_revisions r ON r.id=m.mix_revision_id JOIN companion_deliveries d ON d.attempt_id=a.id WHERE r.revision=3 AND a.state='succeeded' AND d.receipt IS NOT NULL")
    need(one(before,"SELECT count(*) FROM tasks WHERE kind='export'")==0)
    need(one(before,"SELECT count(*) FROM recipe_revisions WHERE project_id=? AND revision=1",(project,))==1)
    old=counts(before);new=counts(after)
    need(old["active_devices"]==old["active_credentials"]==1 and old["mix_revisions"]==3 and old["receipts"]==1 and all(old[k]==0 for k in ("unsettled_jobs","running_attempts","unconfirmed_invitations")))
    durable={};ephemeral={};issues=[]
    for table in sorted(DURABLE):
        a,b=rows(before,table),rows(after,table)
        if a!=b:durable[table]=delta(a,b)
    if durable:issues.append("DURABLE_DELTA")
    # Same immutable credential/device, no identity reissue, expiry is time
    # dependent. Never renew/revoke/clear ledger to satisfy a predicate.
    same_identity=not any(k in durable for k in ("channel_devices","channel_credentials","remote_issued_keys","remote_invitations"))
    same_mix_frame=not any(k in durable for k in ("mix_revisions","mix_tasks","assets","representations","media_locations","lifecycle_originals","recipe_revisions","recipe_inputs","jobs","tasks","attempts","companion_tasks","channel_assignments","companion_deliveries"))
    export_count=one(after,"SELECT count(*) FROM tasks WHERE kind='export'")
    if export_count or new["unsettled_jobs"] or new["running_attempts"] or new["unconfirmed_invitations"]:issues.append("NEW_OR_PENDING_WORK")
    if any(roots.values()):issues.append("NONEMPTY_SERVER_ROOTS")
    # Only existing authenticated lifecycle/legacy nonce consumption and clock
    # advance are expected from hello/read-preview/restore/read-only requests.
    lo=one(before,"SELECT high_water FROM lifecycle_clock WHERE singleton=1")
    hi=one(after,"SELECT high_water FROM lifecycle_clock WHERE singleton=1")
    clock_ok=lo<=hi<=now
    if not clock_ok:issues.append("CLOCK_REGRESSION_OR_FUTURE")
    a,b=rows(before,"lifecycle_nonces"),rows(after,"lifecycle_nonces")
    ephemeral["lifecycle_nonces"]=delta(a,b)
    # Core deletes only rows strictly older than now-NONCE_WINDOW (120s).
    # high_water may advance again after insertion, so bound added rows by
    # the whole interval, not solely the final 120-second window.
    lifecycle_ok=all(r[0]==fp and lo-120<=r[2]<=hi+5 for r in b-a) and all(r[2]<hi-120 for r in a-b)
    if not lifecycle_ok:issues.append("LIFECYCLE_NONCE_DELTA")
    a,b=rows(before,"channel_nonces"),rows(after,"channel_nonces")
    ephemeral["channel_nonces"]=delta(a,b)
    channel_ok=a<=b and all(r[0]==fp for r in b-a)
    if not channel_ok:issues.append("CHANNEL_NONCE_DELTA")
    if one(after,"SELECT count(*) FROM lifecycle_nonces l JOIN channel_nonces c ON c.fingerprint=l.fingerprint AND c.nonce=l.nonce"):issues.append("NONCE_CROSS_COLLISION")
    for table in ("pairing_requests","pairing_nonce_history","pairing_scope"):
        a,b=rows(before,table),rows(after,table);ephemeral[table]=delta(a,b)
        if a!=b:issues.append("UNEXPECTED_"+table.upper()+"_DELTA")
    a,b=rows(before,"companion_grants"),rows(after,"companion_grants")
    ephemeral["companion_grants"]=delta(a,b)
    # No new work was reported. Explicit grant reissue/revoke is not a
    # normal side effect of preview; if changed, preserve and inspect.
    grants={}
    for op in ("execute","receipt"):
        grants[op]={"before":sum(r[2]==op for r in a),"after":sum(r[2]==op for r in b),"live":sum(r[2]==op and r[4]==0 and r[3]>now for r in b),"expired":sum(r[2]==op and r[4]==0 and r[3]<=now for r in b),"revoked":sum(r[2]==op and r[4]==1 for r in b)}
    foreign_grants=sum(r[1]!=attempt for r in b)
    if foreign_grants or a!=b:issues.append("GRANT_DELTA_OR_FOREIGN")
    if sum(g["live"] for g in grants.values()):issues.append("LIVE_GRANT")
    # Reconstruct only the no-new-export branch of the old closure predicate.
    # Expiry/nonce checks below are new present-state guards, not retrospective cause.
    if closure_status=="MISSING":old_review="STATUS_MISSING"
    elif durable or new["active_devices"]!=1 or new["active_credentials"]!=1 or new["unsettled_jobs"] or new["running_attempts"] or new["unconfirmed_invitations"] or foreign_grants or any(roots.values()):old_review="COMPATIBLE_WITH_OBSERVED_DELTA"
    else:old_review="NOT_EXPLAINED_BY_CURRENT_DELTA"
    margin=max(0,expiry-now)
    if not same_identity or margin<=3900:issues.append("CREDENTIAL_REVIEW")
    if new["active_devices"]!=1 or new["active_credentials"]!=1:issues.append("ACTIVE_IDENTITY_COUNT")
    return {"classification":"EXISTING_DELTA_CLEAN_CANDIDATE" if not issues else "REVIEW_PRESERVE_STATE",
            "issues":issues,"durable_delta":durable,"ephemeral_delta":ephemeral,
            "historical_durable_equal":not durable,"identity_equal":same_identity,"mix_frame_work_rows_equal":same_mix_frame,
            "no_new_export":export_count==0,"export_tasks":export_count,"unsettled_jobs":new["unsettled_jobs"],
            "running_attempts":new["running_attempts"],"unconfirmed_invitations":new["unconfirmed_invitations"],
            "active_devices":new["active_devices"],"active_credentials":new["active_credentials"],
            "baseline_credential_remaining_s":margin,"credential_margin_ok":same_identity and margin>3900,
            "terminal_grants":grants,"foreign_grants":foreign_grants,"clock_advance_s":hi-lo,
            "nonce_delta_contract_compatible":clock_ok and lifecycle_ok and channel_ok and "NONCE_CROSS_COLLISION" not in issues,
            "server_root_direct_entries":roots,"recorded_continuity_status":closure_status,
            "previous_review_relation":old_review,"current_delta_requires_review":bool(issues),"cause_of_preview_stop":"NOT_ESTABLISHED",
            "local_cese_and_preview_cleanup":"SEPARATE","continuation_authorized":False}

def main():
    phase="CLOSED"
    try:
        need(os.geteuid()==0 and sys.argv[1:]==["FER_JM_H43_RECONCILE07_DELTA_RO_APPROVED"] and sys.flags.optimize==0)
        lock=Path("/run/lock/montara-wan-web.lock");need(lock.resolve()==lock)
        with os.fdopen(os.open(lock,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as lk:
            st=os.fstat(lk.fileno());need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1)
            fcntl.flock(lk,fcntl.LOCK_EX|fcntl.LOCK_NB);closed()
            for name in ("montara-h43-cutoff-07.timer","montara-h43-cutoff-07.service"):
                need(subprocess.check_output(["/usr/bin/systemctl","show",name,"-p","LoadState","--value"],text=True,timeout=4).strip()=="not-found")
            need(not any(os.path.lexists(p) for p in (C/"relay/h43-window-07.conf",C/"core/.h43-window-07")))
            phase="REPORT07"
            hits=[]
            for d in Path("/root").glob("montara-h43-window.*"):
                st=d.lstat()
                if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o700:continue
                q=d/"report.txt"
                if q.is_file() and not q.is_symlink() and read_private(q,0,8192)==REPORT07:hits.append(d)
            need(len(hits)==1)
            root=hits[0];need(read_private(root/"backup-after.ok",0,128)==b"PASS\n" and read_private(root/"history-after.status",0,128)==b"PASS\n")
            status=root/"continuity-after.status"
            raw=read_private(status,0,128) if os.path.lexists(status) else b"MISSING\n"
            need(raw in (b"REVIEW\n",b"MISSING\n"));closure_status=raw.decode("ascii").strip()
            phase="PINS"
            uid=pwd.getpwnam("montara-wan-core").pw_uid
            directory(C/"pins",0);directory(C/"core",uid);directory(D/"db",uid);directory(BK,0)
            a=json.loads(read_private(C/"pins/authority-ca.json",0));b=json.loads(read_private(C/"pins/authority-db.json",0));p=json.loads(read_private(C/"core/pilot.json",uid))
            need(a=={k:b[k] for k in ("client_ca_sha256","server_ca_sha256","server_leaf_sha256")})
            for k,name in (("client_ca_sha256","client-ca.pem"),("server_ca_sha256","server-ca.pem"),("server_leaf_sha256","server-leaf.pem")):
                need(hashlib.sha256(ssl.PEM_cert_to_DER_cert(read_private(C/"core"/name,uid).decode("ascii"))).hexdigest()==a[k])
            identity=b["db_identity"];ca=a["client_ca_sha256"]
            need(p["db_identity"]==identity and p["ca_sha256"]==ca and p["environment"]==b["environment"]=="h43-physical" and p["close_at"]==0 and len(p["allowed_subjects"])==1)
            phase="DIFFERENTIAL_SNAPSHOTS"
            prior=BK/"before-07";after=BK/"after-07";live=D/"db/core.sqlite"
            authority=read_private(D/"authority/authority.json",uid)
            for d in (prior,after):
                directory(d,0);directory(d/"authority",0)
                need(set(v.name for v in d.iterdir())=={"core.sqlite","authority","snapshot.json"} and set(v.name for v in (d/"authority").iterdir())=={"authority.json"})
                need(read_private(d/"authority/authority.json",0)==authority)
            mb=manifest(prior/"snapshot.json",0,identity,ca,"before");ma=manifest(after/"snapshot.json",0,identity,ca,"after")
            need(not mb["quiescent"])
            # The root scope.closed was written by admitted wrapper07 from
            # after06. It links before07 to the already reconciled baseline.
            anchor_raw=read_private(root/"scope.closed",0,8192);anchor=json.loads(anchor_raw)
            need(set(anchor)=={"project","owner","device","recipe","credential_expiry","logical_sha256"})
            need(anchor["logical_sha256"]==mb["logical_sha256"])
            with ExitStack() as stack:
                start,bs=open_ro(stack,prior/"core.sqlite",0);end,as_=open_ro(stack,after/"core.sqlite",0);current,ls=open_ro(stack,live,uid)
                need([ls.st_dev,ls.st_ino]==identity)
                need(logical(start)==mb["logical_sha256"] and counts(start)==mb["counts"])
                need(logical(end)==logical(current)==ma["logical_sha256"] and counts(end)==counts(current)==ma["counts"])
                need(scope(start)==scope(end)==scope(current) and scope(start)[:2]==(anchor["project"],anchor["owner"]) and p["allowed_subjects"]==[scope(end)[2]])
                need(only(start,"SELECT device_id FROM mix_revisions WHERE revision=3")== (anchor["device"],) and only(start,"SELECT id FROM recipe_revisions WHERE revision=1")== (anchor["recipe"],))
                need(only(start,"SELECT expires FROM channel_credentials WHERE device_id=? AND revoked=0",(anchor["device"],))==(anchor["credential_expiry"],))
                for c in (end,current):need(c.execute("PRAGMA quick_check").fetchall()==[("ok",)] and c.execute("PRAGMA foreign_key_check").fetchall()==[])
                roots={}
                for name in ("media","work","artifacts"):
                    d=D/name;directory(d,uid);roots[name]=sum(1 for _ in d.iterdir())
                phase="DELTA07"
                result=compare07(start,end,int(time.time()),roots,closure_status)
                checks=((prior/"core.sqlite",0,bs),(after/"core.sqlite",0,as_),(live,uid,ls))
                for path,owner,st in checks:check_ro(path,owner,st)
            phase="FINAL"
            closed()
            need(read_private(root/"report.txt",0,8192)==REPORT07 and read_private(root/"backup-after.ok",0,128)==b"PASS\n" and read_private(root/"history-after.status",0,128)==b"PASS\n")
            need((read_private(status,0,128) if os.path.lexists(status) else b"MISSING\n")==raw and read_private(root/"scope.closed",0,8192)==anchor_raw)
            need(all(sum(1 for _ in (D/name).iterdir())==n for name,n in roots.items()))
            need(all(read_private(d/"authority/authority.json",0)==authority for d in (prior,after)) and read_private(D/"authority/authority.json",uid)==authority and json.loads(read_private(C/"core/pilot.json",uid))==p)
            need(manifest(prior/"snapshot.json",0,identity,ca,"before")==mb and manifest(after/"snapshot.json",0,identity,ca,"after")==ma)
            for path,owner,st in checks:check_ro(path,owner,st)
            result.update(before07_matches_admitted_after06=True,after07_live_digest_match=True,scope_and_ca_match=True)
            print("H43_RECONCILE07_DELTA_RO="+json.dumps(result,sort_keys=True,separators=(",",":")),flush=True)
            print("H43_RECONCILE07_DELTA=PASS_READ_ONLY NO_WAN NO_MUTATION NO_REPLAY PRIOR06_NOT_REPEATED",flush=True)
        return 0
    except Exception as exc:
        print("H43_RECONCILE07_DELTA=STOP phase="+phase+" kind="+type(exc).__name__+" PRESERVE NO_RETRY",flush=True)
        return 1
if __name__=="__main__":sys.exit(main())
