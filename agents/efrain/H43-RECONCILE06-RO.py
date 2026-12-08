#!/usr/bin/env python3
"""H43 #94: closed after06 reconciliation, no mutation or WAN."""
import fcntl,hashlib,hmac,json,math,os,pwd,sqlite3,ssl,stat,subprocess,sys,time
from contextlib import ExitStack,closing
from pathlib import Path
from uuid import UUID

D=Path("/var/lib/montara-h43")
C=Path("/etc/montara-h43")
BK=Path("/var/lib/montara-h43-backups")
REPORT06="H43_WAN_BEGIN attempt=06 ordinary_format6=1\nGUARD_STEP=COLLISIONS\nH43_PRIOR_CLOSED_REPORT_EXACT=PASS\nGUARD_STEP=H2_SERVICES\nGUARD_STEP=H43_AND_H3_UNIT_STATE\nGUARD_UNIT=montara-h43-core.service\nGUARD_UNIT=montara-h43-ingress.service\nGUARD_UNIT=montara-h43-relay.service\nGUARD_UNIT=montara-wan-core.service\nGUARD_UNIT=montara-wan-ingress.service\nGUARD_UNIT=montara-wan-relay.service\nGUARD_STEP=CLOCK_UFW_NFT\nGUARD_STEP=NFT_EXACT_CURRENT\nCURRENT_NFT_9_RULES_EXACT=PASS\nGUARD_STEP=H43_EFFECTIVE_UNIT_PROPERTIES\nGUARD_UNIT=montara-h43-core.service\nGUARD_UNIT=montara-h43-ingress.service\nGUARD_UNIT=montara-h43-relay.service\nGUARD_STEP=ROOT_PINS_AND_PROFILE\nGUARD_STEP=CERT_VALIDITY\nH43_IDENTITY_VALIDITY_GUARD_AND_UNITS=PASS\nCOMPANION_EXTERNAL_DENY=PASS\nGUARD_STEP=PRIVATE_NETWORK_INPUT\nNETWORK_AND_UFW_NEW_FLOW_PRECONDITIONS=PASS DESTINATION_REUSED=1\nCURRENT_DB_CLIENT_CA_REVOCATION_LEDGER_BACKUP=PASS\nH43_AFTER05_STATE_EXACT=PASS\nH43_R1_R2_TERMINAL04_REVOKED_LEDGER_EXACT=PASS\nCUTOFF_ARMED_EMPTY_ADMISSION=PASS max_minutes=60 cutoff_minutes=55\nCORE_REAL_READY_LOOPBACK_AND_INGRESS_ACL=PASS\nCLOUDFLARED_LOCAL_READY_CONNECTION=PASS\nH43_WEB_READY_COMPANION_DENIED=PASS\nWAN_CONTROL_CLOSE_AT_EPOCH=1796766656\nCORE_CLOSE_AT_EPOCH=1796767256\nH43_OWNER_PROJECT_EXACT_READBACK=PASS\nH43_AFTER05_DIGEST_UNCHANGED_BEFORE_ADMISSION=PASS\nH43_INIT_READY_NO_EFFECTS_OPERATOR_CONFIRMED=PASS\nUFW_EXACT_RULE_AND_EMPTY_BARRIER=PASS RELAY_NOT_STARTED=1\nRELAY_REAL_IPV4_BIND_UID_NNP_CAP0=PASS ADMISSION_CLOSED=1\nWAN_IPV4_SINGLE_SOURCE_TIMEOUT=PASS\nH43_WAN_READY=PASS\nWAN_ADMISSION_CLOSED_AND_OWN_UFW_NFT_RETIRED=PASS\nH43_WINDOW_CLOSED_SERVICES_0_PROFILE_0=PASS\nH2_SLOT_SERVICES_UFW_NFT_UNCHANGED=PASS\nPOST_WINDOW_DB_CA_BACKUP=PASS\nH43_HISTORICAL_ROWS_PRESERVED=PASS\nDB_RECONCILIATION=REVIEW_PRESERVE_STATE\nH43_WAN_HOST=STOP phase=ATTENDED_WAN rc=1\nPRIVATE_TRACE_LOCATIONS=UNAVAILABLE\nAV_HUMAN_RECEIPT_EDGE_AND_DEVICE_RECONCILIATION=SEPARATE_EVIDENCE\n".encode("ascii")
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
    return out
ALL_TABLES=set(TABLES)|{"pairing_scope","lifecycle_clock"}
DURABLE=set(TABLES)-{"pairing_requests","pairing_nonce_history","channel_nonces","lifecycle_nonces","companion_grants"}
def only(db,sql,args=()):
    rows=db.execute(sql,args).fetchall();need(len(rows)==1);return rows[0]
def validate_terminal(c):
    out=summarize(c);n=out["counts"];q=out["ledger_counts"]
    need(all(out["flags"].values()) and all(q[k]==0 for k in QUIET) and q["receipts"]==0)
    need(n["accounts"]==n["projects"]==n["oidc_identities"]==1)
    need(n["mix_revisions"]==2 and n["lifecycle_originals"]==n["assets"]==n["representations"]==8 and out["original_kinds"]=={"audio":4,"video":4})
    need(n["jobs"]==n["tasks"]==n["attempts"]==n["mix_tasks"]==n["companion_tasks"]==n["channel_assignments"]==n["companion_deliveries"]==1)
    need(all(n[k]==0 for k in ("companion_grants","recipe_revisions","recipe_inputs","export_snapshots","artifact_publications")))
    need(out["mix_stage_counts"]=={"saved_no_task":1,"task_without_master":1,"task_with_master":0})
    project,owner,subject=scope(c)
    r1,r2=c.execute("SELECT id,project_id,revision,parent_id,device_id FROM mix_revisions ORDER BY revision").fetchall()
    need(r1[1]==r2[1]==project and r1[2:4]==(1,None) and r2[2:4]==(2,r1[0]) and r1[4]!=r2[4])
    job,req,jstate,gen,result=only(c,"SELECT id,request_key,state,generation,result FROM jobs WHERE project_id=?",(project,))
    task,tjob,kind,recipe,tstate=only(c,"SELECT id,job_id,kind,recipe_id,state FROM tasks")
    attempt,ajob,atask,agen,astate=only(c,"SELECT id,job_id,task_id,generation,state FROM attempts")
    need(tjob==ajob==job and task==atask and gen==agen==1 and jstate==tstate==astate=="cancelled" and kind=="mix" and result is None and recipe is None)
    need(only(c,"SELECT task_id,mix_revision_id,representation_id,manifest_json FROM mix_tasks")== (task,r2[0],None,None))
    need(only(c,"SELECT task_id FROM companion_tasks")== (task,))
    need(only(c,"SELECT attempt_id,device_id,request_id FROM channel_assignments")== (attempt,r2[4],req))
    need(only(c,"SELECT attempt_id,request_id,receipt,location_id FROM companion_deliveries")== (attempt,req,None,None))
    for r in (r1,r2):
        need(only(c,"SELECT owner_id,project_id,revoked FROM channel_devices WHERE id=?",(r[4],))==(owner,project,1))
        need(one(c,"SELECT count(*) FROM lifecycle_originals WHERE device_id=?",(r[4],))==4)
    return project,owner,subject
def image_schema(c):
    schema=tuple(c.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"))
    need({r[1] for r in schema if r[0]=="table"}==ALL_TABLES)
    return schema
def history_preserved(before,after):
    # All durable historical rows including cancelled job/attempt, R1/R2,
    # original/media/representation IDs, issued ledger and confirmed invitations.
    # Ephemeral nonces/grants/requests may expire by contract; high_water may advance.
    need(image_schema(before)==image_schema(after) and scope(before)==scope(after))
    for table in sorted(DURABLE):
        need(set(before.execute("SELECT * FROM "+table))<=set(after.execute("SELECT * FROM "+table)))
    # _collect_pairing may retire tombstones only once a fingerprint is
    # permanently enrolled; unregistered historical tombstones stay intact.
    enrolled={r[0] for r in after.execute("SELECT fingerprint FROM channel_credentials")}
    need({r for r in before.execute("SELECT * FROM pairing_nonce_history") if r[0] not in enrolled}<=set(after.execute("SELECT * FROM pairing_nonce_history")))
    need(tuple(before.execute("SELECT * FROM pairing_scope"))==tuple(after.execute("SELECT * FROM pairing_scope")))
    need(one(after,"SELECT high_water FROM lifecycle_clock WHERE singleton=1")>=one(before,"SELECT high_water FROM lifecycle_clock WHERE singleton=1"))
def digest(document):
    return hashlib.sha256(json.dumps(document,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")).hexdigest()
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

# Correlation output is intentionally a bounded set of enums and counts, never IDs.
def grant_summary(db,attempt,now):
    out={op:{"unrevoked_live":0,"unrevoked_expired":0,"revoked":0} for op in ("execute","receipt")}
    for op,expiry,revoked in db.execute("SELECT operation,expires,revoked FROM companion_grants WHERE attempt_id=?",(attempt,)):
        need(op in out and type(expiry) is int and revoked in (0,1))
        out[op]["revoked" if revoked else "unrevoked_expired" if expiry<=now else "unrevoked_live"]+=1
    return out

def chain06(before,db,now):
    history_preserved(before,db)
    validate_terminal(before)
    out=summarize(db);n=out["counts"];q=out["ledger_counts"]
    result={"classification":"REVIEW_PRESERVE_STATE","historical_preserved":True,
            "counts":n,"ledger_counts":q,"job_states":out["job_states"],"task_kinds":out["task_kinds"],
            "attempt_states":out["attempt_states"],"original_kinds":out["original_kinds"],"mix_stage_counts":out["mix_stage_counts"],
            "mix_receipt_exact":False,"master_registered":False,"frame_recipe_exact":False,
            "export_jobs":out["task_kinds"]["export"],"export_snapshots":n["export_snapshots"],
            "artifact_publications":n["artifact_publications"],"credential_admissible_now":False,
            "local_availability_verified":False,"continuation_authorized":False,"domain_validation":"SEPARATE"}
    # If new effects differ from the expected single MIX + saved frame, report
    # state/counts and stop classification, not the read-only reconciliation.
    phase="R3"
    private=None
    try:
        project,owner,sub=scope(db)
        need(n["mix_revisions"]==3 and n["lifecycle_originals"]==12 and out["original_kinds"]=={"audio":6,"video":6})
        r1,r2,r3=db.execute("SELECT id,project_id,revision,parent_id,device_id,plan,plan_sha256 FROM mix_revisions ORDER BY revision").fetchall()
        need(r3[1:4]==(project,3,r2[0]) and r3[4] not in (r1[4],r2[4]))
        device=r3[4]
        need(not one(before,"SELECT count(*) FROM channel_devices WHERE id=?",(device,)))
        dev=only(db,"SELECT owner_id,project_id,origin,environment,revoked FROM channel_devices WHERE id=?",(device,))
        need(dev[:2]==(owner,project) and dev[3]=="h43-physical")
        fp,expiry,revoked=only(db,"SELECT fingerprint,expires,revoked FROM channel_credentials WHERE device_id=?",(device,))
        need(only(db,"SELECT expires FROM remote_issued_keys WHERE fingerprint=?",(fp,))==(expiry,))
        need(only(db,"SELECT owner_id,project_id,confirmed,previous_fingerprint,certificate_sha256 FROM remote_invitations WHERE device_id=?",(device,))==(owner,project,1,None,fp))
        result.update(device_revoked=bool(dev[4]),credential_revoked=bool(revoked),
                      credential_expired=expiry<=now,credential_remaining_seconds=max(0,expiry-now),
                      credential_admissible_now=not dev[4] and not revoked and expiry>now+3900)
        need(one(db,"SELECT count(*) FROM lifecycle_originals WHERE device_id=?",(device,))==4)
        def originals(c,d):
            return sorted(c.execute("SELECT a.kind,r.sha256,r.size_bytes FROM lifecycle_originals l JOIN representations r ON r.id=l.representation_id JOIN assets a ON a.id=r.asset_id WHERE l.device_id=?",(d,)))
        need(originals(before,r2[4])==originals(db,device))
        plan=json.loads(r3[5]);need(digest(plan)==r3[6] and plan["mix_revision_id"]==r3[0] and plan["schema"]==1 and plan["profile"]=="mix-pcm-lab-v1" and plan["sample_rate"]==48000)
        need(len(plan["tracks"])==2 and len({v["representation_id"] for v in plan["tracks"]})==2)
        sources=[]
        for track in plan["tracks"]:
            rep=track["representation_id"]
            sha,size,revision,kind,loc=only(db,"SELECT r.sha256,r.size_bytes,r.revision,a.kind,l.location_id FROM representations r JOIN assets a ON a.id=r.asset_id JOIN lifecycle_originals l ON l.representation_id=r.id WHERE r.id=? AND l.device_id=? AND a.project_id=?",(rep,device,project))
            need((sha,size,revision,kind)==(track["sha256"],track["size_bytes"],1,"audio") and not one(before,"SELECT count(*) FROM representations WHERE id=?",(rep,)))
            sources.append({"representation_id":rep,"sha256":sha,"size_bytes":size,"revision":revision,"kind":kind,"role":"original","catalog_location_ids":[loc]})
        phase="MIX"
        task,master,master_json=only(db,"SELECT task_id,representation_id,manifest_json FROM mix_tasks WHERE mix_revision_id=?",(r3[0],))
        job,kind,recipe,tstate=only(db,"SELECT job_id,kind,recipe_id,state FROM tasks WHERE id=?",(task,))
        jproject,key,jstate,generation,jresult=only(db,"SELECT project_id,request_key,state,generation,result FROM jobs WHERE id=?",(job,))
        attempt,ajob,agen,astate=only(db,"SELECT id,job_id,generation,state FROM attempts WHERE task_id=?",(task,))
        result.update(mix_job_state=jstate,mix_task_state=tstate,mix_attempt_state=astate,mix_grants=grant_summary(db,attempt,now))
        need(jproject==project and ajob==job and generation==agen==1 and kind=="mix" and recipe is None)
        need(only(db,"SELECT task_id FROM companion_tasks WHERE task_id=?",(task,))==(task,))
        need(only(db,"SELECT device_id,request_id FROM channel_assignments WHERE attempt_id=?",(attempt,))==(device,key))
        req,envelope_json,receipt_json,location=only(db,"SELECT request_id,envelope,receipt,location_id FROM companion_deliveries WHERE attempt_id=?",(attempt,))
        envelope=json.loads(envelope_json)
        ref={"owner":owner,"device":device,"origin":dev[2],"environment":dev[3],"project":project,"job":job,"task":task,"attempt":attempt,"generation":1,"operation":"mix"}
        need(req==key and envelope=={"schema":1,"protocol":1,"capability":"mix.pcm.v1","profile":plan["profile"],"scope":ref,"request_id":key,"snapshot_sha256":r3[6],"snapshot":plan,"sources":sources,"max_candidate_bytes":32*1024**2})
        need((jstate,tstate,astate,jresult)==("succeeded","succeeded","succeeded",attempt) and master is not None and master_json is not None and receipt_json is not None and location is not None)
        sha,size,rev,kind,prj=only(db,"SELECT r.sha256,r.size_bytes,r.revision,a.kind,a.project_id FROM representations r JOIN assets a ON a.id=r.asset_id WHERE r.id=?",(master,))
        need((rev,kind,prj)==(1,"audio",project) and not one(before,"SELECT count(*) FROM representations WHERE id=?",(master,)))
        binding={"representation_id":master,"mix_revision_id":r3[0],"mix_plan_sha256":r3[6],"sha256":sha,"size_bytes":size}
        receipt={"schema":1,"receipt_id":attempt,"job_id":job,"task_id":task,"attempt_id":attempt,"generation":1,"request_id":key,"mix_revision_id":r3[0],"mix_plan_sha256":r3[6],"envelope_sha256":digest(envelope),"binding":binding,"location":{"kind":"local","id":location,"device":device},"availability":"unverified_local"}
        need(json.loads(receipt_json)==receipt)
        manifest_doc=json.loads(master_json)
        need(set(manifest_doc)=={"schema","profile","mix_revision_id","mix_plan_sha256","mixer_revision","wrapper_revision","master","meter","applied_controls_sha256"})
        need(all(manifest_doc[k]==plan[k] for k in ("schema","profile","mix_revision_id","mixer_revision","wrapper_revision")) and manifest_doc["mix_plan_sha256"]==r3[6])
        m=manifest_doc["master"];need(set(m)=={"sha256","size_bytes","sample_rate","channels","frames","sample_width","codec"})
        need((m["sha256"],m["size_bytes"],m["sample_rate"],m["channels"],m["frames"])==(sha,size,48000,2,plan["sample_count"]))
        need((m["sample_width"],m["codec"]) in ((3,"pcm_s24le"),(4,"pcm_f32le")) and m["frames"]*2*m["sample_width"]+44<=size<=32*1024**2)
        meter=manifest_doc["meter"];need(set(meter)=={"integrated_lufs","true_peak_dbfs","target_lufs","ceiling_dbfs"} and all(type(v) in (int,float) and math.isfinite(v) and -10000<=v<=10000 for v in meter.values()) and meter["target_lufs"]==-15 and meter["ceiling_dbfs"]==-1 and meter["true_peak_dbfs"]<=-1)
        need(type(manifest_doc["applied_controls_sha256"]) is str and len(manifest_doc["applied_controls_sha256"])==64 and all(v in "0123456789abcdef" for v in manifest_doc["applied_controls_sha256"]))
        result.update(mix_receipt_exact=True,master_registered=True)
        private={"identity":{"owner":owner,"project":project,"device":device,"fingerprint":fp},"receipt":receipt,"manifest":manifest_doc}
        phase="FRAME"
        recipes=db.execute("SELECT id,project_id,revision,parent_id,master_id,shots_json,profile_json FROM recipe_revisions ORDER BY revision").fetchall()
        need(len(recipes)>=1)
        last=None;total=0
        for i,row in enumerate(recipes,1):
            rid,prj,rev,parent,mid,shots_json,profile_json=row
            need((prj,rev,parent,mid)==(project,i,last,master))
            shots=json.loads(shots_json);profile=json.loads(profile_json)
            need(set(shots)=={"schema","shots"} and shots["schema"]==2 and 1<=len(shots["shots"])<=1000)
            total=0;cameras=set()
            for shot in shots["shots"]:
                need(set(shot)=={"representation_id","song_start_frame","source_start_frame","frame_count"})
                rep=shot["representation_id"]
                need(rep!=master and all(type(shot[k]) is int for k in ("song_start_frame","source_start_frame","frame_count")) and shot["song_start_frame"]==total and shot["source_start_frame"]>=0 and shot["frame_count"]>0)
                need(only(db,"SELECT a.kind,a.project_id,l.device_id FROM lifecycle_originals l JOIN representations r ON r.id=l.representation_id JOIN assets a ON a.id=r.asset_id WHERE l.representation_id=?",(rep,))==("video",project,device))
                cameras.add(rep);total+=shot["frame_count"]
            need(total*1600<=m["frames"] and {v[0] for v in db.execute("SELECT representation_id FROM recipe_inputs WHERE recipe_id=?",(rid,))}==cameras|{master})
            last=rid
        result.update(frame_recipe_exact=True,frame_revision=len(recipes),frame_shots=len(shots["shots"]),frame_count=total)
        private["recipe"]={"id":last,"project_id":project,"revision":len(recipes),"parent_id":recipes[-1][3],"master_representation_id":master,"shots":shots["shots"],"profile":profile,"schema":2}
        phase="CONTINUITY"
        # Zero new export, no unsettled jobs, one active device/credential, no pending invitation.
        # Old grant rows may be valid receipt/execute tokens on a terminal job; never delete here.
        need(n["jobs"]==n["tasks"]==n["attempts"]==n["mix_tasks"]==n["companion_tasks"]==n["channel_assignments"]==n["companion_deliveries"]==2)
        need(n["assets"]==n["representations"]==13 and q["receipts"]==1 and n["export_snapshots"]==n["artifact_publications"]==0 and out["task_kinds"]=={"synthetic":0,"export":0,"mix":2})
        need(q["unsettled_jobs"]==q["running_attempts"]==q["unconfirmed_invitations"]==0 and q["active_devices"]==q["active_credentials"]==1)
        need(not one(db,"SELECT count(*) FROM companion_grants WHERE attempt_id<>?",(attempt,)))
        result["classification"]="R3_COMMITTED_FRAME_SAVED_EXISTING_CANDIDATE" if result["credential_admissible_now"] else "R3_COMMITTED_FRAME_SAVED_CREDENTIAL_REVIEW"
    except (ValueError,TypeError,KeyError,IndexError,sqlite3.Error):
        result["review_phase"]=phase
    return result,private

def private_compare(private):
    # Optional same-session compare from local evidence. No secret output.
    import termios,select
    fd=os.open("/dev/tty",os.O_RDWR|os.O_NOCTTY)
    old=termios.tcgetattr(fd);new=list(old);new[3]&=~(termios.ECHO|termios.ECHONL)
    try:
        need(os.isatty(fd) and old[3]&termios.ICANON)
        termios.tcsetattr(fd,termios.TCSAFLUSH,new)
        os.write(fd,b"Token privado H43-06 de correlacion (Enter si no disponible): ")
        need(bool(select.select([fd],[],[],120)[0]))
        raw=os.read(fd,2048);need(raw.endswith(b"\n") and len(raw)<2048)
    finally:
        termios.tcsetattr(fd,termios.TCSADRAIN,old);os.write(fd,b"\n");os.close(fd)
    names=("identity","receipt","manifest","recipe")
    out={k:"NOT_AVAILABLE" for k in names}
    if not raw.strip():return out
    token=json.loads(raw)
    need(type(token) is dict and set(token)=={"key",*names})
    def valid(v):return type(v) is str and len(v)==64 and all(c in "0123456789abcdef" for c in v)
    need(valid(token["key"]) and all(token[k] is None or valid(token[k]) for k in names))
    for k in names:
        if token[k] is not None:
            if private is None or k not in private:out[k]="MISMATCH"
            else:
                tag=hmac.new(bytes.fromhex(token["key"]),json.dumps(private[k],sort_keys=True,separators=(",",":"),allow_nan=False).encode(),hashlib.sha256).hexdigest()
                out[k]="MATCH" if hmac.compare_digest(token[k],tag) else "MISMATCH"
    return out

def main():
    phase="CLOSED"
    try:
        need(os.geteuid()==0 and len(sys.argv)==2 and sys.argv[1] in ("FER_JM_H43_RECONCILE06_RO_APPROVED","FER_JM_H43_RECONCILE06_RO_COMPARE_APPROVED") and sys.flags.optimize==0)
        lock=Path("/run/lock/montara-wan-web.lock");need(lock.resolve()==lock)
        with os.fdopen(os.open(lock,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as lk:
            st=os.fstat(lk.fileno());need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1)
            fcntl.flock(lk,fcntl.LOCK_EX|fcntl.LOCK_NB);closed()
            for name in ("montara-h43-cutoff-06.timer","montara-h43-cutoff-06.service"):
                need(subprocess.check_output(["/usr/bin/systemctl","show",name,"-p","LoadState","--value"],text=True,timeout=4).strip()=="not-found")
            need(not os.path.lexists(C/"relay/h43-window-06.conf"))
            phase="PRIOR_REPORT"
            hits=0
            for d in Path("/root").glob("montara-h43-window.*"):
                st=d.lstat()
                if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o700:continue
                q=d/"report.txt"
                if q.is_file() and not q.is_symlink() and read_private(q,0,8192)==REPORT06:hits+=1
            need(hits==1)
            phase="PINS"
            uid=pwd.getpwnam("montara-wan-core").pw_uid
            directory(C/"pins",0);directory(C/"core",uid);directory(D/"db",uid);directory(BK,0)
            a=json.loads(read_private(C/"pins/authority-ca.json",0));b=json.loads(read_private(C/"pins/authority-db.json",0));p=json.loads(read_private(C/"core/pilot.json",uid))
            need(a=={k:b[k] for k in ("client_ca_sha256","server_ca_sha256","server_leaf_sha256")})
            for k,name in (("client_ca_sha256","client-ca.pem"),("server_ca_sha256","server-ca.pem"),("server_leaf_sha256","server-leaf.pem")):
                need(hashlib.sha256(ssl.PEM_cert_to_DER_cert(read_private(C/"core"/name,uid).decode("ascii"))).hexdigest()==a[k])
            identity=b["db_identity"];ca=a["client_ca_sha256"]
            need(p["db_identity"]==identity and p["ca_sha256"]==ca and p["environment"]==b["environment"]=="h43-physical" and p["close_at"]==0 and len(p["allowed_subjects"])==1)
            live=D/"db/core.sqlite";st=regular(live,uid,MAX_DB);need([st.st_dev,st.st_ino]==identity)
            phase="SNAPSHOTS"
            prior=BK/"after-05";before=BK/"before-06";after=BK/"after-06"
            for d in (prior,before,after):
                directory(d,0);directory(d/"authority",0)
                need(set(v.name for v in d.iterdir())=={"core.sqlite","authority","snapshot.json"} and set(v.name for v in (d/"authority").iterdir())=={"authority.json"})
            # Equality by bytes within root memory only; never output authority contents.
            authority=read_private(D/"authority/authority.json",uid)
            need(all(read_private(d/"authority/authority.json",0)==authority for d in (prior,before,after)))
            m5=manifest(prior/"snapshot.json",0,identity,ca,"after");mb=manifest(before/"snapshot.json",0,identity,ca,"before");ma=manifest(after/"snapshot.json",0,identity,ca,"after")
            need(m5["quiescent"] and dict(mb,phase="after")==m5 and not ma["quiescent"])
            phase="SQLITE_RO"
            with ExitStack() as stack:
                old,o_st=open_ro(stack,prior/"core.sqlite",0);base,b_st=open_ro(stack,before/"core.sqlite",0);end,a_st=open_ro(stack,after/"core.sqlite",0);current,l_st=open_ro(stack,live,uid)
                need([l_st.st_dev,l_st.st_ino]==identity)
                need(logical(old)==logical(base)==m5["logical_sha256"] and counts(old)==counts(base)==m5["counts"])
                need(logical(end)==logical(current)==ma["logical_sha256"] and counts(end)==counts(current)==ma["counts"])
                need(scope(old)==scope(base)==scope(end)==scope(current) and p["allowed_subjects"]==[scope(end)[2]])
                for c in (old,base,end,current):
                    need(c.execute("PRAGMA quick_check").fetchall()==[("ok",)] and c.execute("PRAGMA foreign_key_check").fetchall()==[])
                phase="CORRELATE06"
                result,private=chain06(base,end,int(time.time()))
                result["private_crosscheck"]=private_compare(private) if sys.argv[1].endswith("_COMPARE_APPROVED") else {k:"NOT_AVAILABLE" for k in ("identity","receipt","manifest","recipe")}
                checks=((prior/"core.sqlite",0,o_st),(before/"core.sqlite",0,b_st),(after/"core.sqlite",0,a_st),(live,uid,l_st))
                for path,owner,st in checks:check_ro(path,owner,st)
            phase="FINAL"
            roots={}
            for name in ("media","work","artifacts"):
                d=D/name;directory(d,uid);roots[name]=sum(1 for _ in d.iterdir())
            closed()
            need(read_private(D/"authority/authority.json",uid)==authority and json.loads(read_private(C/"core/pilot.json",uid))==p)
            for path,owner,st in checks:check_ro(path,owner,st)
            result.update(scope_and_digest_match=True,server_root_direct_entries=roots,review_server_root_effects=any(roots.values()),physical_cese_verified=False,continuation_authorized=False)
            if any(roots.values()) or "MISMATCH" in result["private_crosscheck"].values():result["classification"]="REVIEW_PRESERVE_STATE"
            print("H43_RECONCILE06_RO="+json.dumps(result,sort_keys=True,separators=(",",":")),flush=True)
            print("H43_RECONCILE06=PASS_READ_ONLY NO_WAN NO_MUTATION NO_REPLAY",flush=True)
        return 0
    except Exception as exc:
        print("H43_RECONCILE06=STOP phase="+phase+" kind="+type(exc).__name__+" PRESERVE NO_RETRY",flush=True)
        return 1
if __name__=="__main__":sys.exit(main())
