#!/usr/bin/env python3
"""H43 #93: one-shot offline recovery04. Reuses proven RO helpers; operator authorization required."""
import fcntl,hashlib,json,os,pwd,sqlite3,ssl,stat,subprocess,sys
from contextlib import ExitStack,closing
from pathlib import Path
from uuid import UUID

D=Path("/var/lib/montara-h43")
C=Path("/etc/montara-h43")
BK=Path("/var/lib/montara-h43-backups")
REPORT04="H43_WAN_BEGIN attempt=04\nGUARD_STEP=COLLISIONS\nH43_PRIOR_CLOSED_REPORT_EXACT=PASS\nGUARD_STEP=H2_SERVICES\nGUARD_STEP=H43_AND_H3_UNIT_STATE\nGUARD_UNIT=montara-h43-core.service\nGUARD_UNIT=montara-h43-ingress.service\nGUARD_UNIT=montara-h43-relay.service\nGUARD_UNIT=montara-wan-core.service\nGUARD_UNIT=montara-wan-ingress.service\nGUARD_UNIT=montara-wan-relay.service\nGUARD_STEP=CLOCK_UFW_NFT\nGUARD_STEP=NFT_EXACT_CURRENT\nCURRENT_NFT_9_RULES_EXACT=PASS\nGUARD_STEP=H43_EFFECTIVE_UNIT_PROPERTIES\nGUARD_UNIT=montara-h43-core.service\nGUARD_UNIT=montara-h43-ingress.service\nGUARD_UNIT=montara-h43-relay.service\nGUARD_STEP=ROOT_PINS_AND_PROFILE\nGUARD_STEP=CERT_VALIDITY\nH43_IDENTITY_VALIDITY_GUARD_AND_UNITS=PASS\nCOMPANION_EXTERNAL_DENY=PASS\nGUARD_STEP=PRIVATE_NETWORK_INPUT\nNETWORK_AND_UFW_NEW_FLOW_PRECONDITIONS=PASS DESTINATION_REUSED=1\nCURRENT_DB_CLIENT_CA_REVOCATION_LEDGER_BACKUP=PASS\nH43_AFTER03_STATE_EXACT=PASS\nH43_HISTORICAL_MIX_REVOKED_LEDGER_NO_WORK=PASS\nCUTOFF_ARMED_EMPTY_ADMISSION=PASS max_minutes=60 cutoff_minutes=55\nCORE_REAL_READY_LOOPBACK_AND_INGRESS_ACL=PASS\nCLOUDFLARED_LOCAL_READY_CONNECTION=PASS\nH43_WEB_READY_COMPANION_DENIED=PASS\nWAN_CONTROL_CLOSE_AT_EPOCH=1796612766\nCORE_CLOSE_AT_EPOCH=1796613366\nH43_OWNER_PROJECT_EXACT_READBACK=PASS\nH43_AFTER03_DIGEST_UNCHANGED_BEFORE_ADMISSION=PASS\nH43_INIT_READY_NO_EFFECTS_OPERATOR_CONFIRMED=PASS\nUFW_EXACT_RULE_AND_EMPTY_BARRIER=PASS RELAY_NOT_STARTED=1\nRELAY_REAL_IPV4_BIND_UID_NNP_CAP0=PASS ADMISSION_CLOSED=1\nWAN_IPV4_SINGLE_SOURCE_TIMEOUT=PASS\nH43_WAN_READY=PASS\nWAN_ADMISSION_CLOSED_AND_OWN_UFW_NFT_RETIRED=PASS\nH43_WINDOW_CLOSED_SERVICES_0_PROFILE_0=PASS\nH2_SLOT_SERVICES_UFW_NFT_UNCHANGED=PASS\nPOST_WINDOW_DB_CA_BACKUP=PASS\nDB_RECONCILIATION=REVIEW_PRESERVE_STATE\nH43_WAN_HOST=STOP phase=ATTENDED_WAN rc=1\nPRIVATE_TRACE_LOCATIONS=UNAVAILABLE\nAV_HUMAN_RECEIPT_EDGE_AND_DEVICE_RECONCILIATION=SEPARATE_EVIDENCE\n".encode("ascii")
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

def digest(document):
    return hashlib.sha256(json.dumps(document,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")).hexdigest()
def only(db,sql,args=()):
    rows=db.execute(sql,args).fetchall()
    need(len(rows)==1)
    return rows[0]
def preserved_history(old,new):
    # No historical records lost or rewritten. Lifecycle clock may advance, new ledger may append.
    for table in ("accounts","projects","oidc_identities","pairing_scope","channel_devices",
                  "channel_credentials","remote_invitations","remote_issued_keys","pairing_nonce_history",
                  "assets","representations","media_locations","lifecycle_originals","mix_revisions"):
        need(set(old.execute("SELECT * FROM "+table))<=set(new.execute("SELECT * FROM "+table)))
def proof_input():
    # Optional one-line operator transfer; no raw identity or proof in stdout/log/argv.
    import termios,select
    fd=os.open("/dev/tty",os.O_RDWR|os.O_NOCTTY)
    old=termios.tcgetattr(fd)
    new=list(old);new[3]&=~(termios.ECHO|termios.ECHONL)
    try:
        need(os.isatty(fd) and old[3]&termios.ICANON)
        termios.tcsetattr(fd,termios.TCSAFLUSH,new)
        os.write(fd,b"Token privado de correlacion local (no chat); Enter si no disponible: ")
        need(bool(select.select([fd],[],[],120)[0]))
        raw=os.read(fd,2048)
        need(raw.endswith(b"\n") and len(raw)<2048)
    finally:
        termios.tcsetattr(fd,termios.TCSADRAIN,old);os.write(fd,b"\n");os.close(fd)
    if not raw.strip():return None
    return parse_proof(raw)
def parse_proof(raw):
    value=json.loads(raw)
    need(type(value) is dict and set(value)=={"key","ref","full","envelope"})
    def valid(v):
        return type(v) is str and len(v)==64 and all(x in "0123456789abcdef" for x in v)
    need(valid(value["key"]) and all(value[k] is None or valid(value[k]) for k in ("ref","full","envelope")))
    return value
def compare_proof(proof,values):
    import hmac
    result={}
    for name in ("ref","full","envelope"):
        given=None if proof is None else proof[name]
        obj=values[name]
        if given is None:result[name]="NOT_AVAILABLE"
        elif obj is None:result[name]="MISMATCH"
        else:
            raw=json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
            tag=hmac.new(bytes.fromhex(proof["key"]),raw,hashlib.sha256).hexdigest()
            result[name]="MATCH" if hmac.compare_digest(given,tag) else "MISMATCH"
    return result
def correlate04(old,db,now,proof=None):
    need(scope(old)==scope(db))
    project,owner,sub=scope(db)
    baseline=summarize(old)
    need(baseline["classification"]=="MIX_SAVED_NO_PERSISTED_WORK")
    preserved_history(old,db)
    out=summarize(db);n=out["counts"];q=out["ledger_counts"]
    need(n["accounts"]==n["projects"]==n["oidc_identities"]==1)
    need(n["mix_revisions"]==2 and n["lifecycle_originals"]==8 and out["original_kinds"]=={"audio":4,"video":4})
    need(n["channel_devices"]==baseline["counts"]["channel_devices"]+1)
    need(n["channel_credentials"]==baseline["counts"]["channel_credentials"]+1)
    need(n["remote_invitations"]==baseline["counts"]["remote_invitations"]+1 and q["unconfirmed_invitations"]==0)
    need(n["remote_issued_keys"]==baseline["counts"]["remote_issued_keys"]+1)
    r1,r2=db.execute("SELECT id,project_id,revision,parent_id,device_id,plan,plan_sha256 FROM mix_revisions ORDER BY revision").fetchall()
    need(r1==only(old,"SELECT * FROM mix_revisions") and r1[2:4]==(1,None))
    need(r2[1]==project and r2[2:4]==(2,r1[0]) and r2[4]!=r1[4])
    device=r2[4]
    newdev=only(db,"SELECT owner_id,project_id,origin,environment,revoked FROM channel_devices WHERE id=?",(device,))
    need(newdev[:2]==(owner,project) and newdev[3]=="h43-physical")
    need(not one(old,"SELECT count(*) FROM channel_devices WHERE id=?",(device,)))
    need(one(db,"SELECT count(*) FROM channel_devices WHERE revoked=0 AND id<>?",(device,))==0)
    fp,expiry,revoked=only(db,"SELECT fingerprint,expires,revoked FROM channel_credentials WHERE device_id=?",(device,))
    need(revoked==newdev[4] and one(db,"SELECT count(*) FROM channel_credentials WHERE revoked=0 AND device_id<>?",(device,))==0)
    need(only(db,"SELECT expires FROM remote_issued_keys WHERE fingerprint=?",(fp,))==(expiry,))
    need(only(db,"SELECT owner_id,project_id,confirmed,previous_fingerprint,certificate_sha256 FROM remote_invitations WHERE device_id=?",(device,))==(owner,project,1,None,fp))
    need(one(db,"SELECT count(*) FROM lifecycle_originals WHERE device_id=?",(device,))==4)
    def originals(c,dev):
        return sorted(c.execute("SELECT a.kind,r.sha256,r.size_bytes FROM lifecycle_originals l JOIN representations r ON r.id=l.representation_id JOIN assets a ON a.id=r.asset_id WHERE l.device_id=?",(dev,)))
    need(originals(old,r1[4])==originals(db,device))
    plan=json.loads(r2[5]);need(digest(plan)==r2[6] and plan["mix_revision_id"]==r2[0])
    need(plan["schema"]==1 and plan["profile"]=="mix-pcm-lab-v1" and plan["song_start_sample"]==0 and plan["sample_count"]==288000 and plan["sample_rate"]==48000)
    need(len(plan["tracks"])==2 and len({t["representation_id"] for t in plan["tracks"]})==2)
    sources=[]
    for track in plan["tracks"]:
        rep=track["representation_id"]
        sha,size,revision,kind,loc=only(db,"SELECT r.sha256,r.size_bytes,r.revision,a.kind,l.location_id FROM representations r JOIN assets a ON a.id=r.asset_id JOIN lifecycle_originals l ON l.representation_id=r.id WHERE r.id=? AND l.device_id=? AND a.project_id=?",(rep,device,project))
        need((sha,size,revision,kind)==(track["sha256"],track["size_bytes"],1,"audio"))
        need(not one(old,"SELECT count(*) FROM representations WHERE id=?",(rep,)))
        sources.append({"representation_id":rep,"sha256":sha,"size_bytes":size,"revision":revision,"kind":kind,"role":"original","catalog_location_ids":[loc]})
    # One exact claimed/assigned attempt, not a matching label or job count alone.
    need(n["jobs"]==n["tasks"]==n["attempts"]==n["mix_tasks"]==n["companion_tasks"]==n["channel_assignments"]==1)
    job,jproject,key,jstate,generation,result=only(db,"SELECT id,project_id,request_key,state,generation,result FROM jobs")
    task,tjob,kind,recipe,tstate=only(db,"SELECT id,job_id,kind,recipe_id,state FROM tasks")
    attempt,ajob,atask,agen,astate=only(db,"SELECT id,job_id,task_id,generation,state FROM attempts")
    need(jproject==project and tjob==ajob==job and atask==task and generation==agen==1 and kind=="mix" and recipe is None)
    need(only(db,"SELECT task_id FROM companion_tasks")== (task,))
    mt,mrev,master,master_json=only(db,"SELECT task_id,mix_revision_id,representation_id,manifest_json FROM mix_tasks")
    need((mt,mrev)==(task,r2[0]))
    need(only(db,"SELECT attempt_id,device_id,request_id FROM channel_assignments")== (attempt,device,key))
    need(all(n[k]==0 for k in ("recipe_revisions","recipe_inputs","export_snapshots","artifact_publications")))
    expected_scope={"owner":owner,"device":device,"origin":newdev[2],"environment":newdev[3],"project":project,"job":job,"task":task,"attempt":attempt,"generation":1,"operation":"mix"}
    rows=db.execute("SELECT attempt_id,request_id,envelope,receipt,location_id FROM companion_deliveries").fetchall()
    need(len(rows)<=1)
    receipt_present=False
    if rows:
        a,request,envelope_json,receipt,loc=rows[0]
        envelope=json.loads(envelope_json)
        need((a,request)==(attempt,key))
        need(envelope=={"schema":1,"protocol":1,"capability":"mix.pcm.v1","profile":plan["profile"],
                        "scope":expected_scope,"request_id":key,"snapshot_sha256":r2[6],"snapshot":plan,
                        "sources":sources,"max_candidate_bytes":32*1024**2})
        receipt_present=receipt is not None
        if receipt_present:
            need(master is not None and master_json is not None and loc is not None)
            rep_sha,rep_size,rep_rev,rep_kind,rep_project=only(db,"SELECT r.sha256,r.size_bytes,r.revision,a.kind,a.project_id FROM representations r JOIN assets a ON a.id=r.asset_id WHERE r.id=?",(master,))
            need((rep_rev,rep_kind,rep_project)==(1,"audio",project))
            binding={"representation_id":master,"mix_revision_id":r2[0],"mix_plan_sha256":r2[6],"sha256":rep_sha,"size_bytes":rep_size}
            want={"schema":1,"receipt_id":attempt,"job_id":job,"task_id":task,"attempt_id":attempt,"generation":1,"request_id":key,"mix_revision_id":r2[0],"mix_plan_sha256":r2[6],"envelope_sha256":digest(envelope),"binding":binding,"location":{"kind":"local","id":loc,"device":device},"availability":"unverified_local"}
            need(json.loads(receipt)==want)
            manifest=json.loads(master_json)
            need(manifest["mix_revision_id"]==r2[0] and manifest["mix_plan_sha256"]==r2[6] and (manifest["master"]["sha256"],manifest["master"]["size_bytes"])==(rep_sha,rep_size))
        else:
            need(loc is None)
    need((master is not None)==receipt_present and (master_json is not None)==receipt_present)
    need(n["assets"]==n["representations"]==8+int(receipt_present))
    need(n["media_locations"]==baseline["counts"]["media_locations"])
    grant_rows=db.execute("SELECT attempt_id,operation,expires,revoked FROM companion_grants").fetchall()
    grants={op:{"unrevoked":0,"expired_unrevoked":0,"revoked":0} for op in ("execute","receipt")}
    need(len(grant_rows)<=2 and len({r[1] for r in grant_rows})==len(grant_rows))
    for a,op,expires,retired in grant_rows:
        need(a==attempt and op in grants and rows)
        grants[op]["revoked" if retired else "expired_unrevoked" if expires<=now else "unrevoked"]+=1
    if receipt_present:
        need((jstate,tstate,astate,result)==("succeeded","succeeded","succeeded",attempt))
        classification="COMMITTED_RECEIPT_STRUCTURAL_REVIEW"
    else:
        need(result is None)
        need((jstate,tstate,astate) in (("running","running","running"),("cancelled","cancelled","cancelled"),("failed","failed","failed"),("queued","queued","interrupted")))
        classification=("RUNNING_DELIVERY_SEALED_NO_RECEIPT" if rows else "RUNNING_ASSIGNED_NO_DELIVERY") if jstate=="running" else "NONRUNNING_NO_RECEIPT_REVIEW"
    # No raw IDs, hashes, timestamps, plans, receipt or grant tokens in output.
    private_ref={"job_id":job,"attempt_id":attempt,"generation":1}
    full={**private_ref,"owner":owner,"project":project,"device":device,"task_id":task,
          "request_id":key,"mix_revision_id":r2[0],"mix_plan_sha256":r2[6]}
    cross=compare_proof(proof,{"ref":private_ref,"full":full,"envelope":{"envelope_sha256":digest(envelope)} if rows else None})
    out.update(classification=classification,historical_preserved=True,exact_chain_match=True,
               private_crosscheck=cross,cross_identity_mismatch="MISMATCH" in cross.values(),
               generation=1,job_state=jstate,task_state=tstate,attempt_state=astate,
               delivery_sealed=bool(rows),receipt_present=receipt_present,master_registered=master is not None,
               credential_revoked=bool(revoked),device_revoked=bool(newdev[4]),credential_expired=expiry<=now,
               grants_by_operation=grants,dsp_proven=False,cancel_authorized=False,
               receipt_domain_validation=False)
    return out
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

# RECOVERY04: no new listener, no direct SQL writes; only public Core application methods.
import time,tempfile,shutil,tomllib
SLOT=Path("/opt/montara-h43/releases/5895e883e21d3cb3e59f154c832cb8e6016428a1")
CORE_USER="montara-wan-core"
LIVE=D/"db/core.sqlite"
PRE=BK/"before-recovery04"
POST=BK/"after-recovery04"
APPROVAL="FER_JM_H43_RECOVERY04_CANCEL_REVOKE_APPROVED"
ALL_TABLES=set(TABLES)|{"pairing_scope","lifecycle_clock"}
def image(db):
    # Complete logical rows and schema, not just selected counters. In memory only.
    schema=tuple(db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"))
    names={r[1] for r in schema if r[0]=="table"}
    need(names==ALL_TABLES)
    rows={name:set(db.execute("SELECT * FROM "+name)) for name in sorted(names)}
    return (schema,rows)
def integrity(db):
    need(db.execute("PRAGMA user_version").fetchone()==(12,))
    need(db.execute("PRAGMA quick_check").fetchall()==[("ok",)])
    need(db.execute("PRAGMA foreign_key_check").fetchall()==[])
def exact_ref(db):
    project,owner,_=scope(db)
    job,jproject,gen,state,result=only(db,"SELECT id,project_id,generation,state,result FROM jobs")
    task,tjob,kind,tstate=only(db,"SELECT id,job_id,kind,state FROM tasks")
    attempt,ajob,atask,agen,astate=only(db,"SELECT id,job_id,task_id,generation,state FROM attempts")
    device,request=only(db,"SELECT device_id,request_id FROM channel_assignments WHERE attempt_id=?",(attempt,))
    mix=only(db,"SELECT id,device_id FROM mix_revisions WHERE revision=2")
    need(project==jproject and tjob==ajob==job and atask==task and gen==agen==1 and kind=="mix" and mix[1]==device)
    need(only(db,"SELECT task_id,mix_revision_id,representation_id,manifest_json FROM mix_tasks")== (task,mix[0],None,None))
    need(only(db,"SELECT receipt,location_id FROM companion_deliveries WHERE attempt_id=?",(attempt,))==(None,None))
    need(result is None and state==tstate==astate and state in ("running","cancelled"))
    need(all(str(UUID(v))==v and UUID(v).version==4 for v in (owner,project,job,task,attempt,device,mix[0])))
    return {"owner":owner,"job":job,"task":task,"attempt":attempt,"device":device,"state":state}
def expect_initial(old,db,now):
    info=correlate04(old,db,now)
    need(info["classification"]=="RUNNING_DELIVERY_SEALED_NO_RECEIPT" and info["generation"]==1)
    need(not info["credential_revoked"] and not info["device_revoked"])
    need(info["grants_by_operation"]=={"execute":{"unrevoked":0,"expired_unrevoked":1,"revoked":0},"receipt":{"unrevoked":0,"expired_unrevoked":0,"revoked":0}})
    need(info["ledger_counts"]["active_devices"]==info["ledger_counts"]["active_credentials"]==1)
    need(info["ledger_counts"]["unrevoked_grants"]==1 and not info["receipt_present"] and not info["master_registered"])
    return exact_ref(db)
def expected_image(before,ref,phase):
    need(phase in ("cancel","revoke"))
    schema,rows=before
    out={k:set(v) for k,v in rows.items()}
    def replace_one(table,pred,change):
        found=[row for row in out[table] if pred(row)]
        need(len(found)==1)
        row=found[0];out[table].remove(row);out[table].add(change(row))
    # DDL12 pinned: jobs id/project/key/state/generation/result;
    # tasks id/job/kind/recipe/state; attempts id/job/task/generation/state.
    replace_one("jobs",lambda r:r[0]==ref["job"] and r[3]=="running",lambda r:r[:3]+("cancelled",)+r[4:])
    replace_one("tasks",lambda r:r[0]==ref["task"] and r[4]=="running",lambda r:r[:4]+("cancelled",))
    replace_one("attempts",lambda r:r[0]==ref["attempt"] and r[4]=="running",lambda r:r[:4]+("cancelled",))
    if phase=="revoke":
        replace_one("channel_devices",lambda r:r[0]==ref["device"] and r[5]==0,lambda r:r[:5]+(1,))
        fp={r[0] for r in out["channel_credentials"] if r[1]==ref["device"]}
        need(len(fp)==1)
        replace_one("channel_credentials",lambda r:r[0] in fp and r[3]==0,lambda r:r[:3]+(1,))
        assigned={r[0] for r in out["channel_assignments"] if r[1]==ref["device"]}
        need(assigned=={ref["attempt"]})
        for name in ("channel_nonces","lifecycle_nonces"):
            out[name]={r for r in out[name] if r[0] not in fp}
        out["companion_grants"]={r for r in out["companion_grants"] if r[1] not in assigned}
    return schema,out
def verify_phase(db,baseline,ref,phase):
    integrity(db)
    need(image(db)==expected_image(baseline,ref,phase))
    nowref=exact_ref(db)
    need(nowref==dict(ref,state="cancelled"))
    if phase=="revoke":
        q=counts(db)
        need(all(q[k]==0 for k in QUIET) and one(db,"SELECT count(*) FROM companion_grants")==0)
    return logical(db)
def get_live(owner,identity,expected_digest=None):
    # No creation, no sidecars on read. Caller owns closed-state lock.
    st=regular(LIVE,owner,MAX_DB);sidecars_absent(LIVE)
    need([st.st_dev,st.st_ino]==identity)
    db=sqlite3.connect(LIVE.as_uri()+"?mode=ro",uri=True,timeout=2)
    try:
        db.execute("PRAGMA query_only=ON");db.execute("BEGIN");integrity(db)
        if expected_digest is not None:need(logical(db)==expected_digest)
        return db
    except BaseException:
        db.close();raise
def check_slot():
    # Already installed, root-sealed slot. No rebuild or full inventory.
    for p in (SLOT,SLOT/"experiments/remote_h39_pilot",SLOT/"venv",SLOT/"venv/bin"):
        st=p.lstat();need(p.resolve()==p and stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022)
    p=SLOT/"experiments/remote_h39_pilot/core_start_h43.py"
    st=p.lstat();need(p.resolve()==p and stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022)
    # Exact launcher blob computed from installed source, not a mutable checkout.
    raw=p.read_bytes()
    need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==LAUNCHER_BLOB)
def roots_empty(uid):
    for name in ("media","work","artifacts"):
        d=D/name;directory(d,uid);need(not any(d.iterdir()))
def child(data):
    # Run only in bounded transient unit, as dedicated Core UID and PrivateNetwork.
    need(os.geteuid()==pwd.getpwnam(CORE_USER).pw_uid and os.geteuid()!=0 and sys.flags.optimize==0)
    os.umask(0o077)
    uid=os.geteuid();identity=data["identity"];pin=data["pin"];expected=data["digest"];action=data["action"]
    sys.path[:0]=[str(SLOT/"experiments/remote_h39_pilot"),str(SLOT/"experiments/remote_h39_credentials")]
    from persistent_issuer import copy_authority
    if action in ("before","after"):
        stage=Path(data["stage"]);directory(stage,uid);need(stage.parent==D and not any(stage.iterdir()))
        a=D/"authority/authority.json";authority=read_private(a,uid)
        target=stage/"core.sqlite"
        fd=os.open(target,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
        # sqlite backup needs no long-held read transaction: read-only source, closed runtime + root lock.
        st=regular(LIVE,uid,MAX_DB);need([st.st_dev,st.st_ino]==identity);sidecars_absent(LIVE)
        with closing(sqlite3.connect(LIVE.as_uri()+"?mode=ro",uri=True,timeout=3)) as src, closing(sqlite3.connect(target.as_uri()+"?mode=rw",uri=True,timeout=3)) as dst:
            src.execute("PRAGMA query_only=ON");integrity(src)
            dg=logical(src);q=counts(src);dv=src.execute("PRAGMA data_version").fetchone()
            need(dg==expected)
            deadline=time.monotonic()+15
            def progress(status,remaining,total):need(time.monotonic()<deadline)
            src.backup(dst,pages=128,progress=progress,sleep=.05)
            integrity(dst);need(logical(dst)==dg and counts(dst)==q and target.stat().st_size<=MAX_DB)
            need(logical(src)==dg and counts(src)==q and src.execute("PRAGMA data_version").fetchone()==dv)
        sidecars_absent(LIVE);need(unchanged(st,regular(LIVE,uid,MAX_DB)))
        copy_authority(D/"authority",stage/"authority",expected_ca_sha256=pin,now=int(time.time()))
        need(read_private(a,uid)==read_private(stage/"authority/authority.json",uid)==authority)
        with (stage/"snapshot.json").open("x") as f:
            json.dump({"format":1,"phase":action,"source_identity":identity,"ca_sha256":pin,"logical_sha256":dg,"counts":q,"quiescent":all(q[k]==0 for k in QUIET)},f,sort_keys=True)
            f.write("\n");f.flush();os.fsync(f.fileno())
        for p in (target,stage/"authority/authority.json"):
            with p.open("rb") as f:os.fsync(f.fileno())
        print("BACKUP_OK",flush=True);return
    need(action in ("cancel","revoke"))
    with closing(get_live(uid,identity,expected)) as db:
        ref=exact_ref(db)
        need(ref["state"]==("running" if action=="cancel" else "cancelled"))
        need(only(db,"SELECT revoked FROM channel_devices WHERE id=?",(ref["device"],))==(0,))
    from core_start_h43 import settings,compose
    cfg,profile=settings(C/"core/core.toml",C/"core/pilot.json")
    need(cfg.sqlite_path==LIVE and profile["db_identity"]==identity and profile["ca_sha256"]==pin and profile["close_at"]==0)
    core,*_=compose(cfg,profile,for_cancel=True)
    # Composition itself must preserve state; re-check immediately before authoritative call.
    with closing(get_live(uid,identity,expected)) as db:need(exact_ref(db)==ref)
    if action=="cancel":
        result=core.jobs.cancel(ref["owner"],ref["job"],1,ref["attempt"])
        need(result.state.value=="cancelled")
    else:
        core.channel.revoke(ref["owner"],ref["device"])
    print("AUTHORITY_CALL_OK",flush=True)
def invoke(action,identity,pin,digest,stage=None):
    # Root-to-child data passed in stdin, never argv/env/log. No stdout/stderr from child leaked.
    src=Path(__file__).read_text()
    code=src[:src.index("\n# ROOT_ENTRY_RECOVERY04\n")]
    payload={"action":action,"identity":identity,"pin":pin,"digest":digest,"stage":str(stage) if stage else None}
    code+="\ntry:\n    child("+repr(payload)+")\nexcept BaseException:\n    sys.exit(1)\n"
    args=["/usr/bin/systemd-run","--quiet","--wait","--collect","--pipe",
          "-p","User="+CORE_USER,"-p","Group="+CORE_USER,"-p","UMask=0077",
          "-p","NoNewPrivileges=yes","-p","CapabilityBoundingSet=","-p","AmbientCapabilities=",
          "-p","ProtectSystem=strict","-p","ProtectHome=yes","-p","PrivateTmp=yes","-p","PrivateDevices=yes",
          "-p","PrivateNetwork=yes","-p","RuntimeMaxSec=45s",
          "-p","InaccessiblePaths=/opt/montara-pilot /etc/montara-pilot /var/lib/montara-pilot /var/lib/montara-v2-backups /etc/montara-wan /var/lib/montara-wan /var/lib/montara-wan-backups /opt/montara-wan/releases /opt/montara-wan/inputs /opt/montara-wan/stage /etc/montara-h43/pins /etc/montara-h43/relay",
          "-p","ReadWritePaths="+str(D),"/usr/bin/env","-i","PATH=/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL=C.UTF-8","HOME=/nonexistent","PYTHONDONTWRITEBYTECODE=1",str(SLOT/"venv/bin/python"),"-I","-B","-"]
    run=subprocess.run(args,input=code.encode("utf-8"),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
    want=b"BACKUP_OK" if action in ("before","after") else b"AUTHORITY_CALL_OK"
    need(run.returncode==0 and run.stdout.strip()==want)
def seal_backup(stage,dest,uid,phase,identity,pin,expected,authority):
    directory(stage,uid);directory(stage/"authority",uid)
    need(set(x.name for x in stage.iterdir())=={"core.sqlite","authority","snapshot.json"})
    need(set(x.name for x in (stage/"authority").iterdir())=={"authority.json"})
    m=manifest(stage/"snapshot.json",uid,identity,pin,phase)
    need(m["logical_sha256"]==expected and m["quiescent"]==(phase=="after"))
    need(read_private(stage/"authority/authority.json",uid)==authority)
    with ExitStack() as stack:
        db,st=open_ro(stack,stage/"core.sqlite",uid);integrity(db)
        need(logical(db)==expected and counts(db)==m["counts"])
    check_ro(stage/"core.sqlite",uid,st)
    need(not os.path.lexists(dest) and stage.stat().st_dev==dest.parent.stat().st_dev)
    for p in (stage/"core.sqlite",stage/"snapshot.json",stage/"authority/authority.json",stage/"authority",stage):
        os.chown(p,0,0,follow_symlinks=False)
    os.rename(stage,dest)
    for p in (dest,dest.parent,D,dest/"authority"):
        fd=os.open(p,os.O_DIRECTORY|os.O_NOFOLLOW);os.fsync(fd);os.close(fd)
def snapshot(action,dest,uid,identity,pin,expected,authority):
    closed();roots_empty(uid)
    need(not os.path.lexists(dest) and shutil.disk_usage(D).free>=20736*1024*1024)
    stage=Path(tempfile.mkdtemp(prefix=".h43-recovery04-"+action+".",dir=D))
    os.chown(stage,uid,pwd.getpwnam(CORE_USER).pw_gid)
    invoke(action,identity,pin,expected,stage)
    seal_backup(stage,dest,uid,action,identity,pin,expected,authority)
def main_recovery():
    phase="AUTHORIZATION"
    try:
        need(os.geteuid()==0 and len(sys.argv)==2 and sys.argv[1]==APPROVAL and sys.flags.optimize==0)
        os.umask(0o077)
        # The approval specifically references the already accepted physical 3/3 MATCH and drained marker.
        # No HMAC/token re-entry. No process inspection or local cleanup.
        phase="CLOSED"
        lock=Path("/run/lock/montara-wan-web.lock");need(lock.resolve()==lock)
        with os.fdopen(os.open(lock,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as lk:
            st=os.fstat(lk.fileno());need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1)
            fcntl.flock(lk,fcntl.LOCK_EX|fcntl.LOCK_NB)
            closed();uid=pwd.getpwnam(CORE_USER).pw_uid
            roots_empty(uid);check_slot()
            need(not os.path.lexists(PRE) and not os.path.lexists(POST))
            need(not any(D.glob(".h43-recovery04-*")))
            phase="PINS"
            directory(C/"pins",0);directory(C/"core",uid);directory(D/"db",uid);directory(BK,0)
            a=json.loads(read_private(C/"pins/authority-ca.json",0));b=json.loads(read_private(C/"pins/authority-db.json",0))
            profile=read_private(C/"core/pilot.json",uid);p=json.loads(profile)
            config=read_private(C/"core/core.toml",uid);cfg=tomllib.loads(config.decode("utf-8"))
            need(a=={k:b[k] for k in ("client_ca_sha256","server_ca_sha256","server_leaf_sha256")})
            for k,name in (("client_ca_sha256","client-ca.pem"),("server_ca_sha256","server-ca.pem"),("server_leaf_sha256","server-leaf.pem")):
                need(hashlib.sha256(ssl.PEM_cert_to_DER_cert(read_private(C/"core"/name,uid).decode("ascii"))).hexdigest()==a[k])
            identity=b["db_identity"];pin=a["client_ca_sha256"]
            need(p["db_identity"]==identity and p["ca_sha256"]==pin and p["environment"]==b["environment"]=="h43-physical" and p["close_at"]==0 and len(p["allowed_subjects"])==1)
            need(p["authority_dir"]==str(D/"authority") and p["client_ca"]==str(C/"core/client-ca.pem") and p["server_cert"]==str(C/"core/server-leaf.pem") and p["server_key"]==str(C/"core/server-leaf.key"))
            need(cfg["storage"]=={"sqlite_path":str(LIVE),"media_root":str(D/"media"),"workspace_root":str(D/"work"),"artifact_root":str(D/"artifacts")})
            authority=read_private(D/"authority/authority.json",uid)
            def stable():
                closed();roots_empty(uid)
                need(read_private(D/"authority/authority.json",uid)==authority and read_private(C/"core/pilot.json",uid)==profile and read_private(C/"core/core.toml",uid)==config)
                need(json.loads(read_private(C/"pins/authority-ca.json",0))==a and json.loads(read_private(C/"pins/authority-db.json",0))==b)
            phase="SEALED_BASELINE"
            # Already reconciled 3/3 MATCH. Check only current mutation precondition and sealed authority;
            # do not re-run the human reconciliation or before04 comparison.
            old=BK/"after-03";latest=BK/"after-04"
            for d in (old,latest):
                directory(d,0);directory(d/"authority",0)
                need(set(x.name for x in d.iterdir())=={"core.sqlite","authority","snapshot.json"})
                need(read_private(d/"authority/authority.json",0)==authority)
            m3=manifest(old/"snapshot.json",0,identity,pin,"after");m4=manifest(latest/"snapshot.json",0,identity,pin,"after")
            need(m3["quiescent"] and not m4["quiescent"])
            with ExitStack() as stack:
                prior,o_st=open_ro(stack,old/"core.sqlite",0)
                sealed,s_st=open_ro(stack,latest/"core.sqlite",0)
                live,l_st=open_ro(stack,LIVE,uid)
                for c in (prior,sealed,live):integrity(c)
                need([l_st.st_dev,l_st.st_ino]==identity)
                need(logical(prior)==m3["logical_sha256"] and counts(prior)==m3["counts"])
                need(logical(sealed)==logical(live)==m4["logical_sha256"] and counts(sealed)==counts(live)==m4["counts"])
                need(scope(prior)==scope(sealed)==scope(live) and p["allowed_subjects"]==[scope(live)[2]])
                ref=expect_initial(prior,live,int(time.time()))
                baseline=image(sealed);need(image(live)==baseline)
            for path,owner,before in ((old/"core.sqlite",0,o_st),(latest/"core.sqlite",0,s_st),(LIVE,uid,l_st)):check_ro(path,owner,before)
            stable()
            print("H43_RECOVERY04_BASELINE_EXACT=PASS DRAINED_EVIDENCE_ACCEPTED=1 PRIOR_MATCH_3_OF_3=1",flush=True)
            phase="BACKUP_BEFORE"
            snapshot("before",PRE,uid,identity,pin,m4["logical_sha256"],authority)
            print("H43_RECOVERY04_BEFORE_BACKUP=PASS",flush=True)
            phase="CANCEL_AUTHORITY"
            stable();invoke("cancel",identity,pin,m4["logical_sha256"])
            phase="CANCEL_VERIFY"
            stable()
            with closing(get_live(uid,identity)) as db:cancel_digest=verify_phase(db,baseline,ref,"cancel")
            print("H43_RECOVERY04_CANCEL_EXACT=PASS JOB_TASK_ATTEMPT_CANCELLED=1 HISTORY_PRESERVED=1",flush=True)
            phase="REVOKE_AUTHORITY"
            stable();invoke("revoke",identity,pin,cancel_digest)
            phase="REVOKE_VERIFY"
            stable()
            with closing(get_live(uid,identity)) as db:after_digest=verify_phase(db,baseline,ref,"revoke")
            print("H43_RECOVERY04_REVOKE_EXACT=PASS DEVICE_CREDENTIAL_REVOKED=1 GRANTS0=1 HISTORY_PRESERVED=1",flush=True)
            phase="BACKUP_AFTER"
            snapshot("after",POST,uid,identity,pin,after_digest,authority)
            stable()
            with closing(get_live(uid,identity,after_digest)) as db:need(verify_phase(db,baseline,ref,"revoke")==after_digest)
            check_ro(old/"core.sqlite",0,o_st);check_ro(latest/"core.sqlite",0,s_st)
            print("H43_RECOVERY04_AFTER_BACKUP=PASS QUIESCENT=1",flush=True)
            print("H43_RECOVERY04=PASS_OFFLINE CANCELLED_REVOKED NO_WAN NO_REPLAY LOCAL_RESERVATION_PRESERVED",flush=True)
        return 0
    except BaseException as exc:
        # Even if the call committed and acknowledgement failed, do not retry/rollback.
        print("H43_RECOVERY04=STOP phase="+phase+" kind="+type(exc).__name__+" PRESERVE NO_RETRY",flush=True)
        return 1
LAUNCHER_BLOB="202f0747fdcebc6edfeeccdfb5f9d5e9beb9f6cf"
# ROOT_ENTRY_RECOVERY04
if __name__=="__main__":sys.exit(main_recovery())
