#!/usr/bin/env python3
"""H43 #94: only new frame R2 after accepted delta07; no replay."""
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


# Pure frame-domain slices from protected Core 5895e883; no Core runtime.
def validators():
    common={"__name__":__name__,"UUID":UUID}
    exec(compile("class InvalidValue(ValueError):\n    \"\"\"Invalid domain value.\"\"\"\n\n\ndef validate_id(value: str) -> None:\n    if not isinstance(value, str):\n        raise InvalidValue(\"invalid identifier\")\n    try:\n        parsed = UUID(value)\n    except ValueError as exc:\n        raise InvalidValue(\"invalid identifier\") from exc\n    if parsed.version != 4 or str(parsed) != value:\n        raise InvalidValue(\"invalid identifier\")\n\n\n","core-projects-5895e883","exec"),common)
    exec(compile("from dataclasses import asdict, dataclass\nimport hashlib\nimport json\nfrom pathlib import Path\n\n\n@dataclass(frozen=True)\nclass InputFile:\n    representation_id: str\n    path: Path\n    sha256: str\n    size_bytes: int\n\n\n@dataclass(frozen=True)\nclass Shot:\n    representation_id: str\n    start_ms: int\n    end_ms: int\n\n\n@dataclass(frozen=True)\nclass FrameShot:\n    \"\"\"Schema2: independent song and normalized source frame clocks, rate 1.\"\"\"\n    representation_id: str\n    song_start_frame: int\n    source_start_frame: int\n    frame_count: int\n\n\n@dataclass(frozen=True)\nclass OutputProfile:\n    width: int = 1920\n    height: int = 1080\n    fps: int = 30\n    video_codec: str = \"h264\"\n    audio_codec: str = \"aac\"\n    container: str = \"mp4\"\n\n\n@dataclass(frozen=True)\nclass ExecutionSpec:\n    job_id: str\n    task_id: str\n    attempt_id: str\n    generation: int\n    recipe_revision_id: str\n    inputs: tuple[InputFile, ...]\n    master_representation_id: str\n    shots: tuple[Shot | FrameShot, ...]\n    profile: OutputProfile\n    workspace: Path\n    snapshot_sha256: str = \"\"\n\n\n@dataclass(frozen=True)\nclass EngineCandidate:\n    path: Path\n    sha256: str\n    size_bytes: int\n    engine_version: str\n    engine_revision: str\n\n\nENGINE_REVISION = \"9af275b18535005e36bd289a68ceb4a1d2f6c506\"\nENGINE_VERSION = \"2.6.20\"\nRENDERER_REVISION = \"1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d\"\nSTAGE_SEMANTICS = \"stage-engineering-v0\"\nFRAME_SEMANTICS = \"stage-frame-v1\"\n\n\ndef stage_semantics(schema=1):\n    \"\"\"Versioned attestation. Schema1 bytes and pins remain unchanged.\"\"\"\n    if type(schema) is not int or schema not in (1, 2):\n        raise ValueError(\"unsupported snapshot schema\")\n    return {\"id\": STAGE_SEMANTICS if schema == 1 else FRAME_SEMANTICS, \"renderer_revision\": RENDERER_REVISION,\n            \"engine_revision\": ENGINE_REVISION, \"engine_version\": ENGINE_VERSION,\n            \"platform\": \"youtube\", \"branding\": \"none\",\n            \"presentation\": \"in-content-stage-defaults\",\n            \"video_color\": \"stage-default-matching\", \"video_light\": \"disabled\",\n            \"edge_fades\": \"stage-default-audio-video\", \"extra_bookends\": False,\n            \"manual_effects\": False, \"neutral\": False,\n            \"master\": \"continuous-from-zero-full-content-coverage\",\n            \"padding\": \"preserve-mux-policy-no-missing-content\"}\n\n\n\ndef canonical_json(value) -> str:\n    return json.dumps(value, sort_keys=True, separators=(\",\", \":\"), allow_nan=False)\n\n\ndef shot_schema(shots):\n    if not shots or all(type(s) is Shot for s in shots):\n        return 1\n    if all(type(s) is FrameShot for s in shots):\n        return 2\n    raise ValueError(\"mixed or unsupported shot versions\")\n\n\ndef snapshot_document(recipe_id, master_id, shots, profile, inputs):\n    \"\"\"Paths are not part of a portable execution snapshot.\"\"\"\n    schema = shot_schema(shots)\n    return {\"schema\": schema, \"recipe_revision_id\": recipe_id,\n            \"master_representation_id\": master_id, \"shots\": [asdict(s) for s in shots],\n            \"profile\": asdict(profile), \"inputs\": sorted(inputs, key=lambda i: i[\"representation_id\"]),\n            \"stage_semantics\": stage_semantics(schema)}\n\n\ndef snapshot_digest(document) -> str:\n    return hashlib.sha256(canonical_json(document).encode(\"utf-8\")).hexdigest()\n\n\n","core-execution-5895e883","exec"),common)
    media=dict(common);pilot=dict(common)
    exec(compile("MAX_SHOTS = 1000\nMAX_CAMERAS = 200\nMAX_DURATION_MS = 21_600_000\nMAX_ENDPOINT_MS = 86_400_000\nFRAME_GRID_MS = 100\n\n\ndef validate_frame_recipe(master, shots, profile):\n    \"\"\"Exact half-open CFR30 frame intervals, contiguous song, source rate1.\n\n    A source offset is independent of the song clock. Bounds here are nominal;\n    the audiovisual adapter must prove decoded PTS and physical master samples.\n    \"\"\"\n    validate_id(master)\n    if not isinstance(shots, tuple) or not 1 <= len(shots) <= MAX_SHOTS:\n        raise InvalidValue(\"invalid frame shots\")\n    if type(profile) is not OutputProfile or profile != OutputProfile() or any(\n        type(v) is not int for v in (profile.width, profile.height, profile.fps)\n    ):\n        raise InvalidValue(\"unsupported frame profile\")\n    elapsed = 0\n    cameras = set()\n    for shot in shots:\n        if type(shot) is not FrameShot:\n            raise InvalidValue(\"mixed frame shots\")\n        validate_id(shot.representation_id)\n        if shot.representation_id == master or any(type(v) is not int for v in (\n            shot.song_start_frame, shot.source_start_frame, shot.frame_count\n        )):\n            raise InvalidValue(\"invalid frame fields\")\n        if (shot.song_start_frame != elapsed or shot.source_start_frame < 0\n                or shot.frame_count <= 0\n                or shot.source_start_frame + shot.frame_count > MAX_ENDPOINT_MS * 30 // 1000):\n            raise InvalidValue(\"invalid half-open frame interval or song continuity\")\n        elapsed += shot.frame_count\n        cameras.add(shot.representation_id)\n    if elapsed > MAX_DURATION_MS * 30 // 1000 or len(cameras) > MAX_CAMERAS:\n        raise InvalidValue(\"frame recipe exceeds engineering bound\")\n","core-media-5895e883","exec"),media)
    exec(compile("MAX_PROJECTS = 4\nMAX_JOBS = 8\nMAX_RECIPES = 8\nMAX_FILE_BYTES = 256 * 1024 * 1024\nMAX_INPUT_BYTES = 512 * 1024 * 1024\nMAX_DURATION_MS = 60_000\nMIN_FREE_BYTES = 2 * 1024**3\n\n\ndef validate_pilot_recipe(shots):\n    if shot_schema(shots) == 2:\n        if (len(shots) > 30 or any(s.source_start_frame + s.frame_count > MAX_DURATION_MS * 30 // 1000 for s in shots)\n                or sum(s.frame_count for s in shots) > MAX_DURATION_MS * 30 // 1000):\n            raise InvalidValue(\"frame recipe exceeds engineering limit\")\n        return\n    if (len(shots) > 30 or any(s.end_ms > MAX_DURATION_MS for s in shots)\n            or sum(s.end_ms - s.start_ms for s in shots) > MAX_DURATION_MS):\n        raise InvalidValue(\"pilot recipe exceeds engineering limit\")\n\n\n","core-pilot-5895e883","exec"),pilot)
    return common,media,pilot

def compare_recipe(db,anchor):
    # Physical delta07 already proved exactly one appended recipe and 3 inputs.
    # Check only the identities relevant to the new revision, then compare content.
    project,owner,_=scope(db)
    need((project,owner)==(anchor["project"],anchor["owner"]))
    r1,r2=db.execute("SELECT id,project_id,revision,parent_id,master_id,shots_json,profile_json FROM recipe_revisions ORDER BY revision").fetchall()
    result={"classification":"REVIEW_PRESERVE_STATE","latest_revision":2,
            "parent_r1_exact":r2[3]==r1[0]==anchor["recipe"],
            "same_master":r2[4]==r1[4],
            "same_inputs":False,"same_shots":False,"same_profile":False,
            "new_frame_domain_valid":False,"snapshot_identity_changed":False,
            "continuation_authorized":False,"write_origin":"NOT_ESTABLISHED","cause_of_preview_stop":"NOT_ESTABLISHED"}
    phase="CHAIN"
    try:
        need(r1[1:4]==(project,1,None) and r2[1:4]==(project,2,r1[0]) and r1[0]==anchor["recipe"] and r2[0]!=r1[0])
        master,device,master_json=only(db,"SELECT m.representation_id,r.device_id,m.manifest_json FROM mix_tasks m JOIN mix_revisions r ON r.id=m.mix_revision_id WHERE r.project_id=? AND r.revision=3",(project,))
        need(master==r1[4] and device==anchor["device"])
        result["master_r3_current_for_r2"]=r2[4]==master
        need(r2[4]==master)
        need(only(db,"SELECT expires FROM channel_credentials WHERE device_id=? AND revoked=0",(device,))==(anchor["credential_expiry"],))
        phase="INPUTS"
        def inputs(rid):
            return sorted(db.execute("SELECT r.id,r.sha256,r.size_bytes,a.kind,a.project_id FROM recipe_inputs i JOIN representations r ON r.id=i.representation_id JOIN assets a ON a.id=r.asset_id WHERE i.recipe_id=?",(rid,)))
        i1,i2=inputs(r1[0]),inputs(r2[0])
        result["same_inputs"]=i1==i2;result["input_counts"]=[len(i1),len(i2)]
        need(len(i1)==len(i2)==3 and result["same_inputs"])
        phase="FRAME_R2"
        common,media,pilot=validators()
        docs=[json.loads(r[5]) for r in (r1,r2)]
        profiles=[json.loads(r[6]) for r in (r1,r2)]
        need(all(type(v) is dict and set(v)=={"schema","shots"} and type(v["schema"]) is int and v["schema"]==2 and type(v["shots"]) is list for v in docs))
        shots1,shots2=[v["shots"] for v in docs]
        result.update(same_shots=common["canonical_json"](shots1)==common["canonical_json"](shots2),
                      same_profile=common["canonical_json"](profiles[0])==common["canonical_json"](profiles[1]),
                      shot_counts=[len(shots1),len(shots2)],frame_counts=[sum(v["frame_count"] for v in shots) for shots in (shots1,shots2)])
        result["shot_delta"]={"added":max(0,len(shots2)-len(shots1)),"removed":max(0,len(shots1)-len(shots2)),"changed_fields_by_position":{k:sum(a[k]!=b[k] for a,b in zip(shots1,shots2)) for k in ("representation_id","song_start_frame","source_start_frame","frame_count")}}
        result["same_shots_bytes"]=r1[5]==r2[5];result["same_profile_bytes"]=r1[6]==r2[6]
        typed=tuple(common["FrameShot"](**shot) for shot in shots2);prof=common["OutputProfile"](**profiles[1])
        need(profiles[1]==common["asdict"](prof))
        media["validate_frame_recipe"](master,typed,prof);pilot["validate_pilot_recipe"](typed)
        need(result["frame_counts"][1]*1600<=json.loads(master_json)["master"]["frames"])
        cameras={v.representation_id for v in typed}
        need({v[0] for v in i2}==cameras|{master} and all(v[4]==project and v[3]==("audio" if v[0]==master else "video") for v in i2))
        need(all(only(db,"SELECT device_id FROM lifecycle_originals WHERE representation_id=?",(cam,))==(device,) for cam in cameras))
        need(all(0<v[2]<=pilot["MAX_FILE_BYTES"] for v in i2) and sum(v[2] for v in i2)<=pilot["MAX_INPUT_BYTES"])
        result["new_frame_domain_valid"]=True
        # Compare snapshot with the new recipe ID, never reuse R1 correlation.
        snapshot_inputs=[{"representation_id":v[0],"sha256":v[1],"size_bytes":v[2]} for v in i2]
        doc2=common["snapshot_document"](r2[0],master,typed,prof,snapshot_inputs)
        olddoc=common["snapshot_document"](r1[0],master,tuple(common["FrameShot"](**shot) for shot in shots1),common["OutputProfile"](**profiles[0]),snapshot_inputs)
        need(common["snapshot_digest"](doc2)!=common["snapshot_digest"](olddoc))
        result["snapshot_reconstructed_r2"]=True;result["snapshot_identity_changed"]=True
        result["classification"]="R2_EQUIVALENT_LATEST_CANDIDATE" if result["same_shots"] and result["same_profile"] else "R2_VALID_CONTENT_CHANGED_REVIEW"
    except (ValueError,TypeError,KeyError,IndexError,sqlite3.Error):result["review_phase"]=phase
    return result

def main():
    phase="CLOSED"
    try:
        need(os.geteuid()==0 and sys.argv[1:]==["FER_JM_H43_RECIPE07_RO_APPROVED"] and sys.flags.optimize==0)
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
            phase="R2_SNAPSHOT"
            after=BK/"after-07";live=D/"db/core.sqlite"
            authority=read_private(D/"authority/authority.json",uid)
            directory(after,0);directory(after/"authority",0)
            need(set(v.name for v in after.iterdir())=={"core.sqlite","authority","snapshot.json"} and set(v.name for v in (after/"authority").iterdir())=={"authority.json"})
            need(read_private(after/"authority/authority.json",0)==authority)
            ma=manifest(after/"snapshot.json",0,identity,ca,"after");need(not ma["quiescent"])
            anchor_raw=read_private(root/"scope.closed",0,8192);anchor=json.loads(anchor_raw)
            need(set(anchor)=={"project","owner","device","recipe","credential_expiry","logical_sha256"})
            with ExitStack() as stack:
                end,as_=open_ro(stack,after/"core.sqlite",0);current,ls=open_ro(stack,live,uid)
                need([ls.st_dev,ls.st_ino]==identity)
                need(logical(end)==logical(current)==ma["logical_sha256"] and counts(end)==counts(current)==ma["counts"])
                need(scope(end)==scope(current) and scope(end)[:2]==(anchor["project"],anchor["owner"]) and p["allowed_subjects"]==[scope(end)[2]])
                need(image_schema(end)==image_schema(current))
                need(one(end,"SELECT count(*) FROM recipe_revisions")==2 and one(end,"SELECT count(*) FROM recipe_inputs")==6)
                phase="R2_COMPARE"
                result=compare_recipe(end,anchor)
                checks=((after/"core.sqlite",0,as_),(live,uid,ls))
                for path,owner,st in checks:check_ro(path,owner,st)
            phase="FINAL"
            closed()
            need(read_private(root/"report.txt",0,8192)==REPORT07 and read_private(root/"backup-after.ok",0,128)==b"PASS\n" and read_private(root/"history-after.status",0,128)==b"PASS\n")
            need((read_private(status,0,128) if os.path.lexists(status) else b"MISSING\n")==raw and read_private(root/"scope.closed",0,8192)==anchor_raw)
            need(read_private(after/"authority/authority.json",0)==authority and read_private(D/"authority/authority.json",uid)==authority and json.loads(read_private(C/"core/pilot.json",uid))==p)
            need(manifest(after/"snapshot.json",0,identity,ca,"after")==ma)
            for path,owner,st in checks:check_ro(path,owner,st)
            result.update(after07_live_digest_match=True,scope_and_ca_match=True,prior_delta07_not_repeated=True)
            print("H43_RECIPE07_RO="+json.dumps(result,sort_keys=True,separators=(",",":")),flush=True)
            print("H43_RECIPE07=PASS_READ_ONLY NO_WAN NO_MUTATION NO_REPLAY PRIOR06_AND_DELTA07_NOT_REPEATED",flush=True)
        return 0
    except Exception as exc:
        print("H43_RECIPE07=STOP phase="+phase+" kind="+type(exc).__name__+" PRESERVE NO_RETRY",flush=True)
        return 1
if __name__=="__main__":sys.exit(main())
