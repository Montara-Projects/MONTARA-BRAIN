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
def image_schema(c):
    schema=tuple(c.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"))
    need({r[1] for r in schema if r[0]=="table"}==ALL_TABLES)
    return schema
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

# Pure source slices from protected Core 5895e883, not a new installed module.
# No Core composition, DB opening, process execution or network in these validators.
def domain_validators():
    common={"__name__":__name__,"UUID":UUID,"math":math}
    exec(compile("class InvalidValue(ValueError):\n    \"\"\"Invalid domain value.\"\"\"\n\n\ndef validate_id(value: str) -> None:\n    if not isinstance(value, str):\n        raise InvalidValue(\"invalid identifier\")\n    try:\n        parsed = UUID(value)\n    except ValueError as exc:\n        raise InvalidValue(\"invalid identifier\") from exc\n    if parsed.version != 4 or str(parsed) != value:\n        raise InvalidValue(\"invalid identifier\")\n\n\n","core-projects-5895e883","exec"),common)
    exec(compile("from dataclasses import asdict, dataclass\nimport hashlib\nimport json\nfrom pathlib import Path\n\n\n@dataclass(frozen=True)\nclass InputFile:\n    representation_id: str\n    path: Path\n    sha256: str\n    size_bytes: int\n\n\n@dataclass(frozen=True)\nclass Shot:\n    representation_id: str\n    start_ms: int\n    end_ms: int\n\n\n@dataclass(frozen=True)\nclass FrameShot:\n    \"\"\"Schema2: independent song and normalized source frame clocks, rate 1.\"\"\"\n    representation_id: str\n    song_start_frame: int\n    source_start_frame: int\n    frame_count: int\n\n\n@dataclass(frozen=True)\nclass OutputProfile:\n    width: int = 1920\n    height: int = 1080\n    fps: int = 30\n    video_codec: str = \"h264\"\n    audio_codec: str = \"aac\"\n    container: str = \"mp4\"\n\n\n@dataclass(frozen=True)\nclass ExecutionSpec:\n    job_id: str\n    task_id: str\n    attempt_id: str\n    generation: int\n    recipe_revision_id: str\n    inputs: tuple[InputFile, ...]\n    master_representation_id: str\n    shots: tuple[Shot | FrameShot, ...]\n    profile: OutputProfile\n    workspace: Path\n    snapshot_sha256: str = \"\"\n\n\n@dataclass(frozen=True)\nclass EngineCandidate:\n    path: Path\n    sha256: str\n    size_bytes: int\n    engine_version: str\n    engine_revision: str\n\n\nENGINE_REVISION = \"9af275b18535005e36bd289a68ceb4a1d2f6c506\"\nENGINE_VERSION = \"2.6.20\"\nRENDERER_REVISION = \"1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d\"\nSTAGE_SEMANTICS = \"stage-engineering-v0\"\nFRAME_SEMANTICS = \"stage-frame-v1\"\n\n\ndef stage_semantics(schema=1):\n    \"\"\"Versioned attestation. Schema1 bytes and pins remain unchanged.\"\"\"\n    if type(schema) is not int or schema not in (1, 2):\n        raise ValueError(\"unsupported snapshot schema\")\n    return {\"id\": STAGE_SEMANTICS if schema == 1 else FRAME_SEMANTICS, \"renderer_revision\": RENDERER_REVISION,\n            \"engine_revision\": ENGINE_REVISION, \"engine_version\": ENGINE_VERSION,\n            \"platform\": \"youtube\", \"branding\": \"none\",\n            \"presentation\": \"in-content-stage-defaults\",\n            \"video_color\": \"stage-default-matching\", \"video_light\": \"disabled\",\n            \"edge_fades\": \"stage-default-audio-video\", \"extra_bookends\": False,\n            \"manual_effects\": False, \"neutral\": False,\n            \"master\": \"continuous-from-zero-full-content-coverage\",\n            \"padding\": \"preserve-mux-policy-no-missing-content\"}\n\n\n\ndef canonical_json(value) -> str:\n    return json.dumps(value, sort_keys=True, separators=(\",\", \":\"), allow_nan=False)\n\n\ndef shot_schema(shots):\n    if not shots or all(type(s) is Shot for s in shots):\n        return 1\n    if all(type(s) is FrameShot for s in shots):\n        return 2\n    raise ValueError(\"mixed or unsupported shot versions\")\n\n\ndef snapshot_document(recipe_id, master_id, shots, profile, inputs):\n    \"\"\"Paths are not part of a portable execution snapshot.\"\"\"\n    schema = shot_schema(shots)\n    return {\"schema\": schema, \"recipe_revision_id\": recipe_id,\n            \"master_representation_id\": master_id, \"shots\": [asdict(s) for s in shots],\n            \"profile\": asdict(profile), \"inputs\": sorted(inputs, key=lambda i: i[\"representation_id\"]),\n            \"stage_semantics\": stage_semantics(schema)}\n\n\ndef snapshot_digest(document) -> str:\n    return hashlib.sha256(canonical_json(document).encode(\"utf-8\")).hexdigest()\n\n\n","core-execution-5895e883","exec"),common)
    mix=dict(common);media=dict(common);pilot=dict(common)
    exec(compile("MIX_CAPABILITY = \"mix.pcm.v1\"\nMIX_PROFILE = \"mix-pcm-lab-v1\"\nMIXER_PIN = \"f15ff91c1b80fc5f157099dcd9451d958d553ae6\"\nWRAPPER_PIN = \"7113fd2801558cc31bf9b2c1bfab360c7faa40ca\"\nMASTER_POLICY = \"v1-automatic-no-reference-target-minus15\"\nMAX_MIX_BYTES = 32 * 1024**2\nMAX_MIX_REVISIONS = 8\nTRACK_FIELDS = {\"representation_id\",\"offset_samples\",\"role\",\"fader_db\",\"mute\"}\nROLES = {\"bass\",\"keys\",\"guitar_electric\",\"synth\",\"vocal\"}\n\ndef need(ok):\n    if not ok:\n        raise InvalidValue(\"invalid MIX metadata\")\n\ndef fields(obj, keys):\n    need(type(obj) is dict and set(obj)==set(keys))\n\ndef integer(v, lo, hi):\n    need(type(v) is int and lo<=v<=hi)\n\ndef number(v,lo,hi):\n    need(type(v) in (int,float) and lo<=v<=hi and math.isfinite(v))\n\ndef sha(v):\n    need(type(v) is str and len(v)==64 and all(c in \"0123456789abcdef\" for c in v))\n\ndef controls(track):\n    fields(track, TRACK_FIELDS)\n    validate_id(track[\"representation_id\"])\n    integer(track[\"offset_samples\"],-48000*86400,48000*86400)\n    need(track[\"offset_samples\"]%48==0 and type(track[\"role\"]) is str and track[\"role\"] in ROLES)\n    number(track[\"fader_db\"],-60,12)\n    need(type(track[\"mute\"]) is bool)\n    gain=track[\"fader_db\"]\n    return {**track,\"fader_db\":int(gain) if gain==int(gain) else gain}\n\ndef window(start,count):\n    integer(start,0,48000*86400)\n    integer(count,48000,48000*60)\n    # Whole 30fps song + exact donor millisecond extraction.\n    need(start%48==0 and count%48==0 and count%1600==0)\n\ndef make_plan(revision,start,count,tracks):\n    validate_id(revision)\n    window(start,count)\n    need(type(tracks) is list and len(tracks)==2)\n    result=[]\n    for track in tracks:\n        fields(track, TRACK_FIELDS|{\"sha256\",\"size_bytes\"})\n        values=controls({k:track[k] for k in TRACK_FIELDS})\n        sha(track[\"sha256\"])\n        integer(track[\"size_bytes\"],1,32*1024**2)\n        result.append({**values,\"sha256\":track[\"sha256\"],\"size_bytes\":track[\"size_bytes\"]})\n    result.sort(key=lambda t:t[\"representation_id\"])\n    need(result[0][\"representation_id\"]!=result[1][\"representation_id\"])\n    return {\"schema\":1,\"profile\":MIX_PROFILE,\"mix_revision_id\":revision,\"mixer_revision\":MIXER_PIN,\n            \"wrapper_revision\":WRAPPER_PIN,\"sample_rate\":48000,\"song_start_sample\":start,\"sample_count\":count,\n            \"tracks\":result,\"master_policy\":MASTER_POLICY}\n\ndef validate_plan(plan,digest):\n    fields(plan,{\"schema\",\"profile\",\"mix_revision_id\",\"mixer_revision\",\"wrapper_revision\",\n                 \"sample_rate\",\"song_start_sample\",\"sample_count\",\"tracks\",\"master_policy\"})\n    sha(digest)\n    want=make_plan(plan[\"mix_revision_id\"],plan[\"song_start_sample\"],plan[\"sample_count\"],plan[\"tracks\"])\n    need(canonical_json(want)==canonical_json(plan) and snapshot_digest(plan)==digest)\n\ndef validate_master(manifest,plan,digest):\n    validate_plan(plan,digest)\n    fields(manifest,{\"schema\",\"profile\",\"mix_revision_id\",\"mix_plan_sha256\",\"mixer_revision\",\n                     \"wrapper_revision\",\"master\",\"meter\",\"applied_controls_sha256\"})\n    for k in (\"schema\",\"profile\",\"mix_revision_id\",\"mixer_revision\",\"wrapper_revision\"):\n        need(type(manifest[k]) is type(plan[k]) and manifest[k]==plan[k])\n    need(manifest[\"mix_plan_sha256\"]==digest)\n    sha(manifest[\"applied_controls_sha256\"])\n    master=manifest[\"master\"]\n    fields(master,{\"sha256\",\"size_bytes\",\"sample_rate\",\"channels\",\"frames\",\"sample_width\",\"codec\"})\n    sha(master[\"sha256\"])\n    for k,v in ((\"sample_rate\",48000),(\"channels\",2),(\"frames\",plan[\"sample_count\"])):\n        need(type(master[k]) is int and master[k]==v)\n    # Native final WAV. FLOAT is NOT PCM24 and needs the admitted AV verifier.\n    need(type(master[\"sample_width\"]) is int and\n         (master[\"sample_width\"],master[\"codec\"]) in ((3,\"pcm_s24le\"),(4,\"pcm_f32le\")))\n    integer(master[\"size_bytes\"],master[\"frames\"]*2*master[\"sample_width\"]+44,MAX_MIX_BYTES)\n    meter=manifest[\"meter\"]\n    fields(meter,{\"integrated_lufs\",\"true_peak_dbfs\",\"target_lufs\",\"ceiling_dbfs\"})\n    for v in meter.values():\n        need(type(v) in (int,float) and -10000<=v<=10000 and math.isfinite(v))\n    need(meter[\"target_lufs\"]==-15 and meter[\"ceiling_dbfs\"]==-1 and meter[\"true_peak_dbfs\"]<=-1)\n    return master\n\n","core-mix-5895e883","exec"),mix)
    exec(compile("MAX_SHOTS = 1000\nMAX_CAMERAS = 200\nMAX_DURATION_MS = 21_600_000\nMAX_ENDPOINT_MS = 86_400_000\nFRAME_GRID_MS = 100\n\n\ndef validate_frame_recipe(master, shots, profile):\n    \"\"\"Exact half-open CFR30 frame intervals, contiguous song, source rate1.\n\n    A source offset is independent of the song clock. Bounds here are nominal;\n    the audiovisual adapter must prove decoded PTS and physical master samples.\n    \"\"\"\n    validate_id(master)\n    if not isinstance(shots, tuple) or not 1 <= len(shots) <= MAX_SHOTS:\n        raise InvalidValue(\"invalid frame shots\")\n    if type(profile) is not OutputProfile or profile != OutputProfile() or any(\n        type(v) is not int for v in (profile.width, profile.height, profile.fps)\n    ):\n        raise InvalidValue(\"unsupported frame profile\")\n    elapsed = 0\n    cameras = set()\n    for shot in shots:\n        if type(shot) is not FrameShot:\n            raise InvalidValue(\"mixed frame shots\")\n        validate_id(shot.representation_id)\n        if shot.representation_id == master or any(type(v) is not int for v in (\n            shot.song_start_frame, shot.source_start_frame, shot.frame_count\n        )):\n            raise InvalidValue(\"invalid frame fields\")\n        if (shot.song_start_frame != elapsed or shot.source_start_frame < 0\n                or shot.frame_count <= 0\n                or shot.source_start_frame + shot.frame_count > MAX_ENDPOINT_MS * 30 // 1000):\n            raise InvalidValue(\"invalid half-open frame interval or song continuity\")\n        elapsed += shot.frame_count\n        cameras.add(shot.representation_id)\n    if elapsed > MAX_DURATION_MS * 30 // 1000 or len(cameras) > MAX_CAMERAS:\n        raise InvalidValue(\"frame recipe exceeds engineering bound\")\n","core-media-5895e883","exec"),media)
    exec(compile("MAX_PROJECTS = 4\nMAX_JOBS = 8\nMAX_RECIPES = 8\nMAX_FILE_BYTES = 256 * 1024 * 1024\nMAX_INPUT_BYTES = 512 * 1024 * 1024\nMAX_DURATION_MS = 60_000\nMIN_FREE_BYTES = 2 * 1024**3\n\n\ndef validate_pilot_recipe(shots):\n    if shot_schema(shots) == 2:\n        if (len(shots) > 30 or any(s.source_start_frame + s.frame_count > MAX_DURATION_MS * 30 // 1000 for s in shots)\n                or sum(s.frame_count for s in shots) > MAX_DURATION_MS * 30 // 1000):\n            raise InvalidValue(\"frame recipe exceeds engineering limit\")\n        return\n    if (len(shots) > 30 or any(s.end_ms > MAX_DURATION_MS for s in shots)\n            or sum(s.end_ms - s.start_ms for s in shots) > MAX_DURATION_MS):\n        raise InvalidValue(\"pilot recipe exceeds engineering limit\")\n\n\n","core-pilot-5895e883","exec"),pilot)
    return common,mix,media,pilot

# Correlation output is intentionally a bounded set of enums and counts, never IDs.
def grant_summary(db,attempt,now):
    out={op:{"unrevoked_live":0,"unrevoked_expired":0,"revoked":0} for op in ("execute","receipt")}
    for op,expiry,revoked in db.execute("SELECT operation,expires,revoked FROM companion_grants WHERE attempt_id=?",(attempt,)):
        need(op in out and type(expiry) is int and revoked in (0,1))
        out[op]["revoked" if revoked else "unrevoked_expired" if expiry<=now else "unrevoked_live"]+=1
    return out

def chain06(db,now):
    image_schema(db)
    # The exact root closure report already attests preservation of pre-06 rows.
    common,mix,media,pilot=domain_validators()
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
        need(r1[1:4]==(project,1,None) and r2[1:4]==(project,2,r1[0]) and r3[1:4]==(project,3,r2[0]) and len({r1[4],r2[4],r3[4]})==3)
        for r in (r1,r2):
            need(only(db,"SELECT owner_id,project_id,revoked FROM channel_devices WHERE id=?",(r[4],))==(owner,project,1))
            need(one(db,"SELECT count(*) FROM lifecycle_originals WHERE device_id=?",(r[4],))==4)
        need(not one(db,"SELECT count(*) FROM mix_tasks WHERE mix_revision_id=?",(r1[0],)))
        need(only(db,"SELECT j.state,t.state,a.state,j.generation,a.generation,m.representation_id,m.manifest_json,d.receipt,d.location_id,x.device_id FROM mix_tasks m JOIN tasks t ON t.id=m.task_id JOIN jobs j ON j.id=t.job_id JOIN attempts a ON a.task_id=t.id AND a.job_id=j.id JOIN companion_deliveries d ON d.attempt_id=a.id JOIN channel_assignments x ON x.attempt_id=a.id WHERE m.mix_revision_id=?",(r2[0],))==("cancelled","cancelled","cancelled",1,1,None,None,None,None,r2[4]))
        device=r3[4]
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
        need(originals(db,r2[4])==originals(db,device))
        plan=json.loads(r3[5]);mix["validate_plan"](plan,r3[6]);need(plan["mix_revision_id"]==r3[0])
        need(len(plan["tracks"])==2 and len({v["representation_id"] for v in plan["tracks"]})==2)
        sources=[]
        for track in plan["tracks"]:
            rep=track["representation_id"]
            sha,size,revision,kind,loc=only(db,"SELECT r.sha256,r.size_bytes,r.revision,a.kind,l.location_id FROM representations r JOIN assets a ON a.id=r.asset_id JOIN lifecycle_originals l ON l.representation_id=r.id WHERE r.id=? AND l.device_id=? AND a.project_id=?",(rep,device,project))
            need((sha,size,revision,kind)==(track["sha256"],track["size_bytes"],1,"audio"))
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
        need((rev,kind,prj)==(1,"audio",project))
        binding={"representation_id":master,"mix_revision_id":r3[0],"mix_plan_sha256":r3[6],"sha256":sha,"size_bytes":size}
        receipt={"schema":1,"receipt_id":attempt,"job_id":job,"task_id":task,"attempt_id":attempt,"generation":1,"request_id":key,"mix_revision_id":r3[0],"mix_plan_sha256":r3[6],"envelope_sha256":digest(envelope),"binding":binding,"location":{"kind":"local","id":location,"device":device},"availability":"unverified_local"}
        need(common["canonical_json"](receipt)==receipt_json)
        manifest_doc=json.loads(master_json)
        m=mix["validate_master"](manifest_doc,plan,r3[6])
        need((m["sha256"],m["size_bytes"])==(sha,size))
        result.update(mix_receipt_exact=True,master_registered=True,domain_validation="MIX_PURE_PASS")
        original_docs=[dict(zip(("representation_id","location_id","revision","sha256","size_bytes","kind"),row)) for row in db.execute("SELECT r.id,l.location_id,r.revision,r.sha256,r.size_bytes,a.kind FROM lifecycle_originals l JOIN representations r ON r.id=l.representation_id JOIN assets a ON a.id=r.asset_id WHERE l.device_id=? ORDER BY r.id",(device,))]
        need(len(original_docs)==4)
        private={"identity":{"owner":owner,"project":project,"device":device,"fingerprint":fp,"expires_at":expiry},"receipt":receipt,"manifest":manifest_doc,"originals":original_docs}
        phase="FRAME"
        recipes=db.execute("SELECT id,project_id,revision,parent_id,master_id,shots_json,profile_json FROM recipe_revisions ORDER BY revision").fetchall()
        need(len(recipes)>=1)
        last=None;total=0
        for i,row in enumerate(recipes,1):
            rid,prj,rev,parent,mid,shots_json,profile_json=row
            need((prj,rev,parent,mid)==(project,i,last,master))
            shots=json.loads(shots_json);profile=json.loads(profile_json)
            need(set(shots)=={"schema","shots"} and shots["schema"]==2 and 1<=len(shots["shots"])<=1000)
            typed=tuple(common["FrameShot"](**shot) for shot in shots["shots"]);prof=common["OutputProfile"](**profile)
            need(profile==common["asdict"](prof)) # persisted save_recipe emits full profile, not implicit defaults
            media["validate_frame_recipe"](master,typed,prof);pilot["validate_pilot_recipe"](typed)
            total=0;cameras=set()
            for shot in shots["shots"]:
                need(set(shot)=={"representation_id","song_start_frame","source_start_frame","frame_count"})
                rep=shot["representation_id"]
                need(rep!=master and all(type(shot[k]) is int for k in ("song_start_frame","source_start_frame","frame_count")) and shot["song_start_frame"]==total and shot["source_start_frame"]>=0 and shot["frame_count"]>0)
                need(only(db,"SELECT a.kind,a.project_id,l.device_id FROM lifecycle_originals l JOIN representations r ON r.id=l.representation_id JOIN assets a ON a.id=r.asset_id WHERE l.representation_id=?",(rep,))==("video",project,device))
                cameras.add(rep);total+=shot["frame_count"]
            need(total*1600<=m["frames"] and {v[0] for v in db.execute("SELECT representation_id FROM recipe_inputs WHERE recipe_id=?",(rid,))}==cameras|{master})
            inputs=[{"representation_id":rep,"sha256":sha,"size_bytes":size} for rep,sha,size in db.execute("SELECT r.id,r.sha256,r.size_bytes FROM recipe_inputs i JOIN representations r ON r.id=i.representation_id JOIN assets a ON a.id=r.asset_id WHERE i.recipe_id=? AND a.project_id=?",(rid,project))]
            need({v["representation_id"] for v in inputs}==cameras|{master} and len(inputs)<=3 and all(0<v["size_bytes"]<=pilot["MAX_FILE_BYTES"] for v in inputs) and sum(v["size_bytes"] for v in inputs)<=pilot["MAX_INPUT_BYTES"])
            document=common["snapshot_document"](rid,master,typed,prof,inputs);need(document["schema"]==2)
            last=rid
        result.update(frame_recipe_exact=True,frame_revision=len(recipes),frame_shots=len(shots["shots"]),frame_count=total,domain_validation="MIX_FRAME_PURE_PASS",frame_snapshot_reconstructed=True)
        private["recipe"]={"id":last,"project_id":project,"revision":len(recipes),"parent_id":recipes[-1][3],"master_representation_id":master,"shots":shots["shots"],"profile":profile,"schema":2}
        phase="CONTINUITY"
        # Zero new export, no unsettled jobs, one active device/credential, no pending invitation.
        # Old grant rows may be valid receipt/execute tokens on a terminal job; never delete here.
        need(n["jobs"]==n["tasks"]==n["attempts"]==n["mix_tasks"]==n["companion_tasks"]==n["channel_assignments"]==n["companion_deliveries"]==2)
        need(n["assets"]==n["representations"]==13 and q["receipts"]==1 and n["export_snapshots"]==n["artifact_publications"]==0 and out["task_kinds"]=={"synthetic":0,"export":0,"mix":2})
        need(q["unsettled_jobs"]==q["running_attempts"]==q["unconfirmed_invitations"]==0 and q["active_devices"]==q["active_credentials"]==1)
        need(not one(db,"SELECT count(*) FROM companion_grants WHERE attempt_id<>?",(attempt,)))
        result["terminal_grants_expired_or_revoked"]=all(v["unrevoked_live"]==0 for v in result["mix_grants"].values())
        need(one(db,"SELECT high_water FROM lifecycle_clock WHERE singleton=1")<=now)
        result["classification"]=("R3_COMMITTED_FRAME_SAVED_EXISTING_CANDIDATE" if result["terminal_grants_expired_or_revoked"] else "R3_COMMITTED_FRAME_SAVED_WAIT_GRANTS") if result["credential_admissible_now"] else "R3_COMMITTED_FRAME_SAVED_CREDENTIAL_REVIEW"
    except (ValueError,TypeError,KeyError,IndexError,sqlite3.Error):
        result["review_phase"]=phase
    return result,private

def compare_token(private,raw):
    names=("identity","receipt","manifest","originals","recipe")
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
    return compare_token(private,raw)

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
            after=BK/"after-06"
            directory(after,0);directory(after/"authority",0)
            need(set(v.name for v in after.iterdir())=={"core.sqlite","authority","snapshot.json"} and set(v.name for v in (after/"authority").iterdir())=={"authority.json"})
            # Equality by bytes within root memory only; never output authority contents.
            authority=read_private(D/"authority/authority.json",uid)
            need(read_private(after/"authority/authority.json",0)==authority)
            ma=manifest(after/"snapshot.json",0,identity,ca,"after");need(not ma["quiescent"])
            phase="SQLITE_RO"
            with ExitStack() as stack:
                end,a_st=open_ro(stack,after/"core.sqlite",0);current,l_st=open_ro(stack,live,uid)
                need([l_st.st_dev,l_st.st_ino]==identity)
                need(logical(end)==logical(current)==ma["logical_sha256"] and counts(end)==counts(current)==ma["counts"])
                need(scope(end)==scope(current) and p["allowed_subjects"]==[scope(end)[2]])
                for c in (end,current):
                    need(c.execute("PRAGMA quick_check").fetchall()==[("ok",)] and c.execute("PRAGMA foreign_key_check").fetchall()==[])
                phase="CORRELATE06"
                result,private=chain06(end,int(time.time()))
                result["private_crosscheck"]=private_compare(private) if sys.argv[1].endswith("_COMPARE_APPROVED") else {k:"NOT_AVAILABLE" for k in ("identity","receipt","manifest","originals","recipe")}
                checks=((after/"core.sqlite",0,a_st),(live,uid,l_st))
                for path,owner,st in checks:check_ro(path,owner,st)
            phase="FINAL"
            roots={}
            for name in ("media","work","artifacts"):
                d=D/name;directory(d,uid);roots[name]=sum(1 for _ in d.iterdir())
            closed()
            need(read_private(D/"authority/authority.json",uid)==read_private(after/"authority/authority.json",0)==authority and json.loads(read_private(C/"core/pilot.json",uid))==p and manifest(after/"snapshot.json",0,identity,ca,"after")==ma)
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
