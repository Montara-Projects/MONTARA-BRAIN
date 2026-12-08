"""Offline exact release04. Reuses the accredited read-only inspector. No network or replay. Sole write: lifecycle.release(stopped)."""
import argparse
from contextlib import contextmanager
import hashlib
import hmac
import secrets
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
from uuid import UUID

SLOT="b11b73e15d317f3afed457f47f57470ebf6977525c1887e4f02f4e71ad82d73a"
SEAL="05cf6a600ec5808f02ba464c680aa523e140a9b3cb9311d7048de27eb8d171c4"
MAX_JSON=1024**2
MAX_BYTES=32*1024**2
MAX_LOG=256*1024
NATIVE_BLOB="15ffb37c5ece9b886a6d933379ca2170961cd3bf"
BASE_PY="4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a"
class Stop(Exception):pass
def need(ok,code):
    if not ok:raise Stop(code)
def uuid4(v):
    try:return type(v) is str and str(UUID(v))==v and UUID(v).version==4
    except (TypeError,ValueError,AttributeError):return False
def hex64(v):return type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None
def fields(v,k):return type(v) is dict and set(v)==set(k)
def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
def digest(v):
    return hashlib.sha256(canonical(v)).hexdigest()
def compare_token(evidence,key=None):
    key=secrets.token_bytes(32) if key is None else key
    need(type(key) is bytes and len(key)==32,"COMPARE_KEY")
    return {"key":key.hex(),**{k:hmac.new(key,canonical(evidence[k]),hashlib.sha256).hexdigest() if k in evidence else None
                              for k in ("ref","full","envelope")}}
def pairs(values):
    out={}
    for k,v in values:
        need(k not in out,"DUPLICATE_METADATA")
        out[k]=v
    return out
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def plain(path):
    need(path.is_absolute() and path.resolve(strict=True)==path,"NONCANONICAL")
    for p in (path,*path.parents):
        st=p.lstat()
        need(not stat.S_ISLNK(st.st_mode) and not getattr(st,"st_file_attributes",0)&0x400,"REPARSE")
    return path
def fp(st):return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
class ReadOnly:
    def __init__(self,native=None):self.native=native
    def directory(self,p):
        p=plain(p)
        need(p.is_dir(),"DIRECTORY")
        if self.native:self.native.verify_private(p)
        else:need(p.stat().st_mode&0o077==0,"PRIVATE_FIXTURE")
        return p
    def identity(self,p):
        self.directory(p)
        if self.native:
            d=self.native.Directory(p)
            try:return list(self.native.identity(d))
            finally:d.close()
        st=p.stat();return [st.st_dev,st.st_ino]
    def exists(self,p):
        if not os.path.lexists(p):return False
        plain(p)
        if self.native:self.native.verify_private(p)
        return True
    @contextmanager
    def open(self,p):
        self.directory(p.parent);plain(p)
        need(p.is_file(),"REGULAR")
        if self.native:
            d=self.native.Directory(p.parent)
            try:
                with self.native.open_file(d,p.name) as f:
                    before=os.fstat(f.fileno());identity=self.native.file_identity(f)
                    need(stat.S_ISREG(before.st_mode),"REGULAR")
                    yield f
                    need(fp(before)==fp(os.fstat(f.fileno())) and identity==self.native.file_identity(f),"FILE_CHANGED")
            finally:d.close()
        else:
            with p.open("rb") as f:
                before=os.fstat(f.fileno());yield f
                need(fp(before)==fp(os.fstat(f.fileno())),"FILE_CHANGED")
    def record(self,p):
        with self.open(p) as f:
            need(0<os.fstat(f.fileno()).st_size<=MAX_JSON,"JSON_LIMIT")
            return json.loads(f.read(MAX_JSON+1),object_pairs_hook=pairs)
    def hash(self,p):
        with self.open(p) as f:
            size=os.fstat(f.fileno()).st_size
            need(0<size<=MAX_BYTES,"MEDIA_LIMIT")
            return hashlib.file_digest(f,"sha256").hexdigest(),size
    def names(self,p,limit=32):
        self.directory(p)
        out=[]
        for x in p.iterdir():
            need(len(out)<limit,"ENTRY_LIMIT");self.exists(x);out.append(x.name)
        return set(out)
    def log(self,p):
        with self.open(p) as f:
            size=os.fstat(f.fileno()).st_size
            if size<=MAX_LOG:return f.read(MAX_LOG).decode("utf-8","replace"),True,size
            first=f.read(MAX_LOG//2)
            f.seek(-MAX_LOG//2,os.SEEK_END)
            tail=f.read(MAX_LOG//2)
            return (first+b"\n[omitted]\n"+tail).decode("utf-8","replace"),False,size

# No raw traceback or unknown log messages are returned. The exact source
# pins and fixed literal messages are the forensic vocabulary.
ERRORS={
 "noncanonical staged source":"STAGED_SOURCE_PATH",
 "link or reparse source":"STAGED_SOURCE_REPARSE",
 "staged source identity mismatch":"STAGED_SOURCE_IDENTITY",
 "unsupported source PCM":"SOURCE_PCM",
 "fresh private work directory required":"WORKER_NOT_FRESH",
 "private absolute tool required":"TOOL_PATH",
 "noncanonical donor checkout":"DONOR_PATH",
 "donor revision mismatch":"DONOR_PIN",
 "modified donor checkout":"DONOR_MODIFIED",
 "donor blob mismatch":"DONOR_BLOB",
 "donor content mismatch":"DONOR_CONTENT",
 "Mixer pipeline blob mismatch":"MIXER_BLOB",
 "wrapper derivation precondition failed":"WRAPPER_DERIVATION",
 "source window would be rounded":"PCM_WINDOW",
 "extracted track length or format mismatch":"PCM_FORMAT",
 "source PCM window truncated":"PCM_TRUNCATED",
 "extracted PCM samples differ from authorized window":"PCM_SAMPLES",
 "wrong Mixer import":"MIXER_IMPORT_IDENTITY",
 "master ceiling changed":"CEILING",
 "missing legacy MP3 delivery":"DELIVERY",
 "wrong preserved master":"MASTER_PATH",
 "preserved master length or native PCM format mismatch":"MASTER_FORMAT",
 "master meter failed":"MASTER_METER",
 "mastering target changed":"TARGET",
 "applied controls mismatch":"CONTROLS",
 "wrong final master PCM":"FINAL_PCM",
 "master meter failed":"MASTER_METER",
 "candidate exists":"CANDIDATE_EXISTS",
 "MIX manifest verification":"MANIFEST",
 "mix plan digest mismatch":"PLAN_DIGEST",
}
EXCEPTIONS=("ModuleNotFoundError","ImportError","OSError","PermissionError","FileNotFoundError","ValueError","RuntimeError","AttributeError","TypeError","KeyError","CalledProcessError","TimeoutExpired","WinError","MemoryError","UnicodeDecodeError","JSONDecodeError","AssertionError","OverflowError","ZeroDivisionError","SoundFileError","LibsndfileError")
FILES={"mix_pcm.py":"WORKER","single_song.py":"WRAPPER","extract.py":"EXTRACT","jam_mix_pipeline.py":"MIXER_PIPELINE","jam_app.py":"MIXER_APP","track_types.py":"TRACK_TYPES","subprocess.py":"SUBPROCESS","soundfile.py":"SOUNDFILE","pcm_wav.py":"PCM_WAV","pathlib.py":"PATHLIB"}
def classify_log(text,complete,size):
    # Extract only fixed codes and numeric source lines; never exception args.
    lines=text.splitlines()
    # Only complete parseable extractor lines; no raw metadata returned.
    markers=0
    for line in lines:
        if line.startswith("EXTRACTED_PCM="):
            try:
                x=json.loads(line[len("EXTRACTED_PCM="):])
                if fields(x,("format","subtype","sample_rate","frames","channels")):markers+=1
            except (ValueError,TypeError):pass
    render_prefixes={"frozen_analysis":"RENDER ANALYSIS CACHE: using frozen per-song snapshot; no source analysis",
        "song_analysis":"SONG_CONTENT_ANALYSIS ","effective_mix":"PYTHON_EFFECTIVE_MIX_JSON ",
        "mastering":"  stage mastering","metrics":"STAGE METRICS ","encoding":"  stage encoding",
        "noise_watchdog":"NOISE WATCHDOG ","hierarchy_ceiling":"HIERARCHY CEILING song="}
    render_marks={k:any(line.startswith(v) for line in lines) for k,v in render_prefixes.items()}
    frames=[]
    for line in lines:
        m=re.match(r'^\s*File "([^"]+)", line ([0-9]{1,6})(?:, in .*)?$',line)
        if m:
            basename=re.split(r"[/\\]",m[1])[-1]
            if basename in FILES:
                fn=line.rsplit(", in ",1)[-1]
                known=("execute","prepare_wrapper","identity","validate_plan","window_command","__init__","render","render_segment","seal_master","verify_checkout","verify_master","pcm_master_info","git")
                frames.append({"file":FILES[basename],"line":int(m[2]),"function":fn if fn in known else "OTHER"})
    typ="NONE_OBSERVED";reason="NONE_OBSERVED";win=0
    for line in lines:
        m=re.match(r"^(?:[A-Za-z0-9_.]+\.)?("+"|".join(EXCEPTIONS)+r"):\s*(.*)$",line)
        if m:
            typ=m[1];detail=m[2];reason=ERRORS.get(detail,"OTHER_REDACTED")
            # Whitelist only known dependencies, never output arbitrary module names.
            module=re.fullmatch(r"No module named ['\"]([a-zA-Z0-9_]+)['\"]",detail)
            if typ=="ModuleNotFoundError" and module and module[1] in ("montara_core","soundfile","numpy","scipy","pyloudnorm","mixer_adapter","track_types","jam_mix_pipeline","jam_app","future","typing_extensions","cffi","_cffi_backend","_soundfile_data"):
                reason="MISSING_"+module[1].upper()
            w=re.search(r"\[WinError ([0-9]{1,5})\]",detail)
            win=int(w[1]) if w else 0
    return {"size_bytes":size,"complete":complete,"extracted_pcm_markers_observed":min(markers,1000),
            "exception_type":typ,"reason":reason,"winerror":win,"known_trace_frames":frames[-12:],"render_markers":render_marks}

def valid_scope(s):
    return fields(s,("owner","project","device","origin","environment")) and all(uuid4(s[k]) for k in ("owner","project","device")) and s["environment"]=="h43-physical" and type(s["origin"]) is str and s["origin"].startswith("https://")
def valid_ref(ref,job,attempt):
    return fields(ref,("job_id","task_id","id","generation")) and all(uuid4(ref[k]) for k in ("job_id","task_id","id")) and ref["job_id"]==job and ref["id"]==attempt and type(ref["generation"]) is int and ref["generation"]==1

def inspect(root,job,attempt,ro,evidence=None):
    if evidence is None:evidence={}
    need((job is None and attempt is None) or (uuid4(job) and uuid4(attempt)),"RECOVERY_REF")
    root=ro.directory(root);state=ro.directory(root/"state")
    profile=ro.directory(root/"wan-profiles"/"h43-physical-04")
    need(ro.names(profile)=={"profile.json","g00000001"},"PROFILE_HISTORY")
    active=ro.record(profile/"g00000001"/"active.json")
    need(fields(active,("scope","certificate_sha256")) and hex64(active["certificate_sha256"]) and valid_scope(active["scope"]),"ACTIVE_SCOPE")
    scope=active["scope"]
    old=ro.record(root/"wan-profiles"/"h43-physical"/"g00000001"/"active.json")
    need(valid_scope(old["scope"]) and all(scope[k]==old["scope"][k] for k in ("owner","project","origin","environment")) and scope["device"]!=old["scope"]["device"],"OLD_NEW_SCOPE")
    prof=ro.record(profile/"profile.json")
    need(prof["owner_context"]=={k:scope[k] for k in ("owner","project","origin","environment")} and prof["state_identity"]==ro.identity(state),"PROFILE_CONTEXT")
    assoc=ro.directory(state/digest(scope))
    need(ro.record(assoc/"scope.json")==scope,"SCOPE_JOURNAL")
    export=ro.directory(root/"h43-export-04")
    need(ro.record(assoc/"destination.json")=={"root":str(export),"identity":ro.identity(export)},"DESTINATION")
    reservations=ro.directory(assoc/"reservations");mixes=ro.directory(assoc/"mix-attempts")
    derived=ro.directory(assoc/"derived-masters")
    reserve_names=ro.names(reservations);mix_names=ro.names(mixes);derived_names=ro.names(derived)
    if job is None:
        # Only a single valid, persisted reservation can supply the ref.
        # Never choose latest or infer the missing ref from a directory name.
        candidates=[n for n in reserve_names if n.endswith(".json") and uuid4(n[:-5])]
        if not candidates and not reserve_names and not mix_names and not derived_names:
            return {"scope04":True,"job_attempt_generation_match":False,"phase":"NO_LOCAL_RESERVATION_OR_ATTEMPT",
                    "reservation":False,"attempt_dir":False,"derived_count":0,"released":"NONE",
                    "export_entries":len(ro.names(export)),"export_attempt_entries":len(ro.names(assoc/"attempts")),
                    "work_entries":len(ro.names(assoc/"work")),"cese":"NOT_ESTABLISHED_BY_READER"}
        need(len(candidates)==1,"RECOVERY_REF_UNAVAILABLE")
        candidate=ro.record(reservations/candidates[0])
        job=candidate["ref"]["job_id"];attempt=candidate["ref"]["id"]
        need(candidates[0]==attempt+".json" and valid_ref(candidate["ref"],job,attempt),"RESERVATION_REF")
    need(mix_names<= {attempt} and reserve_names<= {attempt+".json",attempt+".released"},"OTHER_OR_PARTIAL_ATTEMPT")
    reservation=ro.record(reservations/(attempt+".json")) if attempt+".json" in reserve_names else None
    released=ro.record(reservations/(attempt+".released")) if attempt+".released" in reserve_names else None
    if reservation is not None:
        need(fields(reservation,("ref","bytes")) and valid_ref(reservation["ref"],job,attempt) and type(reservation["bytes"]) is int and reservation["bytes"]>0,"RESERVATION_REF")
    if reservation is not None:
        evidence["ref"]={"job_id":job,"attempt_id":attempt,"generation":1}
    if released is not None:
        need(reservation is not None and released in ({"reason":"published"},{"reason":"stopped"},{"reason":"parked"}),"RELEASE_JOURNAL")
    report={"scope04":True,"job_attempt_generation_match":reservation is not None,
      "reservation":reservation is not None,"released":released["reason"] if released else "NONE",
      "attempt_dir":attempt in mix_names,"derived_count":len(derived_names),
      "export_entries":len(ro.names(export)),"export_attempt_entries":len(ro.names(assoc/"attempts")),
      "work_entries":len(ro.names(assoc/"work")),"cese":"NOT_ESTABLISHED_BY_READER"}
    if attempt not in mix_names:
        need(released is None and not derived_names,"ORPHAN_PUBLICATION")
        report["phase"]="RESERVED_NO_ATTEMPT_DIR" if reservation else "NO_LOCAL_RESERVATION_OR_ATTEMPT"
        return report
    run=ro.directory(mixes/attempt)
    need(reservation is not None,"ATTEMPT_WITHOUT_RESERVATION")
    names=ro.names(run)
    record=ro.record(run/"attempt.json") if "attempt.json" in names else None
    report["attempt_journal"]=record is not None
    report["phase"]="ATTEMPT_DIR_NO_JOURNAL"
    if record is None:
        need(released is None and not derived_names,"ORPHAN_PUBLICATION")
        return report
    need(fields(record,("ref","request_id","envelope","envelope_sha256")) and record["ref"]==reservation["ref"] and valid_ref(record["ref"],job,attempt),"ATTEMPT_REF")
    ref=record["ref"];env=record["envelope"];plan=env["snapshot"]
    need(type(record["request_id"]) is str and record["request_id"].startswith("h42-") and uuid4(record["request_id"][4:]),"REQUEST_ID")
    need(record["envelope_sha256"]==digest(env) and env["snapshot_sha256"]==digest(plan) and
         env["scope"]=={**scope,"job":job,"task":ref["task_id"],"attempt":attempt,"generation":1,"operation":"mix"} and
         env["request_id"]==record["request_id"] and env["capability"]=="mix.pcm.v1" and env["profile"]=="mix-pcm-lab-v1" and uuid4(plan["mix_revision_id"]),"ENVELOPE_IDENTITY")
    report["envelope_digest_self_match"]=True
    evidence["full"]={**{k:scope[k] for k in ("owner","project","device")},"job_id":job,"task_id":ref["task_id"],
                      "attempt_id":attempt,"generation":1,"request_id":record["request_id"],
                      "mix_revision_id":plan["mix_revision_id"],"mix_plan_sha256":env["snapshot_sha256"]}
    evidence["envelope"]={"envelope_sha256":record["envelope_sha256"]}
    sources=env["sources"]
    need(type(sources) is list and len(sources)==2 and all(uuid4(x["representation_id"]) and x["kind"]=="audio" and x["role"]=="original" and hex64(x["sha256"]) and type(x["size_bytes"]) is int and 0<x["size_bytes"]<=MAX_BYTES for x in sources) and len({x["representation_id"] for x in sources})==2,"SOURCE_METADATA")
    want={x["representation_id"]+".wav":(x["sha256"],x["size_bytes"]) for x in sources}
    have=ro.names(run/"inputs") if "inputs" in names else set()
    need(have<=set(want),"EXTRA_STAGED_INPUT")
    report["staged_present"]=len(have)
    matched=sum(ro.hash(run/"inputs"/name)==want[name] for name in have if (run/"inputs"/name).stat().st_size>0)
    report["staged_exact"]=matched
    report["phase"]="STAGING_OR_BEFORE_STARTED"
    worker=run/"worker"
    worker_names=ro.names(worker) if "worker" in names else set()
    started=ro.record(run/"started.json") if "started.json" in names else None
    report["started"]=started is not None
    if started:
        need(fields(started,("ref","location_id","worker_identity")) and started["ref"]==ref and uuid4(started["location_id"]) and started["worker_identity"]==ro.identity(worker),"STARTED_IDENTITY")
        report["phase"]="STARTED_BEFORE_WORKER_CONFIG"
    report["worker_config"]="worker-config.json" in names
    if report["worker_config"]:
        config=ro.record(run/"worker-config.json")
        need(config["plan"]==plan and config["plan_sha256"]==env["snapshot_sha256"] and config["root"]==str(worker) and
             config["sources"]=={x["representation_id"]:str(run/"inputs"/(x["representation_id"]+".wav")) for x in sources},"WORKER_CONFIG_IDENTITY")
        report["phase"]="WORKER_CONFIG_BEFORE_LOG"
    report["worker_log"]="worker.log" in names
    if report["worker_log"]:
        log,complete,size=ro.log(run/"worker.log")
        report["log"]=classify_log(log,complete,size)
        report["phase"]="WORKER_LOG_EMPTY" if size==0 else "WORKER_LOG_PRESENT"
    report["worker_donor"]="donor" in worker_names
    report["worker_tracks"]="tracks" in worker_names
    report["extracted_track_files"]=sum(name in ro.names(worker/"tracks") for name in ("track-0.wav","track-1.wav")) if report["worker_tracks"] else 0
    report["mix_dir"]="mix" in worker_names
    report["legacy_delivery"]="delivery.mp3" in worker_names
    pcm=worker/"mix"/"pcm-artifacts"/"song_01_master.wav"
    report["intermediate_master"]=ro.exists(pcm)
    report["master"]="master.wav" in worker_names
    manifest=ro.record(worker/"master-manifest.json") if "master-manifest.json" in worker_names else None
    report["manifest"]=manifest is not None
    report["master_bytes_match"]=None
    report["master_manifest_structural_match"]=None
    if manifest:
        need(fields(manifest,("schema","profile","mix_revision_id","mix_plan_sha256","mixer_revision","wrapper_revision","master","meter","applied_controls_sha256")) and
             manifest["schema"]==1 and manifest["profile"]==plan["profile"] and manifest["mix_revision_id"]==plan["mix_revision_id"] and
             manifest["mix_plan_sha256"]==env["snapshot_sha256"] and manifest["mixer_revision"]==plan["mixer_revision"] and manifest["wrapper_revision"]==plan["wrapper_revision"] and
             hex64(manifest["applied_controls_sha256"]),"MANIFEST_SCOPE")
        master=manifest["master"];meter=manifest["meter"]
        report["master_manifest_structural_match"]=(fields(master,("sha256","size_bytes","sample_rate","channels","frames","sample_width","codec")) and
             hex64(master["sha256"]) and type(master["size_bytes"]) is int and 0<master["size_bytes"]<=MAX_BYTES and
             master["sample_rate"]==48000 and master["channels"]==2 and master["frames"]==plan["sample_count"] and
             (master["codec"],master["sample_width"]) in (("pcm_s24le",3),("pcm_f32le",4)) and
             fields(meter,("integrated_lufs","true_peak_dbfs","target_lufs","ceiling_dbfs")) and
             all(type(x) in (float,int) and math.isfinite(x) for x in meter.values()) and
             meter["target_lufs"]==-15.0 and meter["ceiling_dbfs"]==-1.0 and meter["true_peak_dbfs"]<=-1.0)
        if report["master"]:report["master_bytes_match"]=ro.hash(worker/"master.wav")== (master["sha256"],master["size_bytes"])
        report["phase"]="WORKER_MANIFEST_PRESENT"
    stopped=ro.record(run/"stopped.json") if "stopped.json" in names else None
    report["supervisor_drained_marker"]=stopped=={"reason":"supervisor-drained"}
    if report["supervisor_drained_marker"]:report["cese"]="DRAINED_JOURNAL_PRESENT"
    need(stopped is None or report["supervisor_drained_marker"],"STOPPED_JOURNAL")
    verified=ro.record(run/"verified.json") if "verified.json" in names else None
    report["verified"]=verified is not None
    if verified:
        need(started is not None and manifest is not None and verified=={"manifest":manifest,"location_id":started["location_id"],"worker_identity":started["worker_identity"]},"VERIFIED_IDENTITY")
        report["phase"]="VERIFIED_BEFORE_RECEIPT"
    receipt=ro.record(run/"receipt.json") if "receipt.json" in names else None
    report["receipt"]=receipt is not None
    def receipt_matches(row):
        if verified is None or not isinstance(row,dict):return False
        binding=row.get("binding")
        if not fields(binding,("representation_id","mix_revision_id","mix_plan_sha256","sha256","size_bytes")) or not uuid4(binding["representation_id"]):return False
        expected={"schema":1,"receipt_id":attempt,"job_id":job,"task_id":ref["task_id"],"attempt_id":attempt,"generation":1,
                  "request_id":record["request_id"],"mix_revision_id":plan["mix_revision_id"],"mix_plan_sha256":env["snapshot_sha256"],
                  "envelope_sha256":record["envelope_sha256"],"binding":binding,
                  "location":{"kind":"local","id":verified["location_id"],"device":scope["device"]},"availability":"unverified_local"}
        return row==expected and (binding["mix_revision_id"],binding["mix_plan_sha256"],binding["sha256"],binding["size_bytes"])==(
            plan["mix_revision_id"],env["snapshot_sha256"],manifest["master"]["sha256"],manifest["master"]["size_bytes"])
    if receipt:
        need(receipt_matches(receipt),"RECEIPT_IDENTITY")
        report["phase"]="RECEIPT_LOCAL_PRESENT"
    if derived_names:
        need(len(derived_names)==1,"DERIVED_COUNT")
        row=ro.record(derived/next(iter(derived_names)))
        need(verified is not None and row["scope"]==scope and row["ref"]==ref and row["plan"]==plan and row["manifest"]==manifest and row["worker_identity"]==started["worker_identity"] and receipt_matches(row["receipt"]) and row["binding"]==row["receipt"]["binding"] and uuid4(row["binding"]["representation_id"]) and derived_names=={row["binding"]["representation_id"]+".json"} and (receipt is None or row["receipt"]==receipt),"DERIVED_IDENTITY")
        report["phase"]="DERIVED_LOCAL_PRESENT"
    if released:report["phase"]="RELEASE_MARKER_PRESENT"
    # Structural and byte comparisons are not domain/PCM playback validation.
    # A recorded drained marker is evidence for the exact attempt, not a
    # process inventory or authority to release/cancel.
    return report

@contextmanager
def lock_existing(state,native):
    # Existing permanent lock only. Never invoke installation_lock(), which
    # would create the lock if missing. No writes, unlink or lock reset.
    import msvcrt
    p=plain(state/"companion.lock");native.verify_private(p)
    need(p.is_file() and p.stat().st_size==1,"LOCK_IDENTITY")
    with p.open("r+b") as f:
        need(os.fstat(f.fileno()).st_size==1,"LOCK_IDENTITY")
        msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        try:yield
        finally:
            f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)


# Terminal authority comes from Efrain's independently checked sealed backup.
# These tags correlate, not authenticate a remote server or replace FER consent.
AUTHORITY="after-recovery04-operator-v1"
APPROVAL="FER_APPROVED_H43_LOCAL_RELEASE04"
def verify_terminal(proof,key,evidence):
    need(fields(proof,("schema","authority","state","device_revoked","grants","ref","full","envelope"))
         and type(proof["schema"]) is int and proof["schema"]==1 and proof["authority"]==AUTHORITY
         and proof["state"]=="cancelled" and proof["device_revoked"] is True
         and type(proof["grants"]) is int and proof["grants"]==0
         and all(hex64(proof[k]) for k in ("ref","full","envelope")),"TERMINAL_PROOF")
    expected=compare_token(evidence,key)
    matches=[hmac.compare_digest(proof[k],expected[k] or "") for k in ("ref","full","envelope")]
    need(all(matches),"TERMINAL_CORRELATION")

def release04(root,ro,proof,key,life,*,approval):
    """Caller owns the existing installation lock. Never constructs State."""
    from types import SimpleNamespace
    need(approval==APPROVAL,"RELEASE_APPROVAL")
    evidence={}
    result=inspect(root,None,None,ro,evidence)
    need(result.get("phase")=="WORKER_LOG_PRESENT" and result.get("released")=="NONE"
         and result.get("reservation") is True and result.get("attempt_journal") is True
         and result.get("started") is True and result.get("supervisor_drained_marker") is True
         and result.get("verified") is False and result.get("receipt") is False
         and result.get("master") is False and result.get("manifest") is False
         and result.get("intermediate_master") is False and result.get("legacy_delivery") is False
         and result.get("derived_count")==result.get("export_entries")==result.get("export_attempt_entries")==result.get("work_entries")==0,
         "LOCAL_TERMINAL_FENCE")
    verify_terminal(proof,key,evidence)
    scope=ro.record(root/"wan-profiles"/"h43-physical-04"/"g00000001"/"active.json")["scope"]
    assoc=ro.directory(root/"state"/digest(scope))
    attempt=evidence["ref"]["attempt_id"]
    run=ro.directory(assoc/"mix-attempts"/attempt)
    need(not ro.exists(run/"workspace.json") and not ro.exists(run/"layout.json")
         and not os.path.lexists(root/"state"/"w"/attempt),"LEGACY_LAYOUT")
    # No partial journal/release, unknown worker tree or other attempt may
    # masquerade as an exact terminal legacy attempt.
    names=ro.names(run)
    need({"attempt.json","started.json","stopped.json","worker-config.json","worker.log","inputs","worker"}<=names
         and names<={"attempt.json","started.json","stopped.json","worker-config.json","worker.log","inputs","worker","home","tmp"},"LEGACY_JOURNAL")
    rec=ro.record(run/"attempt.json")
    reservations=ro.directory(assoc/"reservations")
    res=ro.record(reservations/(attempt+".json"))
    need(res["ref"]==rec["ref"] and ro.names(reservations)=={attempt+".json"},"RESERVATION_EXACT")
    need(ro.record(run/"stopped.json")=={"reason":"supervisor-drained"},"DRAINED")
    # The drained worker can have created an empty mix directory before DSP.
    # Never clean it up or admit any child, even an empty subdirectory.
    worker=ro.directory(run/"worker")
    need(not any(ro.exists(worker/name) for name in ("delivery.mp3","master.wav","master-manifest.json")),"MASTER_ABSENT")
    mix=worker/"mix"
    if ro.exists(mix):
        ro.directory(mix)
        # Reuse the sealed native directory identity and ACL checks under the
        # existing installation lock; no following links or creating entries.
        if ro.native:
            directory=ro.native.Directory(mix)
            try:
                directory.check()
                need(not ro.names(mix),"MASTER_ABSENT")
                directory.check()
            finally:directory.close()
        else:
            need(not ro.names(mix),"MASTER_ABSENT")
    state=SimpleNamespace(reservations=life.private(reservations))
    life.release(state,rec,"stopped")
    need(ro.record(reservations/(attempt+".released"))=={"reason":"stopped"},"RELEASE_READBACK")

def private_input(prompt):
    # getpass on Windows uses the console, not stdin or the argument vector.
    # Refuse redirected/noninteractive operation before asking.
    import getpass,warnings
    need(sys.stdin.isatty() and sys.stderr.isatty(),"PRIVATE_CONSOLE")
    with warnings.catch_warnings():
        warnings.simplefilter("error",getpass.GetPassWarning)
        return getpass.getpass(prompt)

def verify_inventory(slot,record,native=None):
    rows=record["files"];seen=set()
    for parent,dirs,files in os.walk(slot,followlinks=False):
        for name in dirs+files:
            path=plain(Path(parent)/name);rel=path.relative_to(slot).as_posix()
            if rel=="installed.json":continue
            need(rel in rows and rel not in seen,"SEALED_INVENTORY")
            seen.add(rel);row=rows[rel]
            if native:native.verify_private(path)
            if path.is_dir():need(row=={"directory":True},"SEALED_DIRECTORY")
            else:need(path.is_file() and row=={"bytes":path.stat().st_size,"sha256":sha(path)},"SEALED_BYTES")
    need(seen==set(rows),"SEALED_INVENTORY")

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--approval",required=True)
    a=parser.parse_args()
    need(a.approval==APPROVAL,"RELEASE_APPROVAL")
    need(sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode and sys.version_info[:3]==(3,12,10),"PRIVATE_INTERPRETER")
    import ctypes
    need(not ctypes.windll.shell32.IsUserAnAdmin(),"ORDINARY_USER")
    exe=plain(Path(sys.executable).resolve());slot=exe.parents[2]
    need(slot.name==SLOT and exe==slot/"venv/Scripts/python.exe" and slot.parent.name=="slots","SLOT")
    root=slot.parent.parent
    need(root.name=="MontaraV2Lab" and Path(sys.prefix).resolve()==slot/"venv" and
         Path(sys._base_executable).resolve()==root/"runtime/python.exe" and sha(plain(root/"runtime/python.exe"))==BASE_PY,"INSTALLATION")
    seal=plain(slot/"installed.json");need(sha(seal)==SEAL,"SEAL")
    record=json.loads(seal.read_bytes(),object_pairs_hook=pairs)
    # Verify executable and entire sealed code inventory before importing any
    # lifecycle dependency. No invocation of slot_runtime/AV preflight.
    need(record["format"]==5 and record["manifest_sha256"]==SLOT,"SEAL_FORMAT")
    verify_inventory(slot,record)
    sys.path[:0]=[str(slot/"app/companion_h3_2"),str(slot/"app/companion_h3_3")]
    import native_fs
    need(Path(native_fs.__file__).resolve()==slot/"app/companion_h3_2/native_fs.py","MODULE_ORIGIN")
    verify_inventory(slot,record,native_fs)
    import lifecycle
    need(Path(lifecycle.__file__).resolve()==slot/"app/companion_h3_3/lifecycle.py","MODULE_ORIGIN")
    ro=ReadOnly(native_fs)
    ro.directory(root);ro.directory(root/"state");ro.directory(slot)
    # Never echo the key/proof; never put them in argv, stdout or a file.
    raw=private_input("Clave temporal privada hex64: ")
    need(hex64(raw),"COMPARE_KEY");key=bytes.fromhex(raw)
    proof_raw=private_input("JSON prueba terminal privada (sin prefijo): ")
    need(0<len(proof_raw)<=4096,"PROOF_LIMIT")
    proof=json.loads(proof_raw,object_pairs_hook=pairs)
    with lock_existing(root/"state",native_fs):
        release04(root,ro,proof,key,lifecycle,approval=a.approval)
    print("H43_LOCAL_RELEASE04=PASS TERMINAL_MATCH_3_OF_3=1 RELEASE_STOPPED=1 HISTORY_PRESERVED NO_WAN NO_REPLAY",flush=True)

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        print("H43_LOCAL_RELEASE04=STOP "+(str(exc) if isinstance(exc,Stop) else type(exc).__name__)+" PRESERVE NO_RETRY",flush=True)
        raise SystemExit(1) from None
