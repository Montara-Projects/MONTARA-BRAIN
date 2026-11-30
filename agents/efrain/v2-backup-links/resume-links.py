"""Continuation from the specific preserved drained_state failure. No bootstrap.
Root operator only, exact old stage and private control record must match.
External admission must remain inert until Alfred accepts the post-cutover gate."""
import importlib.util
import json
import os
import grp
import pwd
import stat
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib

BASE=Path("/opt/montara-pilot")
OLD=BASE/"releases/c7e11118d2d1"
NEW=BASE/"releases/66dd2e627d47"
CURRENT=BASE/"current"
BANK=BASE/"fixture-bank-v1"
CFG=Path("/etc/montara-pilot/core.toml")
GITCFG=Path("/etc/montara-pilot/gitconfig")
HELPER=Path("/usr/local/sbin/montara-v2-ops-root")
CONTROL=Path("/var/lib/montara-v2-ops/release-a2cb21c")
ENV={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C","HOME":"/root"}

def require(ok,code):
    if not ok: raise RuntimeError(code)

def import_file(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    obj=importlib.util.module_from_spec(spec); spec.loader.exec_module(obj)
    return obj

def new_config(raw):
    before=tomllib.loads(raw)
    d=tomllib.loads(raw)
    p=d["pilot"]
    require(len(p["allowed_subjects"])==4 and len(set(p["allowed_subjects"]))==4,"ADMISSION_DRIFT")
    require(p["renderer_root"]==str(OLD/"renderer-src") and p["engine_root"]==str(OLD/"engine-src") and "fixture_bank_root" not in p,"PILOT_PATH_DRIFT")
    p.update(renderer_root=str(NEW/"renderer-src"),engine_root=str(NEW/"engine-src"),fixture_bank_root=str(BANK))
    out="\n".join("["+k+"]\n"+"\n".join(n+" = "+json.dumps(v,ensure_ascii=True) for n,v in a.items())+"\n" for k,a in d.items())
    require(tomllib.loads(out)==d,"CONFIG_SERIALIZATION")
    restored=tomllib.loads(out)
    restored["pilot"].pop("fixture_bank_root")
    restored["pilot"]["renderer_root"]=str(OLD/"renderer-src")
    restored["pilot"]["engine_root"]=str(OLD/"engine-src")
    require(restored==before,"UNRELATED_CONFIG_CHANGE")
    return out.encode()

def atomic_bytes(path,data,uid,gid,mode):
    fd,tmp=tempfile.mkstemp(prefix=".montara-release-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(data); f.flush(); os.fchown(f.fileno(),uid,gid); os.fchmod(f.fileno(),mode); os.fsync(f.fileno())
        os.replace(tmp,path)
        sync_dir(path.parent)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def sync_dir(path):
    fd=os.open(path,os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)

def control_metadata(path):
    s=path.stat()
    return s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode)

def atomic_copy(src,dst):
    # Preserve original numeric ownership and mode, not the copying process's.
    metadata=control_metadata(src)
    data=src.read_bytes()
    atomic_bytes(dst,data,*metadata)
    require(dst.read_bytes()==data and control_metadata(dst)==metadata,
            "CONTROL_COPY_METADATA_OR_BYTES_DRIFT")

def point(slot):
    require(slot in (OLD,NEW),"INVALID_SLOT")
    link=BASE/".current-release-a2cb21c"
    require(not link.exists() and not link.is_symlink(),"STALE_POINTER_STAGE")
    link.symlink_to(slot)
    os.replace(link,CURRENT)
    sync_dir(BASE)

def snapshot(slot,config,stage):
    py=slot/"pilot-runtime/venv/bin/python"
    base=["/usr/sbin/runuser","-u","montara-pilot","--","/usr/bin/env","-i",
          "PATH=/usr/bin:/bin","HOME=/var/lib/montara-pilot/runtime-home","LC_ALL=C.UTF-8"]
    def run(args):
        return subprocess.run(base+args,cwd="/",env=ENV,stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
    for p,mode,label in ((py,"-x","PYTHON_ACCESS"),(DIAGNOSTIC,"-r","DIAGNOSTIC_ACCESS"),(config,"-r","CONFIG_ACCESS")):
        require(run(["/usr/bin/test",mode,str(p)]).returncode==0,"STATE_GATE_FAIL="+label)
    try:
        r=run([str(py),"-I","-B",str(DIAGNOSTIC),str(config)])
    except (OSError,subprocess.TimeoutExpired):
        raise RuntimeError("STATE_GATE_FAIL=PROCESS_UNAVAILABLE") from None
    if r.returncode!=0:
        codes={"IMPORT_CORE","CONFIG_READ","ADMISSION_PROFILE","DB_READ_ONLY","DB_SCHEMA","QUEUE_CHECK",
               "QUEUE_NOT_DRAINED","DB_INTEGRITY","DB_FOREIGN_KEYS","RECEIPT_INDEX","DB_DIGEST","CORE_REOPEN",
               "FIXTURE_BANK","RECEIPT_OPEN","RECEIPT_BYTES","RECEIPT_DIGEST"}
        lines=r.stderr.decode(errors="replace").splitlines()
        found=[x for x in codes if "STATE_GATE_FAIL="+x in lines]
        raise RuntimeError("STATE_GATE_FAIL="+(found[0] if len(found)==1 else "PROCESS_OR_IMPORT_ERROR"))
    x=json.loads(r.stdout)
    require(set(x)=={"digest","committed_receipts"} and len(x["digest"])==64,"STATE_GATE_RESULT")
    return x

def closed(old,oldmod):
    old.preflight()
    require(oldmod.safe_worker(old.get(oldmod.WORKER)),"WORKER_REVIEW_REQUIRED")
    for u in (oldmod.INGRESS,oldmod.HTTP,oldmod.WORKER):
        old.check_quiet(u)
        require(old.get(u)["ActiveState"]=="inactive","NOT_CLOSED_LOCAL")
    old.listeners(False)
    old.no_processes()

def build_and_seal(stage):
    # No other pilot UID process: caller holds the fence and has closed admission.
    require(not NEW.exists() and not NEW.is_symlink(),"NEXT_SLOT_ALREADY_EXISTS")
    uid=pwd.getpwnam("montara-pilot").pw_uid
    gid=grp.getgrnam("montara-pilot").gr_gid
    NEW.mkdir(mode=0o700)
    os.chown(NEW,uid,gid)
    argv=["/usr/sbin/runuser","-u","montara-pilot","--","/usr/bin/env","-i",
          "PATH=/usr/bin:/bin","HOME="+str(NEW),"LC_ALL=C.UTF-8","/usr/bin/python3","-I","-B",
          str(stage/"install-offline.py"),str(stage/"prepared"),str(stage/"wheels"),str(stage/"debs"),str(NEW),
          "ed75583d2705a6768f374d4e933d9f48b00356e77259918582197a8fa6d85c33"]
    # Suppress raw paths/errors; installer is exact and tested in scratch.
    r=subprocess.run(argv,cwd="/",env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=600)
    require(r.returncode==0,"OFFLINE_SLOT_INSTALL_REFUSED")
    installer=import_file("offline",stage/"install-offline.py")
    marker=NEW/installer.MARKER
    manifest=json.loads(marker.read_text())
    require(manifest["inventory"]==installer.inventory(NEW),"BEFORE_SEAL_DRIFT")
    # Do not dereference symlinks during seal. Keep only owner write, group read/execute.
    for p in (NEW,*NEW.rglob("*")):
        info=p.lstat()
        os.chown(p,0,gid,follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode): p.chmod(0o750)
        elif stat.S_ISREG(info.st_mode): p.chmod(0o750 if info.st_mode&0o100 else 0o640)
        elif not stat.S_ISLNK(info.st_mode): raise RuntimeError("UNEXPECTED_SLOT_OBJECT")
    require(manifest["inventory"]==installer.inventory(NEW),"AFTER_SEAL_DRIFT")
    require(all(p.lstat().st_uid==0 and (p.is_symlink() or not p.lstat().st_mode&0o022) for p in (NEW,*NEW.rglob("*"))),"SLOT_NOT_SEALED")
    print("OFFLINE_NEW_SLOT_SEALED=PASS",flush=True)

def main(stage):
    require(os.geteuid()==0,"ROOT_OPERATOR_ONLY")
    oldmod=import_file("oldops",stage/"ops.py")
    newmod=import_file("newops",DELTA/"ops-backup-next.py")
    backupmod=import_file("backupops",DELTA/"ops-backup-old.py")
    broker=Path("/usr/local/sbin/montara-v2-ops-broker.py")
    require(oldmod.git_blob(broker)=="ad63f8e5798c42be3e0cfee2315b5f0859a8f3f9","BROKER_DRIFT")
    broker_data=broker.read_bytes(); broker_meta=control_metadata(broker)
    old=oldmod.Ops(); new=newmod.Ops()
    require(oldmod.git_blob(HELPER)==oldmod.git_blob(stage/"ops.py"),"LIVE_HELPER_DRIFT")
    require(CURRENT.is_symlink() and CURRENT.resolve()==OLD,"CURRENT_DRIFT")
    oldmod.root_dir(CONTROL,private=True)
    require({p.name for p in CONTROL.iterdir()}=={CFG.name,GITCFG.name,HELPER.name},"CONTROL_RECORD_DRIFT")
    for p in (CFG,GITCFG,HELPER):
        saved=CONTROL/p.name
        oldmod.root_file(p); oldmod.root_file(saved)
        require(p.read_bytes()==saved.read_bytes() and control_metadata(p)==control_metadata(saved),"CONTROL_RECORD_DRIFT")
    require(not NEW.exists() and not NEW.is_symlink(),"NEXT_SLOT_ALREADY_EXISTS")
    require(not any(oldmod.BACKUPS.iterdir()),"BACKUP_ALREADY_PRESENT_REVIEW")
    raw=CFG.read_text()
    oldgit=("[safe]\n    directory = "+str(OLD/"renderer-src")+"\n    directory = "+str(OLD/"engine-src")+"\n").encode()
    require(GITCFG.read_bytes()==oldgit,"GIT_CONFIG_DRIFT")
    candidate=stage/"candidate.toml"
    group=CFG.stat().st_gid
    oldmod.root_file(candidate)
    require(candidate.read_bytes()==new_config(raw) and control_metadata(candidate)==(0,group,0o640),"CANDIDATE_CONFIG_DRIFT")
    newgit=("[safe]\n    directory = "+str(NEW/"renderer-src")+"\n    directory = "+str(NEW/"engine-src")+"\n").encode()
    switched=False
    previous=None
    phase="lock"
    with oldmod.exclusive():
        try:
            phase="close"
            closed(old,oldmod)
            print("PRESERVED_CLOSURE_VERIFIED=PASS",flush=True)
            phase="drained_state"
            previous=snapshot(OLD,CFG,stage)
            print("LIVE_QUEUE_DRAINED_AND_OLD_RECEIPTS=PASS",flush=True)
            phase="backup"
            # Initial live evidence: exactly one terminal attempt's historical pair.
            uid=pwd.getpwnam("montara-pilot").pw_uid
            inventory,_=backupmod.inventory(backupmod.STATE,uid)
            links={k:v[2] for k,v in inventory.items() if v[0]=="runtime_link"}
            require(len(links)==2 and len({str(Path(k).parent) for k in links})==1
                    and {Path(k).name:v for k,v in links.items()}=={
                        "engine":str(OLD/"engine-src"),"brand":str(OLD/"renderer-src/web/brand")},
                    "BACKUP_INITIAL_LINK_PAIR_DRIFT")
            require(not any(oldmod.BACKUPS.iterdir()),"BACKUP_STORE_NOT_EMPTY")
            print("LIVE_HISTORICAL_RUNTIME_LINK_PAIR=PASS",flush=True)
            result=backupmod.Ops().perform("backup")
            require(result["backup"]=="VERIFIED_LOCAL","BACKUP_UNVERIFIED")
            require(snapshot(OLD,CFG,stage)==previous,"STATE_CHANGED_DURING_BACKUP")
            print("LIVE_BACKUP_VERIFIED=PASS",flush=True)
            phase="offline_slot"
            old.no_processes()
            build_and_seal(stage)
            old.no_processes()
            phase="candidate_reopen"
            require(snapshot(NEW,candidate,stage)==previous,"NEW_STATE_OR_RECEIPT_DRIFT")
            print("NEW_STATE_AND_PHYSICAL_BANK=PASS",flush=True)
            phase="switch"
            switched=True
            atomic_bytes(CFG,candidate.read_bytes(),0,group,0o640)
            atomic_bytes(GITCFG,newgit,0,GITCFG.stat().st_gid,GITCFG.stat().st_mode&0o777)
            atomic_bytes(broker,(DELTA/"broker-next.py").read_bytes(),*broker_meta)
            atomic_bytes(HELPER,(DELTA/"ops-backup-next.py").read_bytes(),0,0,0o755)
            point(NEW)
            require(snapshot(NEW,CFG,stage)==previous,"CUTOVER_STATE_DRIFT")
            phase="start"
            require(new.perform("start")["admission"]=="LOCAL_READY_EXTERNAL_GATE_REQUIRED","NEW_LOCAL_HEALTH")
            phase="idle"
            # External admission is still closed. Check exact queue and receipts before
            # and after ONE real supervisor cycle. Never consume a queued job here.
            require(snapshot(NEW,CFG,stage)==previous,"PRE_IDLE_STATE_DRIFT")
            result=new.perform("worker")
            require(result["supervision"] in ("EXIT_ZERO_RETAINED","EXIT_METADATA_UNAVAILABLE"),"IDLE_SUPERVISION")
            require(snapshot(NEW,CFG,stage)==previous,"POST_IDLE_STATE_DRIFT")
            print("N5_LIVE_IDLE_STATE_UNCHANGED=PASS",flush=True)
            (CONTROL/"completed").write_text("LOCAL_READY_EXTERNAL_GATE_REQUIRED\n")
            print("RELEASE_LOCAL_READY_EXTERNAL_GATE_REQUIRED=PASS",flush=True)
        except BaseException as exc:
            print("CONTINUATION_FAILED_PHASE="+phase,flush=True)
            if isinstance(exc,RuntimeError) and str(exc).startswith("STATE_GATE_FAIL="):
                print(str(exc),flush=True)
            elif phase=="backup":
                code=str(exc)
                print("BACKUP_GATE_FAIL="+(code if isinstance(exc,(backupmod.Refused,RuntimeError)) and code.isascii() and code.replace("_","").isalnum() and code.upper()==code else "PRIVATE_IO_OR_UNEXPECTED_REVIEW"),flush=True)
            try:
                # Closure does not require healthy config or current slot.
                if switched: old.perform("stop")
                else: closed(old,oldmod)
                print("FAILURE_CLOSED_LOCAL=PASS",flush=True)
                if switched:
                    # No automatic code rollback if any new write occurred. Never restore DB.
                    require(previous is not None and snapshot(NEW,candidate,stage)==previous,"NEW_WRITES_OR_STATE_UNCERTAIN")
                    atomic_copy(CONTROL/CFG.name,CFG)
                    atomic_copy(CONTROL/GITCFG.name,GITCFG)
                    atomic_copy(CONTROL/HELPER.name,HELPER)
                    atomic_bytes(broker,broker_data,*broker_meta)
                    point(OLD)
                    require(snapshot(OLD,CFG,stage)==previous,"ROLLBACK_STATE_DRIFT")
                    print("OLD_POINTER_CONFIG_HELPER_RESTORED_CLOSED=PASS",flush=True)
                else:
                    print("BASELINE_POINTER_PRESERVED_CLOSED=PASS",flush=True)
            except BaseException:
                print("RECOVERY_REVIEW_REQUIRED_EDGE_MUST_REMAIN_INERT",flush=True)
            raise RuntimeError("PROMOTION_REVIEW_REQUIRED") from None

if __name__=="__main__":
    try:
        require(len(sys.argv)==4,"ENTRY_ARGUMENTS")
        DIAGNOSTIC=Path(sys.argv[2]); DELTA=Path(sys.argv[3])
        main(Path(sys.argv[1]))
    except BaseException:
        print("RELEASE_NOT_ACCEPTED_EDGE_MUST_REMAIN_INERT",flush=True)
        sys.exit(1)
