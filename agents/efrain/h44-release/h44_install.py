"""Future private, closed server-slot install/promotion.
Source only until separate FER/JM authorization and accepted candidate digest.
No initialization, migration, CA/key changes, listener, client build or WAN.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import h44_backup as B

P=json.loads((HERE/"pins.json").read_text())
SERVER=P["server"];CLIENT=P["client"]
ROOT=Path("/opt/montara-h43")
C=Path("/etc/montara-h43")
D=Path("/var/lib/montara-h43")
PIN=C/"pins/h44-release.json"
UNIT=Path("/etc/systemd/system/montara-h43-core.service")
UNIT_PINS=C/"pins/unit-files.sha256"
PROFILE=C/"core/pilot.json"
SLOT_PARENT=ROOT/"releases"/SERVER["commit"]
SLOT=SLOT_PARENT/"server"
OLD_SLOT=ROOT/"releases"/CLIENT["core_commit"]
CORE=B.USER
FILES=(UNIT,Path("/etc/systemd/system/montara-h43-ingress.service"),
       Path("/etc/systemd/system/montara-h43-relay.service"),C/"relay/closed.conf")
LOCK=Path("/run/lock/montara-wan-web.lock")
CORE_WHEEL=CLIENT["wheel"]["file"]
PARTIAL=ROOT/"releases"/P["superseded"]["server_commit"]
PARTIAL_INPUT=ROOT/"inputs"/("h44-"+P["superseded"]["server_commit"])
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","HOME":"/nonexistent"}

def need(ok):
    if not ok:raise RuntimeError("H44 protected release review; preserve state")
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def digest(s):return type(s) is str and re.fullmatch(r"[a-f0-9]{64}",s) is not None
def enc(x):return json.dumps(x,sort_keys=True,separators=(",",":")).encode()+b"\n"
def run(*a,timeout=15,**kw):
    return subprocess.run(a,env=ENV,timeout=timeout,check=True,**kw)
def atomic(path,data,uid=0,gid=0,mode=0o600):
    tmp=path.with_name("."+path.name+".h44-new")
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:
        os.fchown(f.fileno(),uid,gid);os.fchmod(f.fileno(),mode)
        f.write(data);f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
    fsync_dir(path.parent)
def fsync_dir(path):
    fd=os.open(path,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def newfile(path,data,mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:
        os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
    fsync_dir(path.parent)
def root_file(path,mode=None):
    s=path.lstat()
    need(path.resolve()==path and stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and
         s.st_mode&0o022==0 and 0<s.st_size<=64*1024**2)
    if mode is not None:need(stat.S_IMODE(s.st_mode)==mode)
    return s
def root_private(path):
    B.check(path,0,0o700,True)
def validate_units():
    root_file(UNIT_PINS,0o600)
    found={}
    for line in UNIT_PINS.read_text().splitlines():
        bits=line.split("  ",1);need(len(bits)==2 and digest(bits[0]))
        path=Path(bits[1]);need(path in FILES and path not in found)
        root_file(path);need(sha(path)==bits[0]);found[path]=bits[0]
    need(set(found)==set(FILES))
    return found
def h2_guard():
    need(Path("/opt/montara-pilot/current").resolve()==Path("/opt/montara-pilot/releases/66dd2e627d47"))
    for name in ("acl","http","ingress"):
        run("systemctl","is-active","--quiet","montara-pilot-"+name+".service")
def closed_guard():
    B.closed_units();h2_guard()
    need(not os.path.lexists("/run/montara-h44-admission"))
    need(not os.path.lexists("/run/systemd/system/montara-h43-relay.service.d"))
    for u in B.UNITS:
        p=run("systemctl","show",u,"-p","UnitFileState","-p","DropInPaths","-p","NeedDaemonReload",
              "-p","FragmentPath",stdout=subprocess.PIPE,text=True).stdout
        need(set(p.splitlines())=={"UnitFileState=static","DropInPaths=","NeedDaemonReload=no",
                                   "FragmentPath=/etc/systemd/system/"+u})
    validate_units()

def inventory(path,*,installed=False,progress=False):
    """Exact root-sealed slot inventory. Never follow directory symlinks.
    Links must resolve inside the slot or the existing private interpreter.
    """
    rows={};core=pwd.getpwnam(CORE)
    for i,p in enumerate(sorted(path.rglob("*")),1):
        if progress and i%100==0:print("H44_SLOT_INVENTORY_PROGRESS entries="+str(i),flush=True)
        rel=p.relative_to(path).as_posix()
        if installed and rel=="installed-h44.json":continue
        s=p.lstat()
        if installed:
            need(s.st_uid==0 and s.st_gid==core.pw_gid and (stat.S_ISLNK(s.st_mode) or s.st_mode&0o022==0))
        if stat.S_ISLNK(s.st_mode):
            q=p.resolve(strict=True)
            need(q.is_relative_to(path) or q.is_relative_to(Path("/opt/montara-wan/python")))
            rows[rel]={"link":os.readlink(p)}
        elif stat.S_ISDIR(s.st_mode):rows[rel]={"directory":True,"mode":stat.S_IMODE(s.st_mode)}
        else:
            need(stat.S_ISREG(s.st_mode) and s.st_nlink==1)
            rows[rel]={"size":s.st_size,"sha256":sha(p),"mode":stat.S_IMODE(s.st_mode)}
    return rows

def file_inventory(path):
    s=path.lstat();need(path.resolve()==path and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_mode&0o022==0)
    result={}
    for p in sorted(path.rglob("*")):
        s=p.lstat()
        need(not stat.S_ISLNK(s.st_mode) and s.st_uid==0 and s.st_mode&0o022==0)
        if p.is_dir():continue
        root_file(p)
        result[p.relative_to(path).as_posix()]={"size":s.st_size,"sha256":sha(p)}
    return result

def verify_candidate(candidate,expected):
    """Private, root-copied candidate. External digest is mandatory.
    No trust in an adjacent self-generated hash or in a wheel version alone.
    """
    need(P["status"]=="SOURCE_RECIPE_RENEWAL_PINNED" and SERVER["commit"]!=P["superseded"]["server_commit"])
    root_private(candidate);root_file(candidate/"candidate.json",0o600)
    need(digest(expected) and sha(candidate/"candidate.json")==expected)
    m=json.loads((candidate/"candidate.json").read_bytes())
    need(re.fullmatch(r"[a-f0-9]{40}",m["recipe_commit"]) is not None and re.fullmatch(r"[a-f0-9]{40}",m["recipe_tree"]) is not None)
    need(m["format"]==1 and m["role"]=="server-private-beta-v1" and m["activation"]=="NOT_AUTHORIZED" and
         m["server_commit"]==SERVER["commit"] and m["server_tree"]==SERVER["tree"] and
         m["source_date_epoch"]==SERVER["epoch"] and m["client_recipe"]==CLIENT["recipe_commit"] and
         m["client_core"]==CLIENT["core_commit"] and m["supervisor_commit"]==P["supervisor"]["commit"])
    need(digest(m["manifest_sha256"]) and digest(m["wheel_sha256"]) and m["wheel_sha256"]!=CLIENT["wheel"]["sha256"])
    bundle=candidate/"bundle";ops=candidate/"ops"
    need(file_inventory(ops)==m["ops"])
    # The operation code executing now must be the same accepted bytes.
    need(file_inventory(HERE)==m["ops"])
    root_file(candidate/"install.sh")
    raw=(candidate/"install.sh").read_bytes()
    need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==
         P["installer"]["blob"] and len(raw)==P["installer"]["size"])
    need(sha(candidate/"install.sh")==m["install_sha256"])
    root_file(bundle/"manifest.json");need(sha(bundle/"manifest.json")==m["manifest_sha256"])
    bm=json.loads((bundle/"manifest.json").read_bytes())
    need(bm["core_commit"]==SERVER["commit"] and bm["core_tree"]==SERVER["tree"] and bm["python"]==P["python"])
    actual=file_inventory(bundle);actual.pop("manifest.json")
    need(actual==bm["files"] and len(actual)==15)
    need(actual["wheels/"+CORE_WHEEL]=={"size":m["wheel_size"],"sha256":m["wheel_sha256"]})
    for path,row in SERVER["files"].items():
        if path.startswith("experiments/"):
            raw=(bundle/path).read_bytes()
            need(len(raw)==row["size"] and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["blob"])
    return m

def input_ancestors(inp):
    """Check custody of existing ancestors, without altering any of them."""
    need(inp.is_absolute())
    for p in inp.parents:
        s=p.lstat()
        need(p.resolve(strict=True)==p and stat.S_ISDIR(s.st_mode) and
             s.st_uid==0 and s.st_mode&0o022==0)

def stage_input(candidate,inp,core,manifest):
    # Private candidate untouched. Only the newly created input tree is
    # exposed read-only to the dedicated installer group, after exact copy.
    input_ancestors(inp)
    need(not os.path.lexists(inp))
    inp.mkdir(mode=0o750)  # umask 077 initially keeps this private (0700).
    for name in ("bundle","install.sh"):
        src=candidate/name;dst=inp/name
        if src.is_dir():shutil.copytree(src,dst)
        else:shutil.copyfile(src,dst)
    for p in inp.rglob("*"):
        need(not p.is_symlink() and (p.is_dir() or p.is_file()))
        os.chown(p,0,core.pw_gid);os.chmod(p,0o750 if p.is_dir() else 0o440)
    # rglob does not include inp itself. Chown alone cannot undo umask.
    fd=os.open(inp,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        need(stat.S_ISDIR(before.st_mode) and before.st_uid==0 and inp.resolve(strict=True)==inp)
        # Reject extended/default ACL on the new root rather than inheriting
        # access for an unrelated named user or relying on implicit ACLs.
        need(not {"system.posix_acl_access","system.posix_acl_default"}&set(os.listxattr(fd)))
        os.fchown(fd,0,core.pw_gid)
        os.fchmod(fd,0o750)
        after=os.fstat(fd);named=inp.lstat()
        need((before.st_dev,before.st_ino)==(after.st_dev,after.st_ino)==(named.st_dev,named.st_ino)
             and stat.S_ISDIR(named.st_mode) and named.st_uid==0 and named.st_gid==core.pw_gid
             and stat.S_IMODE(named.st_mode)==0o750)
        os.fsync(fd)
    finally:os.close(fd)
    fsync_dir(inp.parent)
    input_ancestors(inp)
    need(file_inventory(inp/"bundle")==file_inventory(candidate/"bundle") and
         sha(inp/"install.sh")==manifest["install_sha256"])

# Same sandbox prefix for the read-only access gate and actual installation.
# No production property is relaxed for the probe.
def install_sandbox(slot_parent):
    return ["systemd-run","--quiet","--wait","--collect","--pipe",
         "-p","User="+CORE,"-p","Group="+CORE,"-p","UMask=0077",
         "-p","NoNewPrivileges=yes","-p","CapabilityBoundingSet=","-p","AmbientCapabilities=",
         "-p","ProtectSystem=strict","-p","ProtectHome=yes","-p","PrivateTmp=yes","-p","PrivateDevices=yes",
         "-p","PrivateNetwork=yes","-p","RestrictSUIDSGID=yes","-p","RuntimeMaxSec=180s",
         "-p","MemoryMax=768M","-p","TasksMax=64",
         "-p","InaccessiblePaths=/opt/montara-pilot /etc/montara-pilot /var/lib/montara-pilot /var/lib/montara-v2-backups /etc/montara-wan /var/lib/montara-wan /var/lib/montara-wan-backups /opt/montara-wan/releases /opt/montara-wan/inputs /opt/montara-wan/stage /etc/montara-h43 /var/lib/montara-h43 /var/lib/montara-h43-backups",
         "-p","ReadWritePaths="+str(slot_parent),"/usr/bin/env","-i","PATH=/usr/bin:/bin",
         "HOME=/nonexistent","LC_ALL=C.UTF-8","PYTHONDONTWRITEBYTECODE=1","PIP_CONFIG_FILE=/dev/null","PIP_NO_INDEX=1"]

INPUT_PROBE=r"""
import errno,os,stat,sys
from pathlib import Path
p=Path(sys.argv[1]);uid,gid=map(int,sys.argv[2:])
assert os.getresuid()==(uid,uid,uid) and os.getresgid()==(gid,gid,gid) and uid>0
status=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
assert status["NoNewPrivs"].strip()=="1"
assert all(int(status[k].strip(),16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
assert all(os.access(q,os.X_OK,effective_ids=True) for q in p.parents)
s=p.lstat()
assert p.resolve(strict=True)==p and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_gid==gid and stat.S_IMODE(s.st_mode)==0o750
for q in (p,p/"bundle"):
    assert os.access(q,os.R_OK|os.X_OK,effective_ids=True) and not os.access(q,os.W_OK,effective_ids=True)
for q in (p/"install.sh",p/"bundle/manifest.json"):
    fd=os.open(q,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_gid==gid and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o440
        assert f.read(1)
    # Opening for write must fail; no truncation or write even if misconfigured.
    try:fd=os.open(q,os.O_WRONLY|os.O_NOFOLLOW)
    except OSError as e:assert e.errno in (errno.EACCES,errno.EPERM,errno.EROFS)
    else:
        os.close(fd);raise RuntimeError("input unexpectedly writable")
print("H44_INSTALL_INPUT_ACCESS=PASS UID_GID NNP_CAP0 ANCESTORS SCRIPT_MANIFEST_READ_ONLY",flush=True)
"""

def probe_input(prefix,inp,core,log):
    input_ancestors(inp)
    # The probe uses the very same User/Group and sandbox properties as the
    # installer. It reads only fixed inputs, never executes the installer.
    run(*prefix,"/usr/bin/python3","-I","-B","-c",INPUT_PROBE,str(inp),
        str(core.pw_uid),str(core.pw_gid),timeout=30,stdout=log,stderr=log)

def install(candidate,expected):
    """Install only into a new final-path subdirectory. Existing releases
    remain root-owned/read-only; never temporarily grant write to their parent.
    """
    closed_guard()
    m=verify_candidate(candidate,expected)
    need(SLOT_PARENT!=PARTIAL and not os.path.lexists(SLOT_PARENT) and not os.path.lexists(PIN))
    # The interrupted prior candidate is evidence, never a donor or fallback.
    need(PARTIAL.resolve()==PARTIAL and PARTIAL.is_dir() and not os.path.lexists(PARTIAL/"server/installed-h44.json"))
    need(PARTIAL_INPUT.resolve()==PARTIAL_INPUT and PARTIAL_INPUT.is_dir())
    def evidence():return tuple((p.stat().st_dev,p.stat().st_ino,p.stat().st_mtime_ns) for p in (PARTIAL,PARTIAL/"server",PARTIAL_INPUT))
    partial=evidence()
    need(shutil.disk_usage(ROOT).free>=20736*1024**2)
    core=pwd.getpwnam(CORE)
    parent=ROOT/"releases";s=parent.lstat()
    need(parent.resolve()==parent and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o750 and s.st_gid==core.pw_gid)
    interpreters=list(Path("/opt/montara-wan/python").glob("*/bin/python3.12"))
    need(len(interpreters)==1 and interpreters[0].is_file() and interpreters[0].stat().st_uid==0)
    py=interpreters[0]
    # New input directory only; the candidate's root-private custody is unchanged.
    inp=ROOT/"inputs"/("h44-"+SERVER["commit"])
    need(inp!=PARTIAL_INPUT)
    stage_input(candidate,inp,core,m)
    print("H44_NEW_SLOT_INPUT=PASS PRIOR_PARTIAL_PRESERVED",flush=True)
    # Final path from outset. Core can write only this fresh parent, not releases/.
    SLOT_PARENT.mkdir(mode=0o700);os.chown(SLOT_PARENT,core.pw_uid,core.pw_gid)
    prefix=install_sandbox(SLOT_PARENT)
    cmd=[*prefix,
         "/bin/bash",str(inp/"install.sh"),str(inp/"bundle"),m["manifest_sha256"],
         SERVER["commit"],SERVER["tree"],str(py),str(SLOT)]
    # No root shell, config/CA/DB access or client install.
    log=candidate/"install-private.log"
    with log.open("xb") as f:
        probe_input(prefix,inp,core,f)
        print("H44_INSTALL_INPUT_ACCESS=PASS",flush=True)
        # Private installer output stays private, but the operator sees progress.
        import threading
        stop=threading.Event()
        def heartbeat():
            start=time.monotonic()
            while not stop.wait(5):print("H44_NEW_SLOT_INSTALL_PROGRESS elapsed_s="+str(int(time.monotonic()-start)),flush=True)
        thread=threading.Thread(target=heartbeat,daemon=True);thread.start()
        try:run(*cmd,timeout=200,stdout=f,stderr=f)
        finally:stop.set();thread.join()
    lines=log.read_bytes().splitlines()
    need(lines.count(b"H44_NEW_SLOT_CACHE_FREE=PASS EXACT_WHEEL_PAYLOAD RECORD_NO_CACHE")==1 and lines.count(b"CORE_SLOT_INSTALLED_NO_STATE=PASS")==1)
    need(not any(p.name=="__pycache__" or p.suffix==".pyc" for p in SLOT.rglob("*")) and evidence()==partial)
    print("H44_NEW_SLOT_CACHE_FREE=PASS PRIOR_PARTIAL_UNCHANGED",flush=True)
    B.closed_units()
    need(set(p.name for p in SLOT_PARENT.iterdir())=={"server"})
    inventory(SLOT,progress=True)
    for p in [*SLOT.rglob("*"),SLOT,SLOT_PARENT]:
        s=p.lstat();os.chown(p,0,core.pw_gid,follow_symlinks=False)
        if not stat.S_ISLNK(s.st_mode):
            os.chmod(p,0o750 if p.is_dir() or s.st_mode&0o111 else 0o640)
    # Inventory is measured after sealing. It includes executable paths and links.
    inv=enc({"format":1,"manifest_sha256":m["manifest_sha256"],"files":inventory(SLOT,installed=True,progress=True)})
    newfile(SLOT/"installed-h44.json",inv,0o600)
    os.chown(SLOT/"installed-h44.json",0,core.pw_gid)
    os.chmod(SLOT/"installed-h44.json",0o640)
    seal=sha(SLOT/"installed-h44.json")
    record={"format":1,"server_commit":SERVER["commit"],"server_tree":SERVER["tree"],
            "candidate_sha256":expected,"manifest_sha256":m["manifest_sha256"],
            "wheel_sha256":m["wheel_sha256"],"slot_seal_sha256":seal,
            "ops":m["ops"]}
    newfile(PIN,enc(record))
    verify_slot();need(evidence()==partial)
    print("H44_SERVER_SLOT_SEALED=PASS CLOSED NO_STATE NO_CLIENT_BUILD",flush=True)

def verify_slot():
    m=B.read_json(PIN)
    need(m["format"]==1 and m["server_commit"]==SERVER["commit"] and m["server_tree"]==SERVER["tree"])
    need(digest(m["candidate_sha256"]) and digest(m["manifest_sha256"]) and digest(m["slot_seal_sha256"]) and
         m["wheel_sha256"]!=CLIENT["wheel"]["sha256"])
    need(file_inventory(HERE)==m["ops"])
    core=pwd.getpwnam(CORE)
    for p in (SLOT_PARENT,SLOT):
        s=p.lstat();need(p.resolve()==p and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_gid==core.pw_gid and stat.S_IMODE(s.st_mode)==0o750)
    root_file(SLOT/"manifest.json");need(sha(SLOT/"manifest.json")==m["manifest_sha256"])
    root_file(SLOT/"installed-h44.json",0o640)
    need(sha(SLOT/"installed-h44.json")==m["slot_seal_sha256"])
    need(not any(p.name=="__pycache__" or p.suffix==".pyc" for p in SLOT.rglob("*")))
    saved=json.loads((SLOT/"installed-h44.json").read_bytes())
    need(saved=={"format":1,"manifest_sha256":m["manifest_sha256"],"files":inventory(SLOT,installed=True,progress=True)})
    return m

def exec_start(slot):
    return "ExecStart="+str(slot/"venv/bin/python")+" -I -B "+str(slot/"experiments/remote_h39_pilot/core_start_h43.py")+" --config /etc/montara-h43/core/core.toml --profile /etc/montara-h43/core/pilot.json serve"

def promotion_delta(old_profile,old_unit,subjects):
    """Pure source delta. Exact old profile, no downgrade, no new DB/CA."""
    need(type(subjects) is list and len(subjects)==2 and len(set(subjects))==2 and
         all(type(x) is str and re.fullmatch(r"[\x21-\x7e]{1,255}",x) for x in subjects))
    need(set(old_profile)=={"environment","allowed_subjects","authority_dir","ca_sha256","client_ca","server_cert","server_key","service_name","service_port","remote_port","db_identity","close_at"})
    need(old_profile["close_at"]==0 and old_profile["environment"]=="h43-physical" and
         old_profile["db_identity"] is not None and "admission" not in old_profile and
         "authority_mode" not in old_profile and len(old_profile["allowed_subjects"])==1 and
         old_profile["allowed_subjects"][0] in subjects)
    need(old_unit.count(exec_start(OLD_SLOT)+"\n")==1)
    result={**old_profile,"authority_mode":"private-beta-v1","allowed_subjects":subjects}
    unit=old_unit.replace(exec_start(OLD_SLOT)+"\n",exec_start(SLOT)+"\n",1)
    return result,unit

def promote(plan):
    """Single closed transition after separate authorization. A journal
    makes any partial transition a STOP, not a reason to run the old Core.
    """
    # Old standalone promotion would activate the obsolete trust epoch.
    # Integrated transition is a separate, explicitly authorized operation.
    need(False)
    closed_guard();release=verify_slot()
    need(type(plan) is dict and set(plan)=={"schema","candidate_sha256","prior","subjects","profile_sha256","unit_pins_sha256"} and
         plan["schema"]==1 and plan["candidate_sha256"]==release["candidate_sha256"])
    u=pwd.getpwnam(CORE)
    B.check(PROFILE,u.pw_uid,0o600);need(sha(PROFILE)==plan["profile_sha256"])
    need(sha(UNIT_PINS)==plan["unit_pins_sha256"])
    old=json.loads(PROFILE.read_bytes())
    dbpin=B.read_json(C/"pins/authority-db.json")
    need(old["db_identity"]==dbpin["db_identity"] and old["ca_sha256"]==dbpin["client_ca_sha256"])
    db=D/"db/core.sqlite";s=B.check(db,u.pw_uid,0o600)
    need([s.st_dev,s.st_ino]==old["db_identity"])
    prior=B.prior(plan["prior"],old["ca_sha256"],old["db_identity"])
    with B.database(db) as c:
        B.healthy(c);need(B.logical(c)==prior)
        identities=c.execute("SELECT issuer,subject,account_id FROM oidc_identities").fetchall()
        need(len(identities)==1 and identities[0][:2]==("https://accounts.google.com",old["allowed_subjects"][0]))
    result,unit=promotion_delta(old,UNIT.read_text(),plan["subjects"])
    # No mutation of DB/CA/identity, only closed profile and the unit's ExecStart.
    journal=C/"pins/h44-promotion"
    need(not os.path.lexists(journal))
    journal.mkdir(mode=0o700)
    newfile(journal/"prior-profile.json",PROFILE.read_bytes())
    newfile(journal/"prior-unit",UNIT.read_bytes())
    newfile(journal/"prior-unit-pins",UNIT_PINS.read_bytes())
    newfile(journal/"intent.json",enc({"schema":1,"candidate_sha256":release["candidate_sha256"],
        "new_profile_sha256":hashlib.sha256(enc(result)).hexdigest(),
        "new_unit_sha256":hashlib.sha256(unit.encode()).hexdigest()}))
    atomic(PROFILE,enc(result),u.pw_uid,u.pw_gid)
    atomic(UNIT,unit.encode(),0,0,0o644)
    atomic(UNIT_PINS,"".join(sha(p)+"  "+str(p)+"\n" for p in FILES).encode())
    run("systemctl","daemon-reload",timeout=30)
    closed_guard()
    need(json.loads(PROFILE.read_bytes())==result and exec_start(SLOT) in UNIT.read_text().splitlines())
    with B.database(db) as c:need(B.logical(c)==prior)
    newfile(journal/"complete",b"PASS\n")
    print("H44_CLOSED_B_PROMOTION=PASS NO_DB_MUTATION NO_LISTENER",flush=True)

def main():
    import fcntl
    need(os.geteuid()==0 and __debug__)
    os.umask(0o077)
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("mode",choices=("install","promote"))
    parser.add_argument("--approval",required=True)
    parser.add_argument("--candidate",type=Path)
    parser.add_argument("--candidate-sha")
    parser.add_argument("--plan",type=Path)
    a=parser.parse_args()
    fd=os.open(LOCK,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and st.st_mode&0o022==0)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.mode=="install":
            need(a.approval=="FER_JM_H44_SERVER_INSTALL_APPROVED" and a.candidate is not None and a.plan is None)
            install(a.candidate,a.candidate_sha)
        else:
            need(a.approval=="FER_JM_H44_CLOSED_PROMOTION_APPROVED" and a.plan is not None and a.candidate is None and a.candidate_sha is None)
            root_private(a.plan.parent)
            promote(B.read_json(a.plan))
    finally:os.close(fd)
if __name__=="__main__":
    try:main()
    except Exception:
        print("H44_INSTALL_OR_PROMOTE=STOP PRESERVE CLOSED NO_RETRY",file=sys.stderr)
        raise SystemExit(1) from None
