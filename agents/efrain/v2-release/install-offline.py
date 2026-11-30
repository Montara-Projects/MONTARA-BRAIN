"""Clean offline slot installer. Nonroot, no service/state/network changes.

Inputs: prepared public archive directory, exact locked wheel/deb directories,
new or empty final slot path, expected manifest SHA256. Same script on scratch
and on the final root-created, service-owned empty slot. Never move a venv.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import tarfile

CORE="a2cb21c9a9b4474c630c4b53a6f5d4783f87e877"
TREE="e9a749d28dbd16345ad86b8422d86b151627f1bd"
JM="1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d"
ENGINE="9af275b18535005e36bd289a68ceb4a1d2f6c506"
WHEEL="montara_core-0.1.0-py3-none-any.whl"
MARKER="offline-slot.json"

def require(ok,code):
    if not ok: raise RuntimeError(code)

def sha(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()

def blob(p):
    b=p.read_bytes()
    return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()

def run(*args, cwd=None, capture=False):
    # No network commands. Explicit no-index in every pip invocation.
    env={"PATH":"/usr/bin:/bin","LC_ALL":"C.UTF-8","HOME":os.environ["HOME"],
         "PYTHONNOUSERSITE":"1","PYTHONDONTWRITEBYTECODE":"1",
         "PIP_CONFIG_FILE":"/dev/null","PIP_NO_INDEX":"1","PIP_DISABLE_PIP_VERSION_CHECK":"1",
         "PIP_NO_CACHE_DIR":"1","UV_OFFLINE":"1","GIT_CONFIG_NOSYSTEM":"1",
         "GIT_CONFIG_GLOBAL":"/dev/null","GIT_OPTIONAL_LOCKS":"0","GIT_TERMINAL_PROMPT":"0"}
    r=subprocess.run([str(a) for a in args],cwd=cwd,env=env,check=True,text=True,
                     stdout=subprocess.PIPE if capture else None)
    return r.stdout.strip() if capture else None

def exact_dir(d,items):
    require(d.resolve()==d and d.is_dir(),"INPUT_DIR_INVALID")
    expected={x["filename"]:x for x in items}
    require(set(expected)=={p.name for p in d.iterdir()},"INPUT_SET_DRIFT")
    for name,x in expected.items():
        p=d/name
        require(p.is_file() and not p.is_symlink() and p.stat().st_size==x["size"] and sha(p)==x["sha256"],"INPUT_HASH_DRIFT")

def source_pins(slot):
    for name,rev in (("core-src",CORE),("renderer-src",JM),("engine-src",ENGINE)):
        d=slot/name
        require(run("git","-C",d,"rev-parse","HEAD",capture=True)==rev,"SOURCE_REVISION_DRIFT")
        require(not run("git","-C",d,"status","--porcelain","--untracked-files=no",capture=True),"SOURCE_DIRTY")
    require(run("git","-C",slot/"core-src","rev-parse","HEAD^{tree}",capture=True)==TREE,"SOURCE_TREE_DRIFT")

def inventory(slot):
    d={}
    for p in sorted(slot.rglob("*")):
        rel=p.relative_to(slot).as_posix()
        if rel==MARKER: continue
        s=p.lstat()
        if stat.S_ISLNK(s.st_mode): d[rel]=["link",os.readlink(p)]
        elif stat.S_ISREG(s.st_mode): d[rel]=["file",s.st_size,sha(p)]
        elif stat.S_ISDIR(s.st_mode): d[rel]=["dir"]
        else: raise RuntimeError("UNEXPECTED_SLOT_OBJECT")
    return d

def unpack(arc,slot,roots):
    with tarfile.open(arc,"r") as t:
        for m in t:
            from pathlib import PurePosixPath
            p=PurePosixPath(m.name)
            require(p.parts and p.parts[0] in roots and not p.is_absolute() and ".." not in p.parts,"ARCHIVE_PATH_INVALID")
            t.extract(m,slot,filter="data")

def check_runtime(slot):
    source_pins(slot)
    py=slot/"pilot-runtime/venv/bin/python"
    require(run(py,"-I","-B","-c","import sys; print(sys.version.split()[0])",capture=True)=="3.12.12","PYTHON_VERSION_DRIFT")
    run(py,"-I","-B","-m","pip","check")
    run(py,"-I","-B","-c","import pathlib,sys,ssl,sqlite3,ctypes,numpy,scipy,cv2,PIL,cryptography,jwt,montara_core; from importlib.resources import files; import montara_core.api; assert pathlib.Path(montara_core.__file__).resolve().is_relative_to(pathlib.Path(sys.prefix).resolve()); assert all(files(montara_core.api).joinpath('pilot.'+e).is_file() for e in ('html','js','css')); print('NATIVE_IMPORTS_AND_UI=PASS')")
    ctl=slot/"core-src/release/h2.10"
    require(blob(ctl/"check-host-baseline.py")=="0638387e6ae965bbeebcc5ae48ed5de149036f51","BASELINE_CODE_DRIFT")
    run("/usr/bin/python3","-I","-B",ctl/"check-host-baseline.py",slot,ctl/"host-baseline-noble-20261127.json")

def install(prepared,wheels,debs,slot,expected_manifest):
    require(os.geteuid()!=0,"NONROOT_ONLY")
    release=platform.freedesktop_os_release()
    require(release["ID"]=="ubuntu" and release["VERSION_ID"]=="24.04" and platform.machine()=="x86_64","TARGET_DRIFT")
    for p in (prepared,wheels,debs,slot):
        require(p.is_absolute() and p.resolve()==p,"NONCANONICAL_PATH")
    mf=prepared/"manifest.json"
    require(sha(mf)==expected_manifest,"MANIFEST_DRIFT")
    m=json.loads(mf.read_text())
    require((m["format"],m["core"],m["tree"],m["renderer"],m["engine"],m["schema"],m["python"],m["double_build_equal"])==(1,CORE,TREE,JM,ENGINE,5,"3.12.12",True),"MANIFEST_IDENTITY")
    require(set(m["artifacts"])=={WHEEL,"sources.tar","python.tar"},"ARTIFACT_SET")
    for n,a in m["artifacts"].items():
        p=prepared/n
        require(p.is_file() and not p.is_symlink() and p.stat().st_size==a["size"] and sha(p)==a["sha256"],"PREPARED_ARTIFACT_DRIFT")
    marker=slot/MARKER
    if marker.is_file() and not marker.is_symlink():
        d=json.loads(marker.read_text())
        require(d["manifest_sha256"]==expected_manifest and d["inventory"]==inventory(slot),"SLOT_DRIFT")
        locks=slot/"core-src/release/manifests"
        exact_dir(wheels,json.loads((locks/"h2.7-python-lock.json").read_text())["wheel_files"])
        exact_dir(debs,json.loads((locks/"h2.6-ffmpeg-lock.json").read_text())["debs"])
        check_runtime(slot)
        require(d["inventory"]==inventory(slot),"VALIDATION_MUTATED_SLOT")
        print("OFFLINE_ALREADY_VERIFIED_NO_CHANGES=PASS",flush=True)
        return
    require(not slot.exists() or (slot.is_dir() and not any(slot.iterdir())),"PARTIAL_SLOT_REVIEW_REQUIRED")
    require(shutil.disk_usage(slot.parent).free>=15*2**30,"DISK_MARGIN")
    slot.mkdir(mode=0o700,exist_ok=True)
    unpack(prepared/"sources.tar",slot,{"core-src","renderer-src","engine-src"})
    unpack(prepared/"python.tar",slot,{"python"})
    source_pins(slot)
    locks=slot/"core-src/release/manifests"
    require(blob(locks/"h2.7-python-lock.json")=="81731b789adba706f2971e3260e56345f2b0381c","PYTHON_LOCK_DRIFT")
    require(blob(locks/"h2.6-ffmpeg-lock.json")=="f425eed4a28ef2c5bb60a042c0ffbfe9d11b59e6","FFMPEG_LOCK_DRIFT")
    pl=json.loads((locks/"h2.7-python-lock.json").read_text()); fl=json.loads((locks/"h2.6-ffmpeg-lock.json").read_text())
    exact_dir(wheels,pl["wheel_files"]); exact_dir(debs,fl["debs"])
    # Exact offline closure; no preexisting venv or ffmpeg extraction.
    print("OFFLINE_INPUT_CLOSURES=PASS",flush=True)
    (slot/"debs").mkdir()
    for x in fl["debs"]:
        p=debs/x["filename"]; dst=slot/"debs"/p.name
        shutil.copyfile(p,dst)
    root=slot/"ffmpeg-root"; root.mkdir()
    for x in fl["debs"]: run("dpkg-deb","-x",slot/"debs"/x["filename"],root)
    tools=slot/"media-tools"; tools.mkdir()
    libdirs=[root/"usr/lib/x86_64-linux-gnu",root/"lib/x86_64-linux-gnu"]
    libdirs+=sorted({p.parent for p in root.rglob("*.so*") if p.is_file()}-set(libdirs))
    libpath=":".join(map(str,libdirs))
    for n in ("ffmpeg","ffprobe"):
        p=tools/n
        p.write_text('#!/bin/sh\nexport LD_LIBRARY_PATH="'+libpath+'"\nexec "'+str(root/"usr/bin"/n)+'" "$@"\n')
        p.chmod(0o700)
    ctl=slot/"core-src/release/h2.10"
    run("/usr/bin/python3","-I","-B",ctl/"check-host-baseline.py",slot,ctl/"host-baseline-noble-20261127.json","--normalize-x11")
    py,=slot.glob("python/*/bin/python3.12")
    require(run(py,"-I","-B","-c","import sys; print(sys.version.split()[0])",capture=True)=="3.12.12","PYTHON_VERSION_DRIFT")
    runtime=slot/"pilot-runtime"; runtime.mkdir()
    run(py,"-m","venv",runtime/"venv")
    exe=runtime/"venv/bin/python"
    (slot/"runtime.lock").write_text(pl["runtime_lock"])
    run(exe,"-m","pip","install","--quiet","--no-index","--find-links",wheels,"--require-hashes","-r",slot/"runtime.lock")
    saved=slot/"release-input"; saved.mkdir()
    shutil.copyfile(prepared/WHEEL,saved/WHEEL)
    run(exe,"-m","pip","install","--quiet","--no-index","--no-deps",saved/WHEEL)
    check_runtime(slot)
    d={"manifest_sha256":expected_manifest,"inventory":inventory(slot)}
    with marker.open("x") as f: json.dump(d,f,sort_keys=True)
    print("OFFLINE_CLEAN_SLOT=PASS",flush=True)

if __name__=="__main__":
    os.umask(0o077)
    a=argparse.ArgumentParser()
    for name in ("prepared","wheels","debs","slot"): a.add_argument(name,type=Path)
    a.add_argument("manifest_sha256")
    p=a.parse_args()
    install(p.prepared,p.wheels,p.debs,p.slot,p.manifest_sha256)
