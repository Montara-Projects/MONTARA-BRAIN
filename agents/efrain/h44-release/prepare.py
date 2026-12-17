#!/usr/bin/env python3
"""Full-song source gate and future private offline SERVER build. No client build.
No service, state, credentials, deployment or network action in this recipe.
The build mode needs separate FER/JM approval and a loopback-only namespace.
The output digest is a candidate, NOT its own acceptance.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import socket
import stat
import subprocess
import sys
import tarfile
import zipfile

HERE=Path(__file__).resolve().parent
P=json.loads((HERE/"pins.json").read_text())
SERVER=P["server"]; CLIENT=P["client"]; SUP=P["supervisor"]
PACKAGE="release/wan-h4.3/core-package"
CORE_WHEEL=CLIENT["wheel"]["file"]
PY_TAR_SHA="0fc397877213e4016a1505d6b9069cb36fc2d83074eb3f96996b291bafd351d9"
PY_TAR_SIZE=102451200
OPS=("h44_operation.py","h44_backup.py","h44_install.py","h44_epoch_transition.py","h44_epoch_material.py","h44_first_renewal.py","h44_persistent_host.py","h44_release_continuity.py","h44_song_promotion.py")
APPROVAL="FER_JM_H44_SONG_SERVER_PRIVATE_BUILD_APPROVED"

def need(ok,msg):
    if not ok:raise RuntimeError(msg)

def hashbytes(data):return hashlib.sha256(data).hexdigest()
def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def git(repo,*args):
    return subprocess.check_output(["git","-C",str(repo),*args],stderr=subprocess.DEVNULL)
def gitstr(repo,*args):return git(repo,*args).decode("ascii").strip()
def obj(repo,ref,path):return git(repo,"show",ref+":"+path)
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def pin(repo,ref,tree):
    need(gitstr(repo,"rev-parse",ref+"^{commit}")==ref,"commit pin")
    need(gitstr(repo,"rev-parse",ref+"^{tree}")==tree,"tree pin")
def files(repo,ref,rows):
    result={}
    for path,row in rows.items():
        raw=obj(repo,ref,path)
        need(blob(raw)==row["blob"] and len(raw)==row["size"],"blob pin")
        result[path]=raw
    return result
def load_code(raw,name):
    ns={"__name__":name}
    exec(compile(raw,name,"exec"),ns)
    return ns
def source_gate(core,client,brain):
    # The pending tree may be inspected, but NOT built or accepted as MAIN.
    verifier=load_code((HERE/"verify_input.py").read_bytes(),"verify_input")
    verifier["song_pins"]((HERE/"pins.json").read_bytes(),ready=False)
    need(P["status"] in ("SOURCE_RECIPE_SONG_PENDING_MAIN","SOURCE_RECIPE_SONG_PENDING_PREDECESSOR","SOURCE_RECIPE_SONG_PINNED"),"song source recipe")
    need(set(P["recipe_ops"])=={"agents/efrain/h44-release/"+n for n in OPS},"recipe ops closure")
    installer=(HERE/"install_no_cache.sh").read_bytes()
    need(blob(installer)==P["installer"]["blob"] and len(installer)==P["installer"]["size"],"cache-free installer pin")
    pin(core,SERVER["commit"],SERVER["tree"])
    pin(client,CLIENT["recipe_commit"],CLIENT["recipe_tree"])
    pin(client,CLIENT["core_commit"],CLIENT["core_tree"])
    pin(brain,SUP["commit"],SUP["tree"])
    s=files(core,SERVER["commit"],SERVER["files"])
    c=files(client,CLIENT["recipe_commit"],CLIENT["files"])
    ops=files(brain,SUP["commit"],SUP["files"])
    frozen=files(brain,SUP["commit"],P["recipe_ops"])
    for path,raw in frozen.items():
        name=Path(path).name
        need(not (HERE/name).is_symlink() and (HERE/name).read_bytes()==raw,"approved operation drift")
    need(gitstr(core,"rev-parse","HEAD")==SERVER["commit"],"server checkout not exact")
    need(gitstr(client,"rev-parse","HEAD")==CLIENT["recipe_commit"],"client checkout not exact")
    need(gitstr(core,"rev-parse",SERVER["commit"]+":src")==SERVER["src_tree"],"server source")
    for ref in (CLIENT["recipe_commit"],CLIENT["core_commit"]):
        need(gitstr(client,"rev-parse",ref+":src")==CLIENT["source_tree"],"client source")
    need(SERVER["src_tree"]!=CLIENT["source_tree"],"new source vs historical donor")
    need(gitstr(client,"diff","--name-only",CLIENT["core_commit"],CLIENT["recipe_commit"],
                "--","src","pyproject.toml","README.md")=="","client runtime diff")
    need(gitstr(core,"diff","--name-only",CLIENT["core_commit"],SERVER["commit"],
                "--","src","pyproject.toml","README.md")!="","server negative missing")
    need(int(gitstr(core,"show","-s","--format=%ct",SERVER["commit"]))==SERVER["epoch"],"epoch pin")
    prefix="release/companion-h4.3/"
    protected=load_code(c[prefix+"protected_release.py"],"protected_release")
    def command(args):
        return subprocess.check_output(list(map(str,args)),stderr=subprocess.DEVNULL,text=True).strip()
    protected["verify_source"](command,"git",client)
    try:protected["verify_source"](command,"git",core)
    except RuntimeError as e:need(str(e)=="Core source changed from protected release","unexpected refusal")
    else:raise RuntimeError("mixed MAIN accepted as client")
    # Verify original wheel plan and manifest without modifying a recipe checkout.
    for key in ("protected_release.py","protected-bundle-manifest.json","wheel-plan.json"):
        path=client/prefix/key
        need(not path.is_symlink() and path.read_bytes()==c[prefix+key],"client checkout drift")
    protected["verify_provenance"](client/prefix/"protected-bundle-manifest.json")
    protected["verify_plan"](json.loads(c[prefix+"wheel-plan.json"]))
    lock=json.loads(s["release/manifests/h2.7-python-lock.json"])
    needed=set(re.findall(r"sha256:([0-9a-f]{64})",lock["build_lock"]+lock["oidc_lock"]))
    need(len(P["wheelhouse"])==6 and needed=={x["sha256"] for x in P["wheelhouse"]},"wheel closure")
    d=P["donor_window"]
    raw=obj(brain,d["commit"],d["path"])
    need(blob(raw)==d["blob"] and hashbytes(raw)==d["sha256"],"window donor pin")
    # HTML stays neutral in source; Alfred alone pins the B flag at Edge.
    need(b'admission-v1' in s["experiments/owner_h4_3/owner.js"],"integrated B browser source")
    if P["status"]=="SOURCE_RECIPE_SONG_PINNED":
        verifier["song_pins"]((HERE/"pins.json").read_bytes())
    print("H44_SONG_SOURCE=PASS EXACT_TREE HISTORICAL_DONOR OLD_WHEEL_DENIED SIX_WHEEL_LOCK OPS_DONOR",flush=True)
    return s,ops,raw

def write(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
def canonical(p):return json.dumps(p,sort_keys=True,separators=(",",":")).encode()+b"\n"
def regular(path):
    need(path.is_file() and not path.is_symlink() and path.stat().st_nlink==1,"regular input")
def verify_wheelhouse(wh):
    need(wh.is_dir() and wh.resolve()==wh,"wheelhouse custody")
    need({p.name for p in wh.iterdir()}=={x["filename"] for x in P["wheelhouse"]},"wheelhouse exact six")
    for row in P["wheelhouse"]:
        p=wh/row["filename"];regular(p)
        need(p.stat().st_size==row["size"] and sha(p)==row["sha256"],"wheelhouse pin")

def bundle_inventory(root):
    result={}
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(),"bundle link")
        if path.is_dir():continue
        regular(path)
        need(0<path.stat().st_size<=64*1024**2,"bundle file bounds")
        result[path.relative_to(root).as_posix()]={"size":path.stat().st_size,"sha256":sha(path)}
    return result

def verify_bundle(core,bundle,source):
    mpath=bundle/"manifest.json";regular(mpath)
    m=json.loads(mpath.read_bytes())
    need(set(m)=={"format","scope","core_commit","core_tree","python","files"} and
         m["format"]==1 and m["scope"]=="h43-physical-synthetic-attended" and
         m["core_commit"]==SERVER["commit"] and m["core_tree"]==SERVER["tree"] and
         m["python"]==P["python"],"server bundle identity")
    actual=bundle_inventory(bundle);actual.pop("manifest.json")
    need(actual==m["files"] and len(actual)==15,"bundle exact members")
    expected_assets={k for k in source if k.startswith("experiments/")}
    runtime_wheels={x["filename"]:x for x in P["wheelhouse"] if not x["filename"].startswith(("setuptools-","wheel-"))}
    need(set(actual)==expected_assets|{"oidc.lock","runtime.lock","wheels/"+CORE_WHEEL}|{"wheels/"+x for x in runtime_wheels},"bundle member allowlist")
    for k in expected_assets:need((bundle/k).read_bytes()==source[k],"launcher or asset drift")
    for k,row in runtime_wheels.items():
        need(actual["wheels/"+k]=={"size":row["size"],"sha256":row["sha256"]},"dependency drift")
    wheel=bundle/"wheels"/CORE_WHEEL
    wheelsha=sha(wheel)
    need(wheelsha not in (CLIENT["wheel"]["sha256"],P["previous_server"]["wheel_sha256"]),"historical wheel used as new Core")
    lock=json.loads(source["release/manifests/h2.7-python-lock.json"])["oidc_lock"]
    need((bundle/"oidc.lock").read_text()==lock and (bundle/"runtime.lock").read_text()==
         lock+"montara-core[oidc]==0.1.0 --hash=sha256:"+wheelsha+"\n","runtime lock drift")
    paths=git(core,"ls-tree","-r","--name-only",SERVER["commit"],"--","src/montara_core").decode().splitlines()
    expected={p.removeprefix("src/"):obj(core,SERVER["commit"],p) for p in paths}
    with zipfile.ZipFile(wheel) as z:
        names=[n for n in z.namelist() if n.startswith("montara_core/") and not n.endswith("/")]
        need(len(names)==len(set(names)) and set(names)==set(expected),"server wheel source members")
        need(all(z.read(n)==raw for n,raw in expected.items()),"server wheel source bytes")
    return {"manifest_sha256":sha(mpath),"wheel_sha256":wheelsha,"wheel_size":wheel.stat().st_size}

def materialize_ops(out,ops,donor,recipe):
    out.mkdir(mode=0o700)
    for path,raw in ops.items():write(out/Path(path).name,raw)
    for name in OPS:
        regular(recipe/name)
        write(out/name,(recipe/name).read_bytes())
    # The historic snapshot helper is extracted exactly, then the B-only
    # continuation guard is supplied by h44_backup.py at runtime.
    text=donor.decode("utf-8")
    a="cat >\"$T/backup.py\" <<'PYBACKUP'\n"
    end="\nPYBACKUP\n"
    need(text.count(a)==1 and text.count(end)==1,"backup donor anchors")
    raw=text.split(a,1)[1].split(end,1)[0].encode()+b"\n"
    need(P["donor_window"]["extracted"]=={"size":len(raw),"sha256":hashbytes(raw)},"extracted backup identity")
    write(out/"h43_backup_donor.py",raw)
    write(out/"pins.json",(recipe/"pins.json").read_bytes())
    return bundle_inventory(out)

def pack_candidate(out,candidate):
    """Fixed regular members, deterministic tar metadata, no runtime or keys."""
    data={"candidate.json":(out/"candidate.json").read_bytes(),
          "install.sh":(out/"install.sh").read_bytes(),
          "bundle/manifest.json":(out/"bundle/manifest.json").read_bytes()}
    bm=json.loads(data["bundle/manifest.json"])
    for name in bm["files"]:data["bundle/"+name]=(out/"bundle"/name).read_bytes()
    for name in candidate["ops"]:data["ops/"+name]=(out/"ops"/name).read_bytes()
    with tarfile.open(out/"h44-server-private-input.tar",mode="x:",format=tarfile.USTAR_FORMAT) as tar:
        for name,raw in sorted(data.items()):
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o600;info.mtime=SERVER["epoch"]
            tar.addfile(info,io.BytesIO(raw))
    need((out/"h44-server-private-input.tar").stat().st_size<=16*1024*1024,"transfer bounds")
    verifier=load_code((HERE/"verify_input.py").read_bytes(),"verify_input")
    need(verifier["verify_song"]((out/"h44-server-private-input.tar").read_bytes(),sha(out/"candidate.json"),(HERE/"pins.json").read_bytes())==data,
         "independent transfer verification")

def build(a,source,ops,donor):
    need(a.approval==APPROVAL,"separate song build authorization")
    verifier=load_code((HERE/"verify_input.py").read_bytes(),"verify_input")
    verifier["song_pins"]((HERE/"pins.json").read_bytes())  # finalized MAIN and external predecessor pin required before effects
    need(os.geteuid()!=0 and platform.machine()=="x86_64" and sys.platform=="linux","unprivileged Linux x64")
    need({name for _,name in socket.if_nameindex()}=={"lo"},"offline namespace required")
    pin(a.brain,a.recipe_commit,a.recipe_tree)
    need(gitstr(a.brain,"rev-parse","HEAD")==a.recipe_commit,"recipe checkout pin")
    for name in ("prepare.py","verify_input.py","accept_candidate.py","pins.json","install_no_cache.sh",*OPS):
        need((HERE/name).read_bytes()==obj(a.brain,a.recipe_commit,"agents/efrain/h44-release/"+name),"recipe source drift")
    wh=a.wheelhouse.resolve(strict=True);verify_wheelhouse(wh)
    pt=a.python_tar.resolve(strict=True);regular(pt)
    need(pt.stat().st_size==PY_TAR_SIZE and sha(pt)==PY_TAR_SHA,"historical interpreter archive")
    out=a.out
    need(out.is_absolute() and out.resolve()==out and not os.path.lexists(out),"new private output")
    out.mkdir(mode=0o700)
    runtime=out/"runtime";runtime.mkdir(mode=0o700)
    with tarfile.open(pt,"r:") as t:
        for m in t:
            path=Path(m.name)
            need(path.parts and path.parts[0]=="python" and not path.is_absolute() and ".." not in path.parts,
                 "runtime member")
            need(m.isfile() or m.isdir() or m.issym() or m.islnk(),"runtime member type")
            t.extract(m,runtime,filter="data")
    interpreters=list((runtime/"python").glob("*/bin/python3.12"))
    need(len(interpreters)==1,"private interpreter")
    py=interpreters[0]
    need(subprocess.check_output([str(py),"-I","-c","import sys;print(sys.version.split()[0])"],text=True).strip()==P["python"],"python pin")
    write(out/"prepare.sh",source[PACKAGE+"/prepare.sh"])
    installer=(HERE/"install_no_cache.sh").read_bytes()
    need(blob(installer)==P["installer"]["blob"] and len(installer)==P["installer"]["size"],"cache-free installer pin")
    write(out/"install.sh",installer)
    env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LC_ALL":"C.UTF-8","TZ":"UTC",
         "SOURCE_DATE_EPOCH":str(SERVER["epoch"]),"PYTHONHASHSEED":"0"}
    subprocess.run(["bash",str(out/"prepare.sh"),str(a.core),SERVER["commit"],SERVER["tree"],
                    str(py),str(wh),str(out/"bundle")],env=env,check=True)
    result=verify_bundle(a.core,out/"bundle",source)
    opsrows=materialize_ops(out/"ops",ops,donor,HERE)
    candidate={"format":1,"role":"server-private-beta-v1","server_commit":SERVER["commit"],
        "server_tree":SERVER["tree"],"source_date_epoch":SERVER["epoch"],"client_recipe":CLIENT["recipe_commit"],
        "client_core":CLIENT["core_commit"],"supervisor_commit":SUP["commit"],
        "recipe_commit":a.recipe_commit,"recipe_tree":a.recipe_tree,**result,
        "install_sha256":sha(out/"install.sh"),"ops":opsrows,"activation":"NOT_AUTHORIZED",
        "shared_core":{"commit":SERVER["commit"],"tree":SERVER["tree"],"src_tree":SERVER["src_tree"],
                       "wheel_file":CORE_WHEEL,"wheel_sha256":result["wheel_sha256"],"wheel_size":result["wheel_size"]}}
    write(out/"candidate.json",canonical(candidate))
    pack_candidate(out,candidate)
    print("H44_SERVER_CANDIDATE_SHA256="+sha(out/"candidate.json"),flush=True)
    print("H44_SERVER_PRIVATE_BUILD=PASS FINAL_ACCEPTANCE_PENDING NO_DEPLOY NO_STATE NO_CLIENT_BUILD",flush=True)

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(allow_abbrev=False)
    for name in ("core","client","brain"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--mode",choices=("plan","build"),default="plan")
    for name in ("wheelhouse","python-tar","out"):p.add_argument("--"+name,type=Path)
    p.add_argument("--approval")
    p.add_argument("--recipe-commit");p.add_argument("--recipe-tree")
    a=p.parse_args()
    for name in ("core","client","brain"):setattr(a,name,getattr(a,name).resolve(strict=True))
    s,o,d=source_gate(a.core,a.client,a.brain)
    if a.mode=="build":
        need(all(getattr(a,x) is not None for x in ("wheelhouse","python_tar","out","recipe_commit","recipe_tree")),"build inputs")
        build(a,s,o,d)
    else:
        need(not any(getattr(a,x) is not None for x in ("wheelhouse","python_tar","out","approval","recipe_commit","recipe_tree")),"plan is read-only")
        marker=P["status"].removeprefix("SOURCE_RECIPE_SONG_")
        print("H44_SONG_RELEASE_PLAN="+marker+" BUILD=0 INSTALL=0 HOST=0 AV=0 CLIENT_REBUILD=0")
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("H44_RELEASE_STOP="+type(e).__name__+"; PRESERVE; NO_RETRY",file=sys.stderr)
        raise SystemExit(1) from None
