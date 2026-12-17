#!/usr/bin/env python3
"""Trusted, independently pinned loader. Verify before importing any staged code.
Future root custody only. No installation/activation or arbitrary tar extraction.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path,PurePosixPath
import re
import stat
import tarfile
import sys

MAX=16*1024*1024
SERVER="19f0d528a731600eddacf11ae986c458f1adc1cf"
TREE="1e4cf0a925beeeb75655bd38cc9b6454ecba2a80"
OLD_WHEEL="4bf80e34cb3a97283dd86ddd121e3ad6189a6e779f3de5f8c12f3834c15ee79b"
INSTALL_BLOB="2fb052be12fd73c901c7cbd1c65aacc479148c75"
SUPERSEDED="08f45eb7b7c161208d0da18aad66770a816309e8"
OP_NAMES={"h44_admission_ipc.py","h44_admission_network.py","h44_admission_supervisor.py","h44_window_runtime.py",
          "h44_operation.py","h44_install.py","h44_backup.py","h44_epoch_transition.py","h44_epoch_material.py","h43_backup_donor.py","pins.json"}
BUNDLE_NAMES=["experiments/owner_h4_3/frame-editor.js","experiments/owner_h4_3/index.html","experiments/owner_h4_3/mix-levels.js","experiments/owner_h4_3/montara.css","experiments/owner_h4_3/owner.js","experiments/remote_h39_credentials/issuer.py","experiments/remote_h39_pilot/core_start_h43.py","experiments/remote_h39_pilot/persistent_issuer.py","oidc.lock","runtime.lock","wheels/cffi-2.1.1-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl","wheels/cryptography-50.0.2-cp311-abi3-manylinux_2_34_x86_64.whl","wheels/montara_core-0.1.0-py3-none-any.whl","wheels/pycparser-3.12-py3-none-any.whl","wheels/pyjwt-2.15.1-py3-none-any.whl"]
def need(ok):
    if not ok:raise RuntimeError("private input refused")
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(s):return type(s) is str and re.fullmatch(r"[a-f0-9]{64}",s) is not None
def unique(pairs):
    out={}
    for k,v in pairs:
        need(k not in out);out[k]=v
    return out
def doc(raw):return json.loads(raw,object_pairs_hook=unique)
def rows(data,expected):
    need(type(expected) is dict and set(data)==set(expected))
    need(all(expected[n]=={"size":len(raw),"sha256":sha(raw)} for n,raw in data.items()))
def verify(raw,expected):
    need(SERVER!=SUPERSEDED and digest(expected) and 0<len(raw)<=MAX)
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as t:
        all_files={}
        for m in t:
            p=PurePosixPath(m.name)
            need(m.isfile() and 0<m.size<=MAX and not p.is_absolute() and ".." not in p.parts
                 and p.as_posix()==m.name and m.name not in all_files and len(all_files)<32)
            stream=t.extractfile(m);need(stream is not None)
            data=stream.read(m.size+1);need(len(data)==m.size)
            all_files[m.name]=data
        need(sum(map(len,all_files.values()))<=MAX)
    need("candidate.json" in all_files and sha(all_files["candidate.json"])==expected)
    m=doc(all_files["candidate.json"])
    need(m["format"]==1 and m["role"]=="server-private-beta-v1" and m["activation"]=="NOT_AUTHORIZED" and
         m["server_commit"]==SERVER and m["server_tree"]==TREE and m["wheel_sha256"]!=OLD_WHEEL)
    braw=all_files["bundle/manifest.json"]
    need(sha(braw)==m["manifest_sha256"])
    bm=doc(braw)
    need(bm["format"]==1 and bm["scope"]=="h43-physical-synthetic-attended" and
         bm["core_commit"]==SERVER and bm["core_tree"]==TREE and bm["python"]=="3.12.12" and set(bm["files"])==set(BUNDLE_NAMES))
    need(set(m["ops"])==OP_NAMES)
    expected_names={"candidate.json","bundle/manifest.json","install.sh"}|{"bundle/"+n for n in bm["files"]}|{"ops/"+n for n in OP_NAMES}
    need(set(all_files)==expected_names)
    rows({n:all_files["bundle/"+n] for n in bm["files"]},bm["files"])
    rows({n:all_files["ops/"+n] for n in OP_NAMES},m["ops"])
    wheel=bm["files"]["wheels/montara_core-0.1.0-py3-none-any.whl"]
    need(wheel=={"size":m["wheel_size"],"sha256":m["wheel_sha256"]})
    install=all_files["install.sh"]
    need(hashlib.sha1(b"blob "+str(len(install)).encode()+b"\0"+install).hexdigest()==INSTALL_BLOB and sha(install)==m["install_sha256"])
    return all_files

# The historical verify() above and its pin constants remain unchanged.
# Song transfer has a distinct approval, exact trusted recipe pins supplied
# out-of-band, and an expanded, closed allowlist. No staged code is imported.
SONG_OP_NAMES=OP_NAMES|{"h44_first_renewal.py","h44_persistent_host.py",
    "h44_release_continuity.py","h44_song_promotion.py",
    "h44_persistent_supervisor.py","h44_persistent_window.py"}
SONG_MEMBERS=len(SONG_OP_NAMES)+len(BUNDLE_NAMES)+3
SONG_PENDING={"SOURCE_RECIPE_SONG_PENDING_MAIN","SOURCE_RECIPE_SONG_PENDING_PREDECESSOR"}
SONG_READY="SOURCE_RECIPE_SONG_PINNED"
def git_sha(s):
    return type(s) is str and re.fullmatch(r"[a-f0-9]{40}",s) is not None
def git_blob(b):
    return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def song_pins(raw,*,ready=True):
    # Caller authenticates exact raw bytes independently: trusted source checkout
    # or explicit external SHA256 with the independently pinned loader.
    need(0<len(raw)<=65536)
    p=doc(raw);s=p["server"];a=p["source_approval"];q=p["continuity"]
    need(p["format"]==1 and p["status"] in SONG_PENDING|{SONG_READY})
    need(not ready or p["status"]==SONG_READY)
    need(a["pr"]==84 and git_sha(a["approved_head"]) and git_sha(a["approved_tree"])
         and git_sha(s["commit"]) and s["tree"]==a["approved_tree"] and git_sha(s["src_tree"])
         and type(s["epoch"]) is int and s["epoch"]>0)
    if p["status"]=="SOURCE_RECIPE_SONG_PENDING_MAIN":
        need(a["main_commit"] is None and s["commit"]==a["approved_head"])
    else:
        need(a["main_commit"]==s["commit"])
    need(set(q)=={"previous_record_sha256","previous_server_commit","previous_candidate_sha256","previous_slot_seal_sha256"}
         and git_sha(q["previous_server_commit"]) and s["commit"] not in
         {q["previous_server_commit"],p["client"]["core_commit"],p["superseded"]["server_commit"]}
         and q["previous_server_commit"]==p["previous_server"]["commit"]
         and digest(q["previous_candidate_sha256"]) and digest(q["previous_slot_seal_sha256"]))
    need(p["status"]!=SONG_READY or digest(q["previous_record_sha256"]))
    need(q["previous_record_sha256"] is None or digest(q["previous_record_sha256"]))
    need(p["status"]!="SOURCE_RECIPE_SONG_PENDING_PREDECESSOR" or q["previous_record_sha256"] is None)
    need(p["activation"]=="NOT_AUTHORIZED" and p["python"]=="3.12.12")
    need(p["server_manifest_sha256"] is None and p["server_wheel_sha256"] is None
         and p["installed_slot_seal"] is None)
    d=p["distribution"]
    need(d["core_role"]=="SHARED_PURE_WHEEL_IF_INDEPENDENT_ACCEPTANCE"
         and d["client_donor_role"]=="HISTORICAL_ONLY" and d["client_closure"]=="ROLE_SPECIFIC"
         and d["wheel_file"]=="montara_core-0.1.0-py3-none-any.whl" and d["version"]=="0.1.0"
         and all(d[k] is None for k in ("wheel_sha256","wheel_size","manifest_sha256")))
    need(p["supervisor"]["commit"]==a["brain_integration"] and git_sha(p["supervisor"]["tree"]))
    op_rows=list(p["supervisor"]["files"].items())+list(p["recipe_ops"].items())
    op_names=[PurePosixPath(k).name for k,_ in op_rows]
    need(len(op_names)==len(set(op_names)) and set(op_names)|{"h43_backup_donor.py","pins.json"}==SONG_OP_NAMES)
    for _,row in op_rows:
        need(set(row)=={"blob","size"} and git_sha(row["blob"]) and type(row["size"]) is int and row["size"]>0)
    return p
def verify_song(raw,expected,pins_raw):
    p=song_pins(pins_raw);s=p["server"];c=p["client"]
    need(digest(expected) and 0<len(raw)<=MAX)
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as t:
        all_files={}
        for m in t:
            path=PurePosixPath(m.name)
            need(m.isfile() and 0<m.size<=MAX and not path.is_absolute() and ".." not in path.parts
                 and path.as_posix()==m.name and m.name not in all_files and len(all_files)<SONG_MEMBERS)
            stream=t.extractfile(m);need(stream is not None)
            data=stream.read(m.size+1);need(len(data)==m.size)
            all_files[m.name]=data
    need(len(all_files)==SONG_MEMBERS and sum(map(len,all_files.values()))<=MAX)
    need("candidate.json" in all_files and sha(all_files["candidate.json"])==expected)
    m=doc(all_files["candidate.json"])
    need(set(m)=={"format","role","server_commit","server_tree","source_date_epoch","client_recipe","client_core",
         "supervisor_commit","recipe_commit","recipe_tree","manifest_sha256","wheel_sha256","wheel_size",
         "install_sha256","ops","activation","shared_core"})
    # client_recipe and client_core are legacy donor identities required by
    # the installed verifier. shared_core is the NEW common runtime.
    need(m["format"]==1 and m["role"]=="server-private-beta-v1" and m["activation"]=="NOT_AUTHORIZED"
         and m["server_commit"]==s["commit"] and m["server_tree"]==s["tree"]
         and m["source_date_epoch"]==s["epoch"] and m["client_recipe"]==c["recipe_commit"]
         and m["client_core"]==c["core_commit"] and m["supervisor_commit"]==p["supervisor"]["commit"]
         and git_sha(m["recipe_commit"]) and git_sha(m["recipe_tree"]))
    need(digest(m["wheel_sha256"]) and m["wheel_sha256"] not in
         {c["wheel"]["sha256"],p["previous_server"]["wheel_sha256"]}
         and type(m["wheel_size"]) is int and m["wheel_size"]>0)
    need(m["shared_core"]=={"commit":s["commit"],"tree":s["tree"],"src_tree":s["src_tree"],
         "wheel_file":p["distribution"]["wheel_file"],"wheel_sha256":m["wheel_sha256"],"wheel_size":m["wheel_size"]})
    braw=all_files["bundle/manifest.json"]
    need(sha(braw)==m["manifest_sha256"])
    bm=doc(braw)
    need(set(bm)=={"format","scope","core_commit","core_tree","python","files"} and bm["format"]==1
         and bm["scope"]=="h43-physical-synthetic-attended" and bm["core_commit"]==s["commit"]
         and bm["core_tree"]==s["tree"] and bm["python"]==p["python"] and set(bm["files"])==set(BUNDLE_NAMES))
    need(set(m["ops"])==SONG_OP_NAMES)
    expected_names={"candidate.json","bundle/manifest.json","install.sh"}|{"bundle/"+n for n in BUNDLE_NAMES}|{"ops/"+n for n in SONG_OP_NAMES}
    need(set(all_files)==expected_names)
    rows({n:all_files["bundle/"+n] for n in BUNDLE_NAMES},bm["files"])
    rows({n:all_files["ops/"+n] for n in SONG_OP_NAMES},m["ops"])
    need(all_files["ops/pins.json"]==pins_raw)
    for path,row in {**p["supervisor"]["files"],**p["recipe_ops"]}.items():
        b=all_files["ops/"+PurePosixPath(path).name]
        need(len(b)==row["size"] and git_blob(b)==row["blob"])
    b=all_files["ops/h43_backup_donor.py"]
    need(p["donor_window"]["extracted"]=={"size":len(b),"sha256":sha(b)})
    for path,row in s["files"].items():
        if path.startswith("experiments/"):
            b=all_files["bundle/"+path]
            need(len(b)==row["size"] and git_blob(b)==row["blob"])
    for row in p["wheelhouse"]:
        if row["filename"].startswith(("setuptools-","wheel-")):continue
        b=all_files["bundle/wheels/"+row["filename"]]
        need(len(b)==row["size"] and sha(b)==row["sha256"])
    wheel=bm["files"]["wheels/"+p["distribution"]["wheel_file"]]
    need(wheel=={"size":m["wheel_size"],"sha256":m["wheel_sha256"]})
    install=all_files["install.sh"]
    need(len(install)==p["installer"]["size"] and git_blob(install)==p["installer"]["blob"]
         and sha(install)==m["install_sha256"])
    return all_files

def trusted_pins(path,expected):
    need(digest(expected))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==0
             and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=65536)
        raw=f.read(65537)
        need(len(raw)==s.st_size and sha(raw)==expected)
    song_pins(raw)
    return raw

def main():
    need(os.geteuid()==0 and __debug__);os.umask(0o077)
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument("--input",type=Path,required=True)
    p.add_argument("--candidate-sha",required=True);p.add_argument("--out",type=Path,required=True)
    p.add_argument("--approval",required=True)
    p.add_argument("--pins",type=Path);p.add_argument("--pins-sha");a=p.parse_args()
    song=a.approval=="FER_JM_H44_SONG_PRIVATE_TRANSFER_APPROVED"
    if song:
        need(a.pins is not None and a.pins_sha is not None)
        pins_raw=trusted_pins(a.pins,a.pins_sha)
    else:
        need(a.approval=="FER_JM_H44_RENEWAL_PRIVATE_TRANSFER_APPROVED" and a.pins is None and a.pins_sha is None)
    fd=os.open(a.input,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=MAX)
        raw=f.read(MAX+1);need(len(raw)==s.st_size)
    data=verify_song(raw,a.candidate_sha,pins_raw) if song else verify(raw,a.candidate_sha)
    out=a.out
    need(out.parent==Path("/root") and out.resolve()==out and not os.path.lexists(out))
    out.mkdir(mode=0o700)
    for name,b in sorted(data.items()):
        path=out/name;path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    for path in [*sorted((x for x in out.rglob("*") if x.is_dir()),reverse=True),out,out.parent]:
        fd=os.open(path,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    print("H44_PRIVATE_INPUT_VERIFIED=PASS NO_INSTALL NO_STATE NO_ACTIVATION")
if __name__=="__main__":
    try:main()
    except Exception:
        print("H44_PRIVATE_INPUT=STOP PRESERVE NO_RETRY",file=sys.stderr)
        raise SystemExit(1) from None
