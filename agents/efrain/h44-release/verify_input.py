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
def main():
    need(os.geteuid()==0 and __debug__);os.umask(0o077)
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument("--input",type=Path,required=True)
    p.add_argument("--candidate-sha",required=True);p.add_argument("--out",type=Path,required=True)
    p.add_argument("--approval",required=True);a=p.parse_args()
    need(a.approval=="FER_JM_H44_RENEWAL_PRIVATE_TRANSFER_APPROVED")
    fd=os.open(a.input,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=MAX)
        raw=f.read(MAX+1);need(len(raw)==s.st_size)
    data=verify(raw,a.candidate_sha)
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
