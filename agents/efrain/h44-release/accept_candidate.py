#!/usr/bin/env python3
"""Independent, read-only acceptance of the private full-song candidate.
Run trusted recipe checkout, never code from the transfer. External digest
is required; this program does not build, extract, install or authorize.
"""
import argparse,base64,csv,hashlib,io,json,os,re,stat,sys,zipfile
from pathlib import Path,PurePosixPath
from email.parser import BytesParser
from email.policy import compat32
import prepare as P
import verify_input as V

def need(ok):
    if not ok:raise RuntimeError("candidate acceptance refused")
def wheel_sources(raw,expected):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=[n for n in z.namelist() if not n.endswith("/")]
        need(len(names)==len(set(names)))
        for n in names:
            q=PurePosixPath(n)
            need(not q.is_absolute() and ".." not in q.parts and q.as_posix()==n and not n.endswith(".pyc"))
        payload={n for n in names if n.startswith("montara_core/")}
        need(payload==set(expected) and all(z.read(n)==b for n,b in expected.items()))
        dist={n.split("/",1)[0] for n in names if ".dist-info/" in n}
        need(dist=={"montara_core-0.1.0.dist-info"})
        d=dist.pop();need(set(names)==payload|{n for n in names if n.startswith(d+"/")})
        # Pin the complete wheel RECORD, not just Python module names.
        rp=d+"/RECORD";records=list(csv.reader(io.StringIO(z.read(rp).decode("utf-8"))))
        seen=set()
        for row in records:
            need(len(row)==3 and row[0] in names and row[0] not in seen);seen.add(row[0])
            if row[0]==rp:need(row[1:]==["",""]);continue
            b=z.read(row[0]);h=base64.urlsafe_b64encode(hashlib.sha256(b).digest()).decode().rstrip("=")
            need(row[1:]==["sha256="+h,str(len(b))])
        need(seen==set(names))
def shared_metadata(raw):
    # One wheel may be reused across Linux/Windows/Mac only if the wheel
    # itself is pure and its role-specific dependencies remain optional.
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        prefix="montara_core-0.1.0.dist-info/"
        msg=BytesParser(policy=compat32).parsebytes(z.read(prefix+"WHEEL"))
        need(msg.get_all("Root-Is-Purelib")==["true"] and msg.get_all("Tag")==["py3-none-any"])
        need(msg.get_all("Wheel-Version")==["1.0"])
        meta=BytesParser(policy=compat32).parsebytes(z.read(prefix+"METADATA"))
        need(meta.get_all("Name")==["montara-core"] and meta.get_all("Version")==["0.1.0"]
             and meta.get_all("Requires-Python")==[">=3.11"] and meta.get_all("Provides-Extra")==["oidc"])
        deps=[re.sub(r"\s+","",x).lower().replace("'",chr(34)) for x in meta.get_all("Requires-Dist",[])]
        need(deps==['pyjwt[crypto]==2.15.1;extra=="oidc"'])
        need(not any(n.lower().endswith((".so",".pyd",".dll",".dylib")) for n in z.namelist()))
def expected_ops(ops,donor,recipe):
    result={Path(n).name:b for n,b in ops.items()}
    for n in P.OPS:result[n]=P.obj(recipe[0],recipe[1],"agents/efrain/h44-release/"+n)
    a='cat >"$T/backup.py" <<\'PYBACKUP\'\n';z="\nPYBACKUP\n"
    text=donor.decode("utf-8");need(text.count(a)==text.count(z)==1)
    result["h43_backup_donor.py"]=text.split(a,1)[1].split(z,1)[0].encode()+b"\n"
    result["pins.json"]=P.obj(recipe[0],recipe[1],"agents/efrain/h44-release/pins.json")
    return result
def accept(raw,external,core,brain,recipe_commit,recipe_tree,source,ops,donor):
    data=V.verify_song(raw,external,(P.HERE/"pins.json").read_bytes());m=V.doc(data["candidate.json"])
    need(m["recipe_commit"]==recipe_commit and m["recipe_tree"]==recipe_tree and
         m["source_date_epoch"]==P.SERVER["epoch"] and m["client_recipe"]==P.CLIENT["recipe_commit"] and
         m["client_core"]==P.CLIENT["core_commit"] and m["supervisor_commit"]==P.SUP["commit"])
    expected=expected_ops(ops,donor,(brain,recipe_commit))
    need({n[4:]:b for n,b in data.items() if n.startswith("ops/")}==expected)
    installer=P.obj(brain,recipe_commit,P.P["installer"]["path"])
    need(data["install.sh"]==installer and P.blob(installer)==P.P["installer"]["blob"])
    for n,b in source.items():
        if n.startswith("experiments/"):need(data["bundle/"+n]==b)
    lock=json.loads(source["release/manifests/h2.7-python-lock.json"])["oidc_lock"]
    need(data["bundle/oidc.lock"]==lock.encode() and data["bundle/runtime.lock"]==(lock+"montara-core[oidc]==0.1.0 --hash=sha256:"+m["wheel_sha256"]+"\n").encode())
    for row in P.P["wheelhouse"]:
        if row["filename"].startswith(("setuptools-","wheel-")):continue
        b=data["bundle/wheels/"+row["filename"]];need(len(b)==row["size"] and V.sha(b)==row["sha256"])
    paths=P.git(core,"ls-tree","-r","--name-only",P.SERVER["commit"],"--","src/montara_core").decode().splitlines()
    expected={n.removeprefix("src/"):P.obj(core,P.SERVER["commit"],n) for n in paths}
    wheel_sources(data["bundle/wheels/"+P.CORE_WHEEL],expected)
    shared_metadata(data["bundle/wheels/"+P.CORE_WHEEL])
    return {"candidate_sha256":external,"tar_sha256":V.sha(raw),"tar_size":len(raw),"manifest_sha256":m["manifest_sha256"],"wheel_sha256":m["wheel_sha256"],"members":len(data),"activation":"NOT_AUTHORIZED"}
def main():
    need(__debug__);parser=argparse.ArgumentParser(allow_abbrev=False)
    for n in ("core","client","brain","input"):parser.add_argument("--"+n,type=Path,required=True)
    for n in ("recipe-commit","recipe-tree","candidate-sha"):parser.add_argument("--"+n,required=True)
    a=parser.parse_args()
    core,client,brain=(p.resolve(strict=True) for p in (a.core,a.client,a.brain))
    P.pin(brain,a.recipe_commit,a.recipe_tree)
    need(P.gitstr(brain,"rev-parse","HEAD")==a.recipe_commit)
    for n in ("accept_candidate.py","prepare.py","verify_input.py","pins.json"):
        need((P.HERE/n).read_bytes()==P.obj(brain,a.recipe_commit,"agents/efrain/h44-release/"+n))
    V.song_pins((P.HERE/"pins.json").read_bytes())
    source,ops,donor=P.source_gate(core,client,brain)
    fd=os.open(a.input,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=V.MAX)
        raw=f.read(V.MAX+1);z=os.fstat(f.fileno())
        need(len(raw)==s.st_size and (s.st_ino,s.st_dev,s.st_size,s.st_mtime_ns)==(z.st_ino,z.st_dev,z.st_size,z.st_mtime_ns))
    result=accept(raw,a.candidate_sha,core,brain,a.recipe_commit,a.recipe_tree,source,ops,donor)
    print("H44_SONG_CANDIDATE_ACCEPTANCE=PASS EXACT_SOURCE_WHEEL_RECORD_ASSETS_OPS NO_BUILD NO_INSTALL NO_STATE",flush=True)
    print(json.dumps(result,sort_keys=True),flush=True)
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("H44_SONG_CANDIDATE_ACCEPTANCE=STOP "+type(e).__name__+" PRESERVE NO_RETRY",file=sys.stderr)
        raise SystemExit(1) from None
