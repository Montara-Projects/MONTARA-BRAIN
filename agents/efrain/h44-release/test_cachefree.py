"""Focal real pip/venv offline fixture, not product installation or prior QA."""
import hashlib,io,base64,csv,json,os,subprocess,sys,tempfile,zipfile
from pathlib import Path
assert sys.version_info[:3]==(3,12,12) and os.geteuid()!=0
HERE=Path(__file__).resolve().parent
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def wheel(root,dist,mod,version):
    name=f"{dist}-{version}";info=name+".dist-info"
    files={mod+"/__init__.py":b"VALUE=1\n",
        info+"/WHEEL":b"Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        info+"/METADATA":f"Metadata-Version: 2.1\nName: {dist.replace('_','-')}\nVersion: {version}\n\n".encode()}
    out=io.StringIO();w=csv.writer(out)
    for n,b in files.items():w.writerow((n,"sha256="+base64.urlsafe_b64encode(hashlib.sha256(b).digest()).decode().rstrip("="),str(len(b))))
    w.writerow((info+"/RECORD","",""));files[info+"/RECORD"]=out.getvalue().encode()
    p=root/(name+"-py3-none-any.whl")
    with zipfile.ZipFile(p,"w") as z:
        for n,b in files.items():z.writestr(n,b)
    return p
with tempfile.TemporaryDirectory(prefix="h44-cachefree-fixture-") as tmp:
    t=Path(tmp);bundle=t/"bundle";wh=bundle/"wheels";wh.mkdir(parents=True)
    wheels=[wheel(wh,*v) for v in (("montara_core","montara_core","0.1.0"),("pyjwt","jwt","2.15.1"),
        ("cryptography","cryptography","50.0.2"),("cffi","cffi","2.1.1"),("pycparser","pycparser","3.12"))]
    for n in ("experiments/remote_h39_pilot/core_start_h43.py","experiments/remote_h39_pilot/persistent_issuer.py",
        "experiments/remote_h39_credentials/issuer.py","experiments/owner_h4_3/index.html",
        "experiments/owner_h4_3/montara.css","experiments/owner_h4_3/mix-levels.js",
        "experiments/owner_h4_3/frame-editor.js","experiments/owner_h4_3/owner.js"):
        p=bundle/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_text("fixture\n")
    lock="".join(f"{p.name.split('-')[0]}=={p.name.split('-')[1]} --hash=sha256:{sha(p)}\n" for p in wheels)
    (bundle/"runtime.lock").write_text(lock);(bundle/"oidc.lock").write_text(lock)
    files={p.relative_to(bundle).as_posix():{"size":p.stat().st_size,"sha256":sha(p)} for p in bundle.rglob("*") if p.is_file()}
    c="a"*40;tree="b"*40
    (bundle/"manifest.json").write_text(json.dumps({"format":1,"scope":"h43-physical-synthetic-attended","core_commit":c,"core_tree":tree,"python":"3.12.12","files":files}))
    slot=t/"new-slot";old=t/"partial-slot";old.mkdir();sentinel=old/"cache-evidence.pyc";sentinel.write_bytes(b"old-evidence")
    args=["bash",str(HERE/"install_no_cache.sh"),str(bundle),sha(bundle/"manifest.json"),c,tree,str(Path(sys.executable).resolve()),str(slot)]
    env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LC_ALL":"C.UTF-8"}
    r=subprocess.run(args,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=120)
    print(r.stdout,flush=True)
    assert r.returncode==0 and "H44_NEW_SLOT_CACHE_FREE=PASS" in r.stdout and "CORE_SLOT_INSTALLED_NO_STATE=PASS" in r.stdout
    assert not list(slot.rglob("*.pyc")) and not list(slot.rglob("__pycache__")) and sentinel.read_bytes()==b"old-evidence"
    before={p.relative_to(slot).as_posix():sha(p) for p in slot.rglob("*") if p.is_file() and not p.is_symlink()}
    # A repeated call cannot overwrite a final slot. No prior slot reads.
    r=subprocess.run(args,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=20)
    assert r.returncode!=0 and before=={p.relative_to(slot).as_posix():sha(p) for p in slot.rglob("*") if p.is_file() and not p.is_symlink()}
    # Damaged input denied before creating a new slot.
    bad=t/"bad-slot";args[-1]=str(bad);(bundle/"runtime.lock").write_text("tampered\n")
    assert subprocess.run(args,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=20).returncode!=0 and not bad.exists()
    print("H44_CACHEFREE_DELTA=PASS REAL_VENV_PIP OFFLINE_WHEELS RECORD NO_PYC OLD_PARTIAL_UNCHANGED COLLISION_TAMPER_DENIED")
