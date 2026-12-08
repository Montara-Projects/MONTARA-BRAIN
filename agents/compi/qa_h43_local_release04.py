"""Focal empty-mix delta: synthetic private journals, actual native file reads on Windows.
No worker, pairing, DSP, AV, network, real credentials or product installation.
"""
import ast, hashlib, importlib.util, json, os, sys, tempfile
from pathlib import Path
from uuid import uuid4
BRAIN=Path(__file__).resolve().parents[2]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
reader=module("reader",BRAIN/"agents/compi/H43-LOCAL-RELEASE04.py")
for folder in ("companion_h3_2","companion_h3_3"):sys.path.insert(0,str(BRAIN/"core/experiments"/folder))
import lifecycle as life
import native_fs as nf
native=nf if os.name=="nt" else None
ro=reader.ReadOnly(native)
def mkdir(p):
    if native:native.make_private(p)
    else:p.mkdir(mode=0o700)
    return p
def put(p,data):
    if type(data) is dict:data=reader.canonical(data)
    if native:
        # Worker-created files inherit the private parent's DACL.
        with p.open("wb") as f:f.write(data)
        native.verify_private(p)
    else:
        p.write_bytes(data);p.chmod(0o600)
def uid():return str(uuid4())
def snap(root):
    return {str(p.relative_to(root)):(p.is_dir(),None if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest()) for p in root.rglob("*")}
def check(ok,label):
    if not ok:raise AssertionError(label)
def denied(fn,reason):
    try:fn()
    except reader.Stop as exc:check(str(exc)==reason,"wrong stop: "+str(exc))
    else:raise AssertionError("not denied "+reason)
def fixture(root):
    state=mkdir(root/"state");put(state/"companion.lock",b"0")
    profiles=mkdir(root/"wan-profiles")
    scope={"owner":uid(),"project":uid(),"device":uid(),"origin":"https://montara.test","environment":"h43-physical"}
    old=mkdir(profiles/"h43-physical");oldgen=mkdir(old/"g00000001")
    put(oldgen/"active.json",{"scope":{**scope,"device":uid()},"certificate_sha256":"a"*64})
    prof=mkdir(profiles/"h43-physical-04");gen=mkdir(prof/"g00000001")
    put(gen/"active.json",{"scope":scope,"certificate_sha256":"b"*64})
    put(prof/"profile.json",{"owner_context":{k:scope[k] for k in ("owner","project","origin","environment")},"state_identity":ro.identity(state)})
    assoc=mkdir(state/reader.digest(scope));put(assoc/"scope.json",scope)
    export=mkdir(root/"h43-export-04");put(assoc/"destination.json",{"root":str(export),"identity":ro.identity(export)})
    for name in ("reservations","mix-attempts","derived-masters","attempts","work"):mkdir(assoc/name)
    ref={"job_id":uid(),"task_id":uid(),"id":uid(),"generation":1}
    request="h42-"+uid()
    inputs=[b"synthetic A",b"synthetic B"]
    sources=[{"representation_id":uid(),"kind":"audio","role":"original","sha256":hashlib.sha256(b).hexdigest(),"size_bytes":len(b),"revision":1} for b in inputs]
    plan={"mix_revision_id":uid(),"profile":"mix-pcm-lab-v1","mixer_revision":"f15ff91c1b80fc5f157099dcd9451d958d553ae6","wrapper_revision":"7113fd2801558cc31bf9b2c1bfab360c7faa40ca","sample_count":288000}
    env={"scope":{**scope,"job":ref["job_id"],"task":ref["task_id"],"attempt":ref["id"],"generation":1,"operation":"mix"},"snapshot":plan,"snapshot_sha256":reader.digest(plan),"request_id":request,"capability":"mix.pcm.v1","profile":"mix-pcm-lab-v1","sources":sources}
    rec={"ref":ref,"request_id":request,"envelope":env,"envelope_sha256":reader.digest(env)}
    return state,scope,assoc,ref,rec,inputs

from contextlib import nullcontext
def locked(root):
    return reader.lock_existing(root/"state",native) if native else life.installation_lock(life.private(root/"state"))
def main():
    with tempfile.TemporaryDirectory() as d:
        root=mkdir(Path(d).resolve()/"fixture")
        state,scope,assoc,ref,rec,inputs=fixture(root)
        reservation=assoc/"reservations"/(ref["id"]+".json")
        put(reservation,{"ref":ref,"bytes":1073741824})
        run=mkdir(assoc/"mix-attempts"/ref["id"]);put(run/"attempt.json",rec)
        worker=mkdir(run/"worker");folder=mkdir(run/"inputs")
        env=rec["envelope"];plan=env["snapshot"]
        for s,b in zip(env["sources"],inputs):put(folder/(s["representation_id"]+".wav"),b)
        put(run/"started.json",{"ref":ref,"location_id":uid(),"worker_identity":ro.identity(worker)})
        put(run/"worker-config.json",{"plan":plan,"plan_sha256":env["snapshot_sha256"],"root":str(worker),
            "sources":{s["representation_id"]:str(folder/(s["representation_id"]+".wav")) for s in env["sources"]}})
        put(run/"worker.log",b"FileNotFoundError: WinError 206 fixture")
        put(run/"stopped.json",{"reason":"supervisor-drained"})
        # Independently derive tags from synthetic server metadata, not inspector output.
        import hmac
        key=b"z"*32
        short={"job_id":ref["job_id"],"attempt_id":ref["id"],"generation":1}
        full={**short,**{k:scope[k] for k in ("owner","project","device")},"task_id":ref["task_id"],
              "request_id":rec["request_id"],"mix_revision_id":plan["mix_revision_id"],"mix_plan_sha256":env["snapshot_sha256"]}
        def tag(v):return hmac.new(key,json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode(),hashlib.sha256).hexdigest()
        proof={"schema":1,"authority":"after-recovery04-operator-v1","state":"cancelled","device_revoked":True,"grants":0,
               "ref":tag(short),"full":tag(full),"envelope":tag({"envelope_sha256":rec["envelope_sha256"]})}
        def go(p=proof,k=key,a=reader.APPROVAL):
            with locked(root):reader.release04(root,ro,p,k,life,approval=a)
        mix=worker/"mix"
        def reject(reason):
            before=snap(root)
            try:go()
            except (reader.Stop,OSError) as exc:
                check(str(exc)==reason,"wrong focal STOP: "+str(exc))
            else:raise AssertionError("unexpected release "+reason)
            check(snap(root)==before,"denied mutation")
        # No prior HMAC/slot/lock test reruns: only the new decision boundary.
        mkdir(mix)
        put(mix/"zero.wav",b"");reject("MASTER_ABSENT");(mix/"zero.wav").unlink()
        mkdir(mix/"empty-subdir");reject("MASTER_ABSENT");(mix/"empty-subdir").rmdir()
        mix.rmdir();put(mix,b"");reject("DIRECTORY");mix.unlink()
        target=mkdir(root/"junction-target")
        if native:
            import subprocess
            subprocess.run(["cmd.exe","/d","/c","mklink","/J",str(mix),str(target)],check=True,capture_output=True)
            try:
                check(bool(mix.lstat().st_file_attributes&0x400),"real junction")
                # plain() can reject either resolved noncanonical path or reparse.
                before=snap(root)
                try:go()
                except reader.Stop as exc:check(str(exc) in ("NONCANONICAL","REPARSE"),"wrong reparse STOP")
                else:raise AssertionError("junction admitted")
                check(snap(root)==before and bool(mix.lstat().st_file_attributes&0x400),"junction changed")
            finally:os.rmdir(mix)
        else:
            mix.symlink_to(target,target_is_directory=True)
            try:reject("NONCANONICAL")
            finally:mix.unlink()
        target.rmdir()
        mkdir(mix)
        if native:
            import win32security as ws
            desc=ws.GetNamedSecurityInfo(str(mix),ws.SE_FILE_OBJECT,ws.DACL_SECURITY_INFORMATION)
            acl=desc.GetSecurityDescriptorDacl()
            acl.AddAccessAllowedAce(ws.ACL_REVISION,0x1,ws.ConvertStringSidToSid("S-1-1-0"))
            ws.SetNamedSecurityInfo(str(mix),ws.SE_FILE_OBJECT,ws.DACL_SECURITY_INFORMATION,None,None,acl,None)
            try:reject("private ACL permits another principal")
            finally:native.own_new(mix) # fixture only, restore private DACL
        else:
            mix.chmod(0o755)
            try:reject("PRIVATE_FIXTURE")
            finally:mix.chmod(0o700)
        before=snap(root);go();after=snap(root)
        marker=str((assoc/"reservations"/(ref["id"]+".released")).relative_to(root))
        check(set(after)-set(before)=={marker} and all(after[k]==v for k,v in before.items()),"sole release effect")
        check(ro.record(root/marker)=={"reason":"stopped"},"release")
        check(mix.is_dir() and not list(mix.iterdir()),"empty mix preserved")
        print("H43_RELEASE04_EMPTY_MIX=PASS SOLE_RELEASE=PASS EMPTY_DIR_PRESERVED NEGATIVES=5 NONEMPTY_FILE_SUBDIR_REPARSE_ACL NO_MUTATION_ON_DENIAL",flush=True)
if __name__=="__main__":main()
