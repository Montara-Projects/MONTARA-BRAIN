"""Only forensic reader: synthetic private journals, actual native file reads on Windows.
No worker, pairing, DSP, AV, network, real credentials or product installation.
"""
import ast, hashlib, importlib.util, json, os, sys, tempfile
from pathlib import Path
from uuid import uuid4
BRAIN=Path(__file__).resolve().parents[2]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
reader=module("reader",BRAIN/"agents/compi/H43-LOCAL-RECONCILE04-RO.py")
native=module("native_fs",BRAIN/"core/experiments/companion_h3_2/native_fs.py") if os.name=="nt" else None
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
def compare():
    # Execute only the exact, side-effect-free compare_proof function from
    # Efrain's already accredited script, not its entrypoint.
    tree=ast.parse((BRAIN/"agents/efrain/H43-RECONCILE04-RO.py").read_text(encoding="utf-8"))
    fn=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=="compare_proof")
    env={"json":json,"hashlib":hashlib};exec(compile(ast.Module(body=[fn],type_ignores=[]),"<comparison-only>","exec"),env)
    return env["compare_proof"]
def inspect(root,ref=None):
    before=snap(root);e={}
    args=(None,None) if ref is None else (ref["job_id"],ref["id"])
    if native:
        with reader.lock_existing(root/"state",native):out=reader.inspect(root,*args,ro,e)
    else:out=reader.inspect(root,*args,ro,e)
    check(snap(root)==before,"read-only snapshot")
    return out,e
def main():
    with tempfile.TemporaryDirectory() as d:
        root=mkdir(Path(d).resolve()/"fixture")
        state,scope,assoc,ref,rec,inputs=fixture(root)
        out,e=inspect(root)
        check(out["phase"]=="NO_LOCAL_RESERVATION_OR_ATTEMPT" and not e,"no ref fabricated")
        reservation=assoc/"reservations"/(ref["id"]+".json")
        put(reservation,{"ref":ref,"bytes":1073741824})
        out,e=inspect(root)
        check(out["phase"]=="RESERVED_NO_ATTEMPT_DIR" and set(e)=={"ref"},"partial ref")
        expected_ref={"job_id":ref["job_id"],"attempt_id":ref["id"],"generation":1}
        cmp=compare()
        values={"ref":expected_ref,"full":None,"envelope":None}
        check(cmp(reader.compare_token(e,b"z"*32),values)=={"ref":"MATCH","full":"NOT_AVAILABLE","envelope":"NOT_AVAILABLE"},"partial HMAC")
        run=mkdir(assoc/"mix-attempts"/ref["id"]);put(run/"attempt.json",rec)
        worker=mkdir(run/"worker")
        env=rec["envelope"];plan=env["snapshot"]
        out,e=inspect(root,ref)
        check(out["phase"]=="STAGING_OR_BEFORE_STARTED" and not out["started"] and out["staged_present"]==0,"before started")
        full={**{k:scope[k] for k in ("owner","project","device")},"job_id":ref["job_id"],"task_id":ref["task_id"],"attempt_id":ref["id"],"generation":1,"request_id":rec["request_id"],"mix_revision_id":plan["mix_revision_id"],"mix_plan_sha256":env["snapshot_sha256"]}
        values={"ref":expected_ref,"full":full,"envelope":{"envelope_sha256":rec["envelope_sha256"]}}
        token=reader.compare_token(e,b"z"*32)
        check(cmp(token,values)==dict.fromkeys(values,"MATCH"),"full HMAC")
        check(cmp(token,{**values,"full":{**full,"generation":2}})["full"]=="MISMATCH","generation HMAC mismatch")
        check(set(token)=={"key","ref","full","envelope"},"wire shape")
        print("H43_RO04_HMAC=PASS EXACT_EFRAIN_COMPARE=PASS PARTIAL_NULL=PASS NO_TOKEN_OUTPUT",flush=True)
        folder=mkdir(run/"inputs")
        for s,b in zip(env["sources"],inputs):put(folder/(s["representation_id"]+".wav"),b)
        started={"ref":ref,"location_id":uid(),"worker_identity":ro.identity(worker)}
        put(run/"started.json",started)
        out,e=inspect(root)
        check(out["phase"]=="STARTED_BEFORE_WORKER_CONFIG" and out["staged_exact"]==2,"started intent")
        put(run/"worker-config.json",{"plan":plan,"plan_sha256":env["snapshot_sha256"],"root":str(worker),"sources":{s["representation_id"]:str(folder/(s["representation_id"]+".wav")) for s in env["sources"]}})
        out,e=inspect(root)
        check(out["phase"]=="WORKER_CONFIG_BEFORE_LOG","config")
        put(run/"worker.log",b"")
        out,e=inspect(root)
        check(out["phase"]=="WORKER_LOG_EMPTY" and out["cese"]=="NOT_ESTABLISHED_BY_READER","empty log")
        secret="PRIVATE_PATH_SECRET_XYZ"
        log='EXTRACTED_PCM={"format":"WAV","subtype":"FLOAT","sample_rate":48000,"frames":288000,"channels":1}\nEXTRACTED_PCM={bad\nPYTHON_EFFECTIVE_MIX_JSON '+secret+'\n  File "C:/'+secret+'/mix_pcm.py", line 279, in execute\nValueError: PCM error '+secret+'\n'
        put(run/"worker.log",log.encode())
        put(run/"stopped.json",{"reason":"supervisor-drained"})
        out,e=inspect(root)
        check(out["log"]["extracted_pcm_markers_observed"]==1 and out["log"]["render_markers"]["effective_mix"] and out["log"]["known_trace_frames"]==[{"file":"WORKER","line":279,"function":"execute"}] and out["log"]["reason"]=="OTHER_REDACTED" and out["supervisor_drained_marker"],"sanitized markers")
        report=json.dumps(out)
        for private_value in (secret,*scope.values(),*ref.values(),rec["request_id"],rec["envelope_sha256"]):
            if type(private_value) is str:check(private_value not in report,"private value leaked")
        (run/"stopped.json").unlink() # synthetic fixture only
        master=b"synthetic metadata fixture, not a WAV"
        put(worker/"master.wav",master)
        manifest={"schema":1,"profile":plan["profile"],"mix_revision_id":plan["mix_revision_id"],"mix_plan_sha256":env["snapshot_sha256"],"mixer_revision":plan["mixer_revision"],"wrapper_revision":plan["wrapper_revision"],"master":{"sha256":hashlib.sha256(master).hexdigest(),"size_bytes":len(master),"sample_rate":48000,"channels":2,"frames":288000,"sample_width":3,"codec":"pcm_s24le"},"meter":{"integrated_lufs":-15.0,"true_peak_dbfs":-1.0,"target_lufs":-15.0,"ceiling_dbfs":-1.0},"applied_controls_sha256":"a"*64}
        put(worker/"master-manifest.json",manifest)
        verified={"manifest":manifest,"location_id":started["location_id"],"worker_identity":started["worker_identity"]}
        put(run/"verified.json",verified)
        out,e=inspect(root)
        check(out["phase"]=="VERIFIED_BEFORE_RECEIPT" and out["master_bytes_match"] and out["master_manifest_structural_match"] and not out["receipt"],"structural only")
        b={"representation_id":uid(),"mix_revision_id":plan["mix_revision_id"],"mix_plan_sha256":env["snapshot_sha256"],"sha256":manifest["master"]["sha256"],"size_bytes":len(master)}
        receipt={"schema":1,"receipt_id":ref["id"],"job_id":ref["job_id"],"task_id":ref["task_id"],"attempt_id":ref["id"],"generation":1,"request_id":rec["request_id"],"mix_revision_id":plan["mix_revision_id"],"mix_plan_sha256":env["snapshot_sha256"],"envelope_sha256":rec["envelope_sha256"],"binding":b,"location":{"kind":"local","id":started["location_id"],"device":scope["device"]},"availability":"unverified_local"}
        put(run/"receipt.json",receipt)
        put(assoc/"derived-masters"/(b["representation_id"]+".json"),{"scope":scope,"ref":ref,"plan":plan,"manifest":manifest,"worker_identity":started["worker_identity"],"receipt":receipt,"binding":b})
        put(assoc/"reservations"/(ref["id"]+".released"),{"reason":"published"})
        out,e=inspect(root)
        check(out["phase"]=="RELEASE_MARKER_PRESENT" and out["receipt"] and out["derived_count"]==1,"receipt/derived/release")
        put(run/"receipt.json",{**receipt,"generation":2})
        denied(lambda:reader.inspect(root,ref["job_id"],ref["id"],ro,{}),"RECEIPT_IDENTITY")
        denied(lambda:reader.inspect(root,uid(),ref["id"],ro,{}),"RESERVATION_REF")
        print("H43_RO04_PHASES=PASS REDACTION=PASS STRUCTURAL_RECEIPT=PASS WRONG_REF_DENIED=PASS NO_WRITES=PASS",flush=True)
        print("H43_RO04_NATIVE_READ="+("WINDOWS_REAL_ACL_AND_EXISTING_LOCK" if native else "POSIX_FIXTURE"),flush=True)
    print("H43_LOCAL_RECONCILE04_QA=PASS DSP=0 AV=0 WAN=0 PHYSICAL=NOT_RUN",flush=True)
if __name__=="__main__":main()
