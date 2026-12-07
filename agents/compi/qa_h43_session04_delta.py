"""Only Session04 combination and closed-state namespace admission.
No browser run, real pairing, key, DSP, AV, host or WAN. Historical state is
a private synthetic fixture on POSIX; Windows admission remains attended.
"""
import base64, hashlib, importlib.util, json, os, sys, tempfile, time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4
BRAIN=Path(__file__).resolve().parents[2]
CORE=BRAIN/"core";CANDIDATE=BRAIN/"consent"
sys.path[:0]=[str(CORE/x) for x in ("src","experiments/companion_h3_2","experiments/companion_h3_3","experiments/companion_h4_2","experiments/av_h4_2","release/companion-h4.3")]
import composition,physical
from lifecycle import private,read,write,binding_id,installation_lock
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
side=load("side04",BRAIN/"agents/compi/H43-SESSION04-CONTINUACION.py")
side03=load("side03",BRAIN/"agents/compi/H43-SESSION03-HANDOFF.py")
donor=load("donor",CANDIDATE/"experiments/companion_h4_2/composition.py")
assert side.blob((CANDIDATE/"experiments/companion_h4_2/composition.py").read_bytes())==side.CONSENT_COMPOSITION
assert side.blob((CANDIDATE/"experiments/companion_h4_2/owner-bridge.js").read_bytes())==side.CONSENT_BRIDGE
assert side.BRIDGE04==(CANDIDATE/"experiments/companion_h4_2/owner-bridge.js").read_text(encoding="utf-8")
def check(ok,label):
    if not ok:raise AssertionError(label)
def denied(fn,label):
    try:fn()
    except Exception:print("DENIED="+label,flush=True)
    else:raise AssertionError("not denied: "+label)
def assets_delta():
    orig=side.consent_assets_function(composition,CORE/"experiments/companion_h4_2")
    with patch("sys.platform","win32"):
        args=("https://montara.test",)
        kw={"native_platform":"win32","source_labels":("a.mp4","b.mp4","a.wav","b.wav")}
        actual=orig(CORE/"release/companion-h4.1",CORE/"experiments/companion_h4_2",*args,**kw)
        expected=donor.local_assets(CANDIDATE/"release/companion-h4.1",CANDIDATE/"experiments/companion_h4_2",*args,**kw)
    check(actual==expected,"exact tested donor assets")
    # Compare combined output to the exact Session03 transformation, adapting
    # only the added native consent variable already present in donor.
    raw,ctype=expected[0]["/"];prefix,tail=raw.split(b"<script>");script,suffix=tail.split(b"</script>")
    var04=b"let integrated=null,localPlayer=null,localMixConsent=null;"
    var03=b"let integrated=null,localPlayer=null;"
    check(script.count(var04)==1,"one native variable")
    script=script.replace(var04,var03)
    digest=base64.b64encode(hashlib.sha256(script).digest()).decode()
    before03={"/":(prefix+b"<script>"+script+b"</script>"+suffix,ctype)}
    expected03=side03.derive_assets(before03,digest)
    raw,ctype=expected03[0]["/"];prefix,tail=raw.split(b"<script>");script,suffix=tail.split(b"</script>")
    script=script.replace(var03,var04)
    combined=({"/":(prefix+b"<script>"+script+b"</script>"+suffix,ctype)},base64.b64encode(hashlib.sha256(script).digest()).decode())
    check(side.derive_assets(*actual)==combined,"exact Session03 plus MIX consent")
    check(b"askMix:b=>localMixConsent.ask(b)" in script and b"performance.now()>=handoffUntil" in script and
          b"askPreview:async()=>window.confirm" in script and b"askExport:async()=>window.confirm" in script,"scope only")
    print("H43_SESSION04_EXACT_ASSET_COMPOSITION=PASS CONSENT_DONOR_UNCHANGED=PASS INIT03_UNCHANGED=PASS CSP=PASS",flush=True)
def mkdir(path):
    path.mkdir(mode=0o700)
    return private(path)
def uid():return str(uuid4())
def snapshot(root):
    return {str(p.relative_to(root)):(p.is_dir(),None if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest()) for p in root.rglob("*")}
def fixture(root,cls):
    p=object.__new__(cls)
    p.root=private(root);p.profiles=mkdir(root/"wan-profiles");p.state=mkdir(root/"state").path
    p.folder=p.profiles.path/"h43-physical-04";p.export=root/"h43-export-04"
    p.owner=uid();p.project=uid();p.origin="https://montara.test";p.environment="h43-physical"
    p.service=SimpleNamespace(name="montara-wan-pilot.invalid",port=28444)
    p.config={"anchors":{"server-ca.pem":{"pem_sha256":"a"*64},"client-ca.pem":{"pem_sha256":"b"*64}}}
    p.close_at=int(time.time())+1800
    p.choice={"owner":p.owner,"project":p.project}
    old=mkdir(p.profiles.path/"h43-physical");gen=mkdir(old.path/"g00000001");exp=mkdir(root/"h43-export")
    scope={"owner":p.owner,"project":p.project,"device":uid(),"origin":p.origin,"environment":p.environment}
    write(old,"profile.json",{"schema":1,"state_identity":list(private(p.state).identity),"service":{"name":p.service.name,"port":p.service.port},"server_ca_sha256":"a"*64,"client_ca_sha256":"b"*64,"owner_context":{k:scope[k] for k in ("owner","project","origin","environment")}})
    write(gen,"active.json",{"scope":scope,"certificate_sha256":"c"*64})
    old_state=mkdir(p.state/binding_id(scope));write(old_state,"scope.json",scope);write(old_state,"destination.json",{"root":str(exp.path),"identity":list(exp.identity)})
    for folder in ("attempts","mix-attempts","derived-masters","reservations","work"):mkdir(old_state.path/folder)
    sel=mkdir(old_state.path/"selections");media=mkdir(root/"originals")
    p.sources=[]
    for i,kind in enumerate(("video","video","audio","audio")):
        filename=str(i)+(".mp4" if kind=="video" else ".wav")
        path=media.path/filename
        path.write_bytes(bytes([i+1]));path.chmod(0o600)
        digest=hashlib.sha256(path.read_bytes()).hexdigest()
        selection=uid();p.sources.append((path,kind,digest,1))
        write(sel,selection+".json",{"selection_id":selection,"root":str(media.path),"identity":list(media.identity),"filename":filename,"kind":kind,"sha256":digest,"size_bytes":1})
        write(sel,selection+".registered",{"representation_id":uid(),"revision":1,"kind":kind,"role":"original","location_id":uid(),"sha256":digest,"size_bytes":1})
    with installation_lock(private(p.state)):pass
    return p,scope,old_state,sel
def guard_delta():
    cls=side.exact_class(physical)
    with tempfile.TemporaryDirectory() as d:
        root=Path(d).resolve();p,scope,old_state,sel=fixture(root,cls)
        before=snapshot(root)
        with installation_lock(private(p.state)):p.fresh()
        check(snapshot(root)==before and p.previous_device==scope["device"],"read only guard")
        print("H43_SESSION04_HISTORIC_LOCAL_LEDGER=PASS NO_WRITES=PASS",flush=True)
        for target in (p.folder,p.export):
            target.mkdir(mode=0o700)
            with installation_lock(private(p.state)):denied(p.fresh,"namespace04 exists")
            target.rmdir()
        for relative in ("attempts","mix-attempts","derived-masters","reservations","work"):
            marker=old_state.path/relative/"uncertain"
            marker.write_bytes(b"evidence")
            with installation_lock(private(p.state)):denied(p.fresh,"historical "+relative)
            marker.unlink()
        extra=mkdir(p.state/("e"*64));reserve=mkdir(extra.path/"reservations");write(reserve,"x.json",{"ref":{},"bytes":1})
        with installation_lock(private(p.state)):denied(p.fresh,"global unresolved reservation")
        (reserve.path/"x.json").unlink();reserve.path.rmdir();extra.path.rmdir()
        # Real begin guard only, before any namespace/credential construction.
        old_invite={"scope":scope,"invitation":"A"*43,"expires_at":int(time.time())+200}
        denied(lambda:p.begin(old_invite),"revoked device")
        next_scope={**scope,"device":uid()}
        inv={**old_invite,"scope":next_scope}
        new_state=mkdir(p.state/binding_id(next_scope))
        denied(lambda:p.begin(inv),"already present new scope")
        new_state.path.rmdir()
        seen=[]
        class CreationBoundary(Exception):pass
        def boundary(parent,name):
            seen.append((parent.path,name));raise CreationBoundary()
        env=cls.begin.__globals__
        with patch.dict(env,{"new_private":boundary,"window_anchors":lambda *a:True}):
            try:p.begin(inv)
            except CreationBoundary:pass
            else:raise AssertionError("new creation boundary not reached")
        check(seen==[(p.profiles.path,"h43-physical-04")] and snapshot(root)==before,"new namespace only, no mutation")
        print("H43_SESSION04_NAMESPACE_FENCE=PASS OLD_DEVICE_DENIED=PASS NEW_SCOPE_DENIED=PASS GLOBAL_RESERVATION_DENIED=PASS",flush=True)
    original={"close_at":10,"owner":"same","project":"same","sources":[{"sha256":"same"}],"anchors":{"same":"same"}}
    side.config_continuity(original,{**original,"close_at":20})
    for change in ({"close_at":9},{"owner":"changed"},{"project":"changed"},{"sources":[]},{"anchors":{}}):
        denied(lambda:side.config_continuity(original,{**original,"close_at":20,**change}),"configuration change")
    print("H43_SESSION04_CONFIG_ONLY_CUTOFF=PASS",flush=True)
if __name__=="__main__":
    assets_delta();guard_delta()
    print("H43_SESSION04_DELTA=PASS PAIRING=0 DSP=0 AV=0 WAN=0 PHYSICAL_WINDOWS=NOT_RUN",flush=True)
