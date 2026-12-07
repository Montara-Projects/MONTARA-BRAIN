"""H4.3 Session03 only: bounded pre-effect INIT wait, no slot mutation.
Run as verified ASCII stdin with the existing sealed interpreter (-I -B).
No install, build, download, new profile authority or automatic retry.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys

MANIFEST="b11b73e15d317f3afed457f47f57470ebf6977525c1887e4f02f4e71ad82d73a"
SEAL="05cf6a600ec5808f02ba464c680aa523e140a9b3cb9311d7048de27eb8d171c4"
WAIT_MS=120000

def need(ok,message):
    if not ok:raise RuntimeError(message)

def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def once(data,old,new):
    need(data.count(old)==1,"exact local donor")
    return data.replace(old,new)

def derive_assets(assets,old_digest):
    """Derive only the pre-effect UI, recalculate the existing CSP hash."""
    need(set(assets)=={"/"},"exact single local asset")
    html,ctype=assets["/"]
    need(ctype=="text/html; charset=utf-8" and html.count(b"<script>")==1 and html.count(b"</script>")==1,"local HTML")
    prefix,tail=html.split(b"<script>")
    script,suffix=tail.split(b"</script>")
    need(base64.b64encode(hashlib.sha256(script).digest()).decode()==old_digest,"original CSP digest")
    script=once(script,b'let integrated=null,localPlayer=null;',
                b'let integrated=null,localPlayer=null;\nlet handoffUntil=0,linkUntilMs=0;')
    script=once(script,b'const remaining=data.body.link_until*1000-Date.now();',
                b'linkUntilMs=data.body.link_until*1000;\n    const remaining=linkUntilMs-Date.now();')
    script=once(script,b'phase="handshake";let tries=0;',
                b'phase="handshake";let tries=0;\n  const budget=Math.min(120000,linkUntilMs-Date.now());\n  if(budget<=0){stop(new LocalStop("PROBE_WINDOW",phase));return;}\n  handoffUntil=performance.now()+budget;')
    script=once(script,b'if(++tries>30||popup.closed){stop(new LocalStop("HANDOFF_TIMEOUT",phase));return;}',
                b'if(Date.now()>=linkUntilMs){stop(new LocalStop("PROBE_WINDOW",phase));return;}\n      if(performance.now()>=handoffUntil||++tries>120||popup.closed){stop(new LocalStop("HANDOFF_TIMEOUT",phase));return;}')
    script=once(script,b'if(m.type==="ready"&&phase==="handshake"&&fields(m.body,[])){',
                b'if(m.type==="ready"&&phase==="handshake"&&fields(m.body,[])){\n      if(Date.now()>=linkUntilMs){stop(new LocalStop("PROBE_WINDOW",phase));return;}\n      if(performance.now()>=handoffUntil){stop(new LocalStop("HANDOFF_TIMEOUT",phase));return;}')
    prefix=once(prefix,b'>Vincular con Montara</button>',b'>Abrir Stage (sesion ya autenticada)</button>')
    need(b"</script" not in script.lower() and b"\r" not in script,"derived script")
    return {"/":(prefix+b"<script>"+script+b"</script>"+suffix,ctype)},base64.b64encode(hashlib.sha256(script).digest()).decode()

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--config",required=True,type=Path)
    parser.add_argument("--config-sha256",required=True)
    parser.add_argument("--approval",required=True)
    parser.add_argument("--preauthenticated-same-browser",action="store_true")
    a=parser.parse_args()
    need(a.approval=="FER_APPROVED_H43_PHYSICAL_SESSION" and a.preauthenticated_same_browser,"attended Session03 only after same-profile authentication")
    need(sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode,"sealed Windows interpreter")
    exe=Path(sys.executable).resolve()
    slot_dir=exe.parents[2]
    need(slot_dir.name==MANIFEST and exe==slot_dir/"venv/Scripts/python.exe" and slot_dir.parent.name=="slots","exact installed slot")
    seal=slot_dir/"installed.json"
    need(sha(seal)==SEAL,"sealed inventory")
    record=json.loads(seal.read_bytes())
    for name in ("venv/Scripts/python.exe","app/h43/slot_runtime.py","app/h43/physical.py",
                 "app/companion_h4_2/composition.py","app/h41/local.js"):
        need(sha(slot_dir/name)==record["files"][name]["sha256"],"sealed entry identity")
    sys.path.insert(0,str(slot_dir/"app/h43"))
    import slot_runtime as slot
    need(Path(slot.__file__).resolve()==slot_dir/"app/h43/slot_runtime.py","slot import origin")
    adapter,worker=slot.preflight(MANIFEST,seal_sha=SEAL)
    from physical import NativePhysical,private_file,run
    import composition
    from lifecycle import installation_lock,private
    config=a.config
    private_file(config)
    need(config.parent==slot.ROOT/"h43-trust" and config.stat().st_size<=65536 and
         slot.sha(config)==a.config_sha256,"private approved configuration")
    accepted=composition.accepted_bridge(slot.APP/"h41")
    p=NativePhysical(accepted,root=slot.ROOT,config=slot.read(config))
    with installation_lock(private(p.state)):
        p.fresh()
    print("H43_SESSION03_PRE_EFFECTS_FRESH=PASS; HANDOFF_MAX_SECONDS=120; INVITATION_TTL=UNCHANGED",flush=True)
    original=composition.local_assets
    def bounded(h41,local,origin,*,native_platform=None,source_labels=None):
        need(native_platform=="win32" and h41==slot.APP/"h41" and local==slot.APP/"companion_h4_2" and origin==p.origin,"exact session-only derivation")
        return derive_assets(*original(h41,local,origin,native_platform=native_platform,source_labels=source_labels))
    composition.local_assets=bounded
    try:
        # The existing run invokes composition.loopback_server, which calls
        # only this in-process derivation. All pairing/AV remains sealed.
        run(p,accepted,adapter,worker,slot.APP/"h41",slot.APP/"companion_h4_2")
    finally:
        composition.local_assets=original

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        print("H43_SESSION03_STOP="+type(exc).__name__+"; PRESERVE; NO_RETRY; CONSULT_OWNER",flush=True)
        raise SystemExit(1) from None
