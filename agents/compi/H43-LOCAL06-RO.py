"""RO local06: exact published MIX evidence. No network, job, credential key read or writes.
Only Windows ordinary user, existing format6 slot/config06, after operator confirms process exit.
Uses accredited recovery04 reader for read-only identity/inventory/lock, NOT its release04/main.
"""
import argparse
import ctypes
import hashlib
import hmac
import json
import secrets
import importlib.util
import os
from pathlib import Path
import stat
import sys
import time

SLOT="3cf66c47fe30da9dd4b4e09cd0eb4ca84c5ddf0ce0227089fa9a1503b254fe3b"
SEAL="e1fdf0c3773f329bed1da85f573400e5317287e9ee05382f6712b8e69d437c24"
CONFIG="8cdcf1a1e117fc25449dab063117071669c226d70077da65f2b71c13dc435a82"
READER="d9495293d14d8535d6993ecea55942cab169c90d50c8ea1cef36ca291317b7c5"
BASE_PY="4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a"
RECIPE="d31c955df128c49a5afff6dbb280eddd3030a536"
TREE="70251e04d7496a0adcc7b62f7a35c4d173786034"

class Stop(Exception):pass
def need(ok,code):
    if not ok:raise Stop(code)
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def plain(p):
    need(p.is_absolute() and p.resolve(strict=True)==p,"NONCANONICAL")
    for item in (p,*p.parents):
        st=item.lstat()
        need(not stat.S_ISLNK(st.st_mode) and not getattr(st,"st_file_attributes",0)&0x400,"REPARSE")
    return p

def load_reader(path):
    path=plain(path)
    need(path.is_file() and path.stat().st_size==31458 and sha(path)==READER,"READER_PIN")
    spec=importlib.util.spec_from_file_location("ro04_accredited",path)
    need(spec is not None and spec.loader is not None,"READER_IMPORT")
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    return mod

def verify_slot(a):
    need(sys.platform=="win32" and sys.flags.isolated and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and sys.version_info[:3]==(3,12,10)
         and not ctypes.windll.shell32.IsUserAnAdmin(),"ORDINARY_PRIVATE_INTERPRETER")
    exe=plain(Path(sys.executable).resolve());slot=exe.parents[2];root=slot.parent.parent
    need(slot.name==SLOT and slot.parent.name=="slots" and root.name=="MontaraV2Lab"
         and exe==slot/"venv/Scripts/python.exe" and Path(sys.prefix).resolve()==slot/"venv"
         and Path(sys._base_executable).resolve()==root/"runtime/python.exe"
         and sha(plain(root/"runtime/python.exe"))==BASE_PY,"INSTALLATION")
    need(not a.reader.is_relative_to(slot) and not a.reader.is_relative_to(root/"state"),"READER_STAGING")
    old=load_reader(a.reader)
    seal=plain(slot/"installed.json");manifest=plain(slot/"manifest.json")
    need(sha(seal)==SEAL and sha(manifest)==SLOT,"SEAL")
    import json
    s=json.loads(seal.read_bytes(),object_pairs_hook=old.pairs)
    m=json.loads(manifest.read_bytes(),object_pairs_hook=old.pairs)
    need(s["format"]==m["format"]==6 and s["manifest_sha256"]==SLOT
         and m["recipe_commit"]==RECIPE and m["recipe_tree"]==TREE
         and m["layout"]=="short-v1" and m["compatibility"]["owner_journal"]=="intent-v1","FORMAT")
    # Same already accredited inventory reader; no adapter/worker admission or ABI rerun.
    old.verify_inventory(slot,s)
    app=slot/"app"
    sys.path[:0]=[str(app/p) for p in ("companion_h3_3","companion_h3_2","companion_h4_2","av_h4_2","h43")]
    import native_fs
    need(Path(native_fs.__file__).resolve()==app/"companion_h3_2/native_fs.py","MODULE_ORIGIN")
    old.verify_inventory(slot,s,native_fs)
    ro=old.ReadOnly(native_fs)
    ro.directory(root);ro.directory(root/"state");ro.directory(slot)
    native_fs.verify_private(a.reader)
    need(a.config.parent==root/"h43-trust" and sha(plain(a.config))==CONFIG,"CONFIG06_PIN")
    cfg=ro.record(a.config)
    need(cfg["schema"]==2 and cfg["mode"]=="initial" and cfg["platform"]=="win32"
         and cfg["environment"]=="h43-physical","CONFIG06_MODE")
    return old,ro,root,cfg

def local_evidence(root,cfg,ro):
    # Caller holds the EXISTING lock. Never call NativePhysical(), selected(),
    # _finish(), State(), or any remote client. The old cutoff is historical.
    from client import uuid4_value,remote_service_option,validate_scope
    from lifecycle import private,read,pending_owner_intents,ensure_idle_reservations
    from credentials import CredentialProfile,private_bytes
    from pairing import load_scope
    from integrated_state import IntegratedState
    from mix_session import exact_receipt
    from physical import checked_sources
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    association=cfg["association_id"]
    need(uuid4_value(association),"ASSOCIATION")
    install=root/"state";folder=root/"wan-profiles"/association
    export=root/("export-"+association);trust=root/"h43-trust"
    ro.directory(folder);ro.directory(export);ro.directory(trust)
    need(ro.names(folder)=={"profile.json","g00000001"},"PROFILE_GENERATION")
    for name in ("server-ca.pem","client-ca.pem"):
        p=trust/name
        need(ro.exists(p) and p.is_file() and sha(p)==cfg["anchors"][name]["pem_sha256"],"CA_PIN")
        ca=x509.load_pem_x509_certificate(p.read_bytes())
        need(ca.fingerprint(hashes.SHA256()).hex()==cfg["anchors"][name]["der_sha256"],"CA_DER")
    service=remote_service_option(cfg["service_name"],cfg["service_port"],cfg.get("pilot_endpoint"))
    profile=CredentialProfile(folder,install,trust/"server-ca.pem",trust/"client-ca.pem",service)
    previous,pending,count,anchor,required,resolution=profile._history()
    need(previous is not None and pending is None and resolution is None and count==1,"PROFILE_FENCE")
    gen,req,active=previous;scope=validate_scope(req["scope"])
    need(gen.path==folder/"g00000001" and required==scope and active["scope"]==scope
         and all(scope[k]==cfg[k] for k in ("owner","project","origin","environment")),"SCOPE06")
    issued=read(gen,"issued.json")
    cert=x509.load_pem_x509_certificate(private_bytes(gen,"device.crt",8192))
    issuer=x509.load_pem_x509_certificate((trust/"client-ca.pem").read_bytes())
    cert.verify_directly_issued_by(issuer)
    leaf=cert.fingerprint(hashes.SHA256()).hex()
    expires=int(cert.not_valid_after_utc.timestamp());now=int(time.time())
    need(leaf==anchor==issued["certificate_sha256"]==active["certificate_sha256"]
         and issued["scope"]==scope and issued["expires_at"]==expires
         and load_scope(gen.path,gen.path/"device.crt")==scope,"LEAF_SCOPE")
    # Do NOT read private key or CSR/confirmation secret. Full credential
    # selection and remote liveness must be checked in a future admitted window.
    key=gen.path/"device.key"
    need(ro.exists(key) and key.is_file(),"KEY_PRESENT")
    validity="VALID" if int(cert.not_valid_before_utc.timestamp())<=now<expires else "NOT_VALID"
    state=IntegratedState.open_existing(install,scope)
    rows=state.reopen_originals(checked_sources(cfg["sources"]),export)
    need(len(rows)==4,"ORIGINALS")
    originals=[]
    fields=("representation_id","location_id","revision","sha256","size_bytes","kind")
    for name in sorted(ro.names(state.selections.path)):
        if name.endswith(".registered"):
            row=read(state.selections,name)
            originals.append({k:row[k] for k in fields})
    originals.sort(key=lambda row:row["representation_id"])
    need(len(originals)==4 and
         [{k:v for k,v in x.items() if k!="location_id"} for x in originals]==
         sorted(rows,key=lambda x:x["representation_id"]),"ORIGINAL_REGISTRY")
    mixes=ro.names(state.mixes.path)
    need(len(mixes)==1 and all(uuid4_value(x) for x in mixes),"EXACT_MIX_COUNT")
    attempt=next(iter(mixes));run=state.mix_root(attempt);rec=state.mix_record(run)
    env=rec["envelope"];plan=env["snapshot"];ref=rec["ref"]
    need(read(run,"attempt.json")["layout"]=="short-v1" and ref["id"]==attempt
         and ref["generation"]==1,"MIX_LAYOUT")
    # The two original stems in the envelope must be the exact selected audio.
    stems={x["representation_id"]:(x["sha256"],x["size_bytes"]) for x in rows if x["kind"]=="audio"}
    need(len(env["sources"])==2 and
         {x["representation_id"]:(x["sha256"],x["size_bytes"]) for x in env["sources"]}==stems,"MIX_STEMS")
    started=read(run,"started.json");verified=read(run,"verified.json")
    need(started=={"ref":ref,"location_id":verified["location_id"],"worker_identity":verified["worker_identity"]}
         and set(verified)=={"manifest","location_id","worker_identity"}
         and not os.path.lexists(run.path/"failure.json") and not os.path.lexists(run.path/"stopped.json"),"VERIFIED")
    worker=private(state.mix_workspace(run).path/"worker")
    manifest=verified["manifest"]
    need(list(worker.identity)==verified["worker_identity"] and read(worker,"master-manifest.json")==manifest,"WORKER_MANIFEST")
    receipt=read(run,"receipt.json");binding=exact_receipt(rec,verified,receipt)
    rep=binding["representation_id"]
    need(ro.names(state.derived.path)=={rep+".json"},"DERIVED_COUNT")
    derived=read(state.derived,rep+".json")
    need(derived=={"scope":scope,"ref":ref,"binding":binding,"receipt":receipt,"manifest":manifest,
                   "plan":plan,"worker_identity":verified["worker_identity"]},"DERIVED_RECORD")
    # Reuse sealed registry: exact layout/identity, hash/size, manifest/PCM header.
    # No decoder, playback, new master, mixer or meter execution.
    state.registry([{**{k:binding[k] for k in ("representation_id","sha256","size_bytes")},
                     "kind":"audio","role":"derived-master","revision":1,"mix_binding":binding,
                     "catalog_location_ids":[receipt["location"]["id"]]}])
    res=state.reservations
    need(ro.names(res.path)=={attempt+".json",attempt+".released"},"RESERVATION_COUNT")
    reservation=read(res,attempt+".json")
    need(set(reservation)=={"ref","bytes"} and reservation["ref"]==ref
         and type(reservation["bytes"]) is int and reservation["bytes"]>0
         and read(res,attempt+".released")=={"reason":"published"},"PUBLISHED")
    journal=private(state.root.path/"owner-intents");request=rec["request_id"]
    need(ro.names(journal.path)=={request+s for s in (".json",".job",".ref",".done")},"OWNER_JOURNAL_COUNT")
    need(read(journal,request+".json")=={"scope":scope,"operation":"mix","request_id":request,
              "revision":plan["mix_revision_id"],"digest":env["snapshot_sha256"]}
         and read(journal,request+".job")==ref["job_id"] and read(journal,request+".ref")==ref
         and read(journal,request+".done")=={"ref":ref,"state":"succeeded"},"OWNER_DONE")
    need(not pending_owner_intents(state.root),"PENDING_OWNER")
    ensure_idle_reservations(state.install)
    need(not ro.names(state.attempts.path) and not ro.names(state.work.path)
         and not ro.names(export),"LOCAL_EXPORT_ABSENT")
    # Only for a later explicitly agreed private comparison, never print IDs.
    return {"scope":scope,"ref":ref,"request_id":request,"plan":plan,
            "envelope_sha256":rec["envelope_sha256"],"binding":binding,"manifest":manifest,
            "receipt":receipt,"originals":originals,"fingerprint":leaf,"expires_at":expires,
            "leaf_validity":validity,"leaf_remaining_s":max(0,expires-now)}

def private_token(evidence,key):
    # Correlation only; no server authentication or authorization to mutate.
    # The caller transfers this token only in a private, uncaptured TTY.
    need(type(key) is bytes and len(key)==32,"COMPARE_KEY")
    identity={**{k:evidence["scope"][k] for k in ("owner","project","device")},
              "fingerprint":evidence["fingerprint"],"expires_at":evidence["expires_at"]}
    values={"identity":identity,"receipt":evidence["receipt"],"manifest":evidence["manifest"],
            "originals":sorted(evidence["originals"],key=lambda x:x["representation_id"])}
    def tag(v):
        raw=json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
        return hmac.new(key,raw,hashlib.sha256).hexdigest()
    return {"key":key.hex(),**{k:tag(v) for k,v in values.items()},"recipe":None}

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--config",required=True,type=Path)
    parser.add_argument("--reader",required=True,type=Path)
    parser.add_argument("--process-exit-observed",required=True,choices=["YES"])
    parser.add_argument("--private-token",action="store_true")
    a=parser.parse_args()
    if a.private_token:
        need(all(x.isatty() for x in (sys.stdin,sys.stdout,sys.stderr)),"PRIVATE_TTY")
        need(input("Consola privada SIN captura ni registro? Escribe PRIVADO: ")=="PRIVADO","PRIVATE_TTY_APPROVAL")
    old,ro,root,cfg=verify_slot(a)
    with old.lock_existing(root/"state",ro.native):
        evidence=local_evidence(root,cfg,ro)
    print("H43_LOCAL06_RO=PASS ORIGINALS=4 MIX_PUBLISHED=1 OWNER_DONE=1 MASTER_REHASH=1 "
          "LOCAL_EXPORT=0 GLOBAL_IDLE_RESERVATIONS=1 LEAF="+evidence["leaf_validity"]+
          " LEAF_REMAINING_S="+str(evidence["leaf_remaining_s"])+
          " CORE_CORRELATION="+("PENDING_PRIVATE_COMPARISON" if a.private_token else "NOT_AVAILABLE")+
          " FRAME_RECIPE=SERVER_ONLY NO_NETWORK NO_MUTATION",flush=True)
    if a.private_token:
        # Never pass this JSON through chat, connector, log, file or arguments.
        print(json.dumps(private_token(evidence,secrets.token_bytes(32)),sort_keys=True,separators=(",",":")),flush=True)

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt) as exc:
        # Fixed local code or exception class, never raw metadata or traceback.
        print("H43_LOCAL06_RO=STOP "+(str(exc) if isinstance(exc,Stop) else type(exc).__name__)+
              " PRESERVE NO_RETRY",flush=True)
        raise SystemExit(1) from None
