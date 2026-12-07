#!/usr/bin/env python3
"""Read only terminal snapshot after-recovery04; operator-mediated HMAC correlation, not a Core signature."""
import fcntl,hashlib,hmac,json,os,stat,sys,termios,select
from pathlib import Path
from contextlib import ExitStack
from uuid import UUID

DEPENDENCY_SHA="ad0f233e5c6edcd9e66164637b26b6c3e2680451f7488ff2cf9e1515b125f984"
DEPENDENCY_BYTES=43462
APPROVAL="FER_JM_H43_TERMINAL_PROOF04_RO_APPROVED"
AUTHORITY="after-recovery04-operator-v1"
def need(ok):
    if not ok:raise ValueError("guard")
def load_recovery(path):
    # Only the existing exact, independently tested adapter, imported without entrypoint.
    s=path.lstat()
    need(path.resolve()==path and stat.S_ISREG(s.st_mode) and s.st_uid==0 and
         stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and s.st_size==DEPENDENCY_BYTES)
    raw=path.read_bytes()
    need(len(raw)==DEPENDENCY_BYTES and hashlib.sha256(raw).hexdigest()==DEPENDENCY_SHA)
    ns={"__name__":"proof04_helpers","__file__":str(path)}
    exec(compile(raw,str(path),"exec"),ns)
    return ns
def proof(db,key,h):
    need(type(key) is bytes and len(key)==32)
    h["integrity"](db)
    h["image"](db) # exact set of schema12 tables; no data exported
    info=h["summarize"](db);n=info["counts"];q=info["ledger_counts"]
    need(all(q[k]==0 for k in h["QUIET"]) and n["companion_grants"]==0 and q["receipts"]==0)
    need(n["accounts"]==n["projects"]==n["oidc_identities"]==1)
    need(n["mix_revisions"]==2 and n["lifecycle_originals"]==n["assets"]==n["representations"]==8)
    need(info["original_kinds"]=={"audio":4,"video":4} and all(info["flags"].values()))
    need(n["jobs"]==n["tasks"]==n["attempts"]==n["mix_tasks"]==n["companion_tasks"]==n["channel_assignments"]==n["companion_deliveries"]==1)
    need(all(n[k]==0 for k in ("recipe_revisions","recipe_inputs","export_snapshots","artifact_publications")))
    only=h["only"];one=h["one"];digest=h["digest"]
    ref=h["exact_ref"](db);need(ref["state"]=="cancelled")
    project,owner,_=h["scope"](db)
    r1,r2=db.execute("SELECT id,project_id,revision,parent_id,device_id,plan,plan_sha256 FROM mix_revisions ORDER BY revision").fetchall()
    need(r1[1]==r2[1]==project and r1[2:4]==(1,None) and r2[2:4]==(2,r1[0]) and r1[4]!=r2[4]==ref["device"])
    device=ref["device"]
    dev=only(db,"SELECT owner_id,project_id,origin,environment,revoked FROM channel_devices WHERE id=?",(device,))
    need(dev[:2]==(owner,project) and dev[3:]==("h43-physical",1))
    fp,expiry,retired=only(db,"SELECT fingerprint,expires,revoked FROM channel_credentials WHERE device_id=?",(device,))
    need(retired==1 and only(db,"SELECT expires FROM remote_issued_keys WHERE fingerprint=?",(fp,))==(expiry,))
    need(only(db,"SELECT owner_id,project_id,confirmed,previous_fingerprint,certificate_sha256 FROM remote_invitations WHERE device_id=?",(device,))==(owner,project,1,None,fp))
    need(all(one(db,"SELECT count(*) FROM "+t+" WHERE fingerprint=?",(fp,))==0 for t in ("channel_nonces","lifecycle_nonces")))
    need(all(one(db,"SELECT count(*) FROM lifecycle_originals WHERE device_id=?",(d,))==4 for d in (r1[4],device)))
    for r in (r1,r2):
        plan=json.loads(r[5]);need(digest(plan)==r[6] and plan["mix_revision_id"]==r[0] and len(plan["tracks"])==2)
    plan=json.loads(r2[5])
    need(plan["schema"]==1 and plan["profile"]=="mix-pcm-lab-v1" and plan["sample_rate"]==48000)
    sources=[]
    for track in plan["tracks"]:
        rep=track["representation_id"]
        sha,size,revision,kind,loc=only(db,"SELECT r.sha256,r.size_bytes,r.revision,a.kind,l.location_id FROM representations r JOIN assets a ON a.id=r.asset_id JOIN lifecycle_originals l ON l.representation_id=r.id WHERE r.id=? AND l.device_id=? AND a.project_id=?",(rep,device,project))
        need((sha,size,revision,kind)==(track["sha256"],track["size_bytes"],1,"audio"))
        sources.append({"representation_id":rep,"sha256":sha,"size_bytes":size,"revision":revision,"kind":kind,"role":"original","catalog_location_ids":[loc]})
    need(len({x["representation_id"] for x in sources})==2)
    job,task,attempt=ref["job"],ref["task"],ref["attempt"]
    request=only(db,"SELECT request_key FROM jobs WHERE id=?",(job,))[0]
    need(only(db,"SELECT attempt_id,device_id,request_id FROM channel_assignments")== (attempt,device,request))
    need(only(db,"SELECT task_id FROM companion_tasks")== (task,))
    a,req,raw,receipt,loc=only(db,"SELECT attempt_id,request_id,envelope,receipt,location_id FROM companion_deliveries")
    need((a,req,receipt,loc)==(attempt,request,None,None))
    scope={"owner":owner,"device":device,"origin":dev[2],"environment":dev[3],"project":project,"job":job,"task":task,"attempt":attempt,"generation":1,"operation":"mix"}
    envelope=json.loads(raw)
    need(envelope=={"schema":1,"protocol":1,"capability":"mix.pcm.v1","profile":plan["profile"],"scope":scope,
                    "request_id":request,"snapshot_sha256":r2[6],"snapshot":plan,"sources":sources,"max_candidate_bytes":32*1024**2})
    short={"job_id":job,"attempt_id":attempt,"generation":1}
    full={**short,"owner":owner,"project":project,"device":device,"task_id":task,"request_id":request,"mix_revision_id":r2[0],"mix_plan_sha256":r2[6]}
    def tag(obj):
        raw=json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
        return hmac.new(key,raw,hashlib.sha256).hexdigest()
    return {"schema":1,"authority":AUTHORITY,"state":"cancelled","device_revoked":True,"grants":0,
            "ref":tag(short),"full":tag(full),"envelope":tag({"envelope_sha256":digest(envelope)})}
def tty_key(fd):
    need(os.isatty(fd));old=termios.tcgetattr(fd);new=list(old)
    need(old[3]&termios.ICANON)
    new[3]&=~(termios.ECHO|termios.ECHONL)
    try:
        termios.tcsetattr(fd,termios.TCSAFLUSH,new)
        os.write(fd,b"Clave temporal privada hex64 (no chat): ")
        need(bool(select.select([fd],[],[],120)[0]))
        raw=os.read(fd,256)
        need(raw.endswith(b"\n") and len(raw)==65)
        key=raw[:-1].decode("ascii");need(all(c in "0123456789abcdef" for c in key))
        return bytes.fromhex(key)
    finally:
        termios.tcsetattr(fd,termios.TCSADRAIN,old);os.write(fd,b"\n")
def main():
    phase="AUTHORIZATION"
    try:
        need(os.geteuid()==0 and sys.flags.optimize==0 and len(sys.argv)==3 and sys.argv[2]==APPROVAL)
        h=load_recovery(Path(sys.argv[1]))
        fd=os.open("/dev/tty",os.O_RDWR|os.O_NOCTTY)
        try:
            phase="PRIVATE_INPUT";key=tty_key(fd)
            phase="CLOSED"
            lock=Path("/run/lock/montara-wan-web.lock");need(lock.resolve()==lock)
            with os.fdopen(os.open(lock,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as lk:
                st=os.fstat(lk.fileno());need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1)
                fcntl.flock(lk,fcntl.LOCK_EX|fcntl.LOCK_NB);h["closed"]()
                phase="SNAPSHOT"
                bk=h["BK"];d=bk/"after-recovery04";c=h["C"]
                for path in (bk,d,d/"authority",c/"pins"):h["directory"](path,0)
                need(set(x.name for x in d.iterdir())=={"core.sqlite","authority","snapshot.json"})
                need(set(x.name for x in (d/"authority").iterdir())=={"authority.json"})
                # Only metadata of CA backup; do not read key or authority contents.
                h["regular"](d/"authority/authority.json",0,65536)
                pinraw=h["read_private"](c/"pins/authority-db.json",0)
                pin=json.loads(pinraw);identity=pin["db_identity"];ca=pin["client_ca_sha256"]
                need(pin["environment"]=="h43-physical" and type(identity) is list and len(identity)==2 and all(type(v) is int and v>=0 for v in identity))
                mraw=h["read_private"](d/"snapshot.json",0,8192)
                m=h["manifest"](d/"snapshot.json",0,identity,ca,"after");need(m["quiescent"])
                with ExitStack() as stack:
                    db,st=h["open_ro"](stack,d/"core.sqlite",0)
                    need(h["logical"](db)==m["logical_sha256"] and h["counts"](db)==m["counts"])
                    phase="TERMINAL"
                    obj=proof(db,key,h)
                h["check_ro"](d/"core.sqlite",0,st)
                need(h["read_private"](d/"snapshot.json",0,8192)==mraw and h["read_private"](c/"pins/authority-db.json",0)==pinraw)
                h["closed"]()
                phase="PRIVATE_OUTPUT"
                # Never put proof/key in stdout, CI, journal, GitHub or chat. Operator terminal only.
                raw=json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")
                os.write(fd,b"PROOF_PRIVADA_NO_CHAT="+raw+b"\n")
                print("H43_TERMINAL_PROOF04=PASS_READ_ONLY SNAPSHOT_TERMINAL_EXACT=1 NO_WAN NO_MUTATION",flush=True)
        finally:os.close(fd)
        return 0
    except BaseException as exc:
        print("H43_TERMINAL_PROOF04=STOP phase="+phase+" kind="+type(exc).__name__+" PRESERVE NO_RETRY",flush=True)
        return 1
if __name__=="__main__":sys.exit(main())
