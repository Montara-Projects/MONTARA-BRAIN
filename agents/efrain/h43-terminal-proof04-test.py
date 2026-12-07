"""Offline recovery differential: exact full table images on synthetic DDL12. No real host."""
import hashlib,json,sqlite3
from pathlib import Path
from uuid import uuid4
p=Path("agents/efrain/H43-RECOVERY04-OFFLINE.py");ns={"__name__":"testonly"}
exec(compile(p.read_text(),str(p),"exec"),ns)
schema={};exec(Path("agents/efrain/h43-terminal-proof04-schema-qa.py").read_text(),schema)
c=sqlite3.connect(":memory:");c.execute("PRAGMA foreign_keys=ON")
for ddl in schema["_mix_schema"](True):c.execute(ddl)
c.execute("PRAGMA user_version=12")
def u():return str(uuid4())
owner,project,d1,d2=u(),u(),u(),u()
origin="https://example.invalid";env="h43-physical"
c.execute("INSERT INTO accounts VALUES(?)",(owner,))
c.execute("INSERT INTO projects VALUES(?,?,?)",(project,owner,"H4.3 Stage ensayo físico"))
c.execute("INSERT INTO oidc_identities VALUES(?,?,?)",("https://accounts.google.com","synthetic",owner))
c.execute("INSERT INTO pairing_scope VALUES(1,?,?)",(origin,env))
c.execute("INSERT INTO lifecycle_clock VALUES(1,0)")
def device(dev,retired,char):
    fp=char*64
    c.execute("INSERT INTO channel_devices VALUES(?,?,?,?,?,?)",(dev,owner,project,origin,env,retired))
    c.execute("INSERT INTO channel_credentials VALUES(?,?,?,?)",(fp,dev,100,retired))
    c.execute("INSERT INTO remote_issued_keys VALUES(?,?,?)",(fp,chr(ord(char)+2)*64,100))
    c.execute("INSERT INTO remote_invitations(code_hash,owner_id,session_hash,project_id,device_id,expires,certificate_sha256,confirmed) VALUES(?,?,?,?,?,?,?,1)",(chr(ord(char)+4)*64,owner,"d"*64,project,dev,50,fp))
    tracks=[];sources=[]
    for i,kind in enumerate(("video","video","audio","audio")):
        asset,rep,loc,selection=u(),u(),u(),u();sha=str(i)*64;size=i+1
        c.execute("INSERT INTO assets VALUES(?,?,?)",(asset,project,kind))
        c.execute("INSERT INTO representations VALUES(?,?,1,?,?)",(rep,asset,sha,size))
        c.execute("INSERT INTO lifecycle_originals VALUES(?,?,?,?)",(loc,rep,dev,selection))
        if kind=="audio":
            tracks.append({"representation_id":rep,"sha256":sha,"size_bytes":size,"offset_samples":0,"role":"bass","fader_db":0,"mute":False})
            sources.append({"representation_id":rep,"sha256":sha,"size_bytes":size,"revision":1,"kind":"audio","role":"original","catalog_location_ids":[loc]})
    return sorted(tracks,key=lambda x:x["representation_id"]),sorted(sources,key=lambda x:x["representation_id"])
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"))
def save(dev,rev,parent,tracks):
    mix=u();plan={"schema":1,"profile":"mix-pcm-lab-v1","mix_revision_id":mix,"song_start_sample":0,"sample_count":288000,"sample_rate":48000,"tracks":tracks,"mixer_revision":"f15ff91c1b80fc5f157099dcd9451d958d553ae6","wrapper_revision":"7113fd2801558cc31bf9b2c1bfab360c7faa40ca","master_policy":"v1-automatic-no-reference-target-minus15"}
    dg=ns["digest"](plan)
    c.execute("INSERT INTO mix_revisions VALUES(?,?,?,?,?,?,?)",(mix,project,rev,parent,dev,canon(plan),dg))
    return mix,plan,dg
tracks1,_=device(d1,1,"a")
r1,_,_=save(d1,1,None,tracks1)
c.commit();old=sqlite3.connect(":memory:");c.backup(old)
tracks2,sources=device(d2,0,"b")
r2,plan,dg=save(d2,2,r1,tracks2)
job,task,attempt=u(),u(),u();key="synthetic-key"
c.execute("INSERT INTO jobs(id,project_id,request_key,state,generation) VALUES(?,?,?,'running',1)",(job,project,key))
c.execute("INSERT INTO tasks VALUES(?,?, 'mix',NULL,'running')",(task,job))
c.execute("INSERT INTO attempts VALUES(?,?,?,1,'running')",(attempt,job,task))
c.execute("INSERT INTO companion_tasks VALUES(?)",(task,))
c.execute("INSERT INTO mix_tasks(task_id,mix_revision_id) VALUES(?,?)",(task,r2))
c.execute("INSERT INTO channel_assignments VALUES(?,?,?)",(attempt,d2,key))
def check(want):
    before=ns["logical"](c);out=ns["correlate04"](old,c,80)
    assert out["classification"]==want and ns["logical"](c)==before
    assert out["exact_chain_match"] and not out["dsp_proven"] and not out["cancel_authorized"]
    serialized=json.dumps(out)
    assert all(v not in serialized for v in (owner,project,d1,d2,r1,r2,job,task,attempt,key,dg))
    return out
check("RUNNING_ASSIGNED_NO_DELIVERY")
scope={"owner":owner,"device":d2,"origin":origin,"environment":env,"project":project,"job":job,"task":task,"attempt":attempt,"generation":1,"operation":"mix"}
envelope={"schema":1,"protocol":1,"capability":"mix.pcm.v1","profile":plan["profile"],"scope":scope,"request_id":key,"snapshot_sha256":dg,"snapshot":plan,"sources":sources,"max_candidate_bytes":32*1024**2}
c.execute("INSERT INTO companion_deliveries(attempt_id,request_id,envelope) VALUES(?,?,?)",(attempt,key,canon(envelope)))
check("RUNNING_DELIVERY_SEALED_NO_RECEIPT")
c.execute("INSERT INTO companion_grants VALUES(?,?, 'execute',70,0)",("1"*64,attempt))

# Reconciled physical case: expired execute grant only; two devices, R1/R2.
c.execute("INSERT INTO channel_nonces VALUES(?,?)",("b"*64,"n2"))
c.execute("INSERT INTO lifecycle_nonces VALUES(?,?,?)",("b"*64,"n2",10))
c.execute("INSERT INTO channel_nonces VALUES(?,?)",("a"*64,"old-nonce"))
c.execute("INSERT INTO lifecycle_nonces VALUES(?,?,?)",("a"*64,"old-nonce",9))
c.commit()
ref=ns["expect_initial"](old,c,80)
baseline=ns["image"](c);dg=ns["logical"](c)
assert ref=={"owner":owner,"job":job,"task":task,"attempt":attempt,"device":d2,"state":"running"}
assert ns["logical"](c)==dg
def denied(fn):
    try:fn()
    except ValueError:return
    raise AssertionError("incorrectly accepted")
denied(lambda:ns["verify_phase"](c,baseline,ref,"cancel"))
denied(lambda:ns["expect_initial"](old,c,60))
# Model only authoritative API outcomes already proven by Archi. SQL writes here
# are fixture-only, not production implementation.
c.execute("UPDATE jobs SET state='cancelled' WHERE id=?",(job,))
c.execute("UPDATE tasks SET state='cancelled' WHERE id=?",(task,))
c.execute("UPDATE attempts SET state='cancelled' WHERE id=?",(attempt,))
cancel_digest=ns["verify_phase"](c,baseline,ref,"cancel")
assert cancel_digest!=dg
assert c.execute("SELECT count(*) FROM companion_grants").fetchone()==(1,)
denied(lambda:ns["verify_phase"](c,baseline,ref,"revoke"))
c.commit()
# Unexpected changes between cancel and revoke, including same counts, fail.
c.execute("UPDATE mix_revisions SET plan_sha256=? WHERE id=?",("0"*64,r1))
denied(lambda:ns["verify_phase"](c,baseline,ref,"cancel"));c.rollback()
c.execute("UPDATE jobs SET request_key='wrong'")
denied(lambda:ns["verify_phase"](c,baseline,ref,"cancel"));c.rollback()
c.execute("DELETE FROM companion_grants")
denied(lambda:ns["verify_phase"](c,baseline,ref,"cancel"));c.rollback()
# Exact retire delta, only new device, preserve older nonces and full history.
c.execute("UPDATE channel_devices SET revoked=1 WHERE id=?",(d2,))
c.execute("UPDATE channel_credentials SET revoked=1 WHERE device_id=?",(d2,))
c.execute("DELETE FROM companion_grants WHERE attempt_id=?",(attempt,))
for t in ("channel_nonces","lifecycle_nonces"):
    c.execute("DELETE FROM "+t+" WHERE fingerprint=?",("b"*64,))
after_digest=ns["verify_phase"](c,baseline,ref,"revoke")
assert after_digest!=cancel_digest
assert c.execute("SELECT count(*) FROM mix_revisions").fetchone()==(2,)
assert c.execute("SELECT count(*) FROM lifecycle_originals").fetchone()==(8,)
assert c.execute("SELECT count(*) FROM companion_deliveries").fetchone()==(1,)
assert c.execute("SELECT count(*) FROM channel_nonces").fetchone()==(1,)
c.commit()
c.execute("DELETE FROM channel_nonces");denied(lambda:ns["verify_phase"](c,baseline,ref,"revoke"));c.rollback()
c.execute("UPDATE attempts SET generation=2");denied(lambda:ns["verify_phase"](c,baseline,ref,"revoke"));c.rollback()
c.execute("UPDATE companion_deliveries SET envelope='{}'");denied(lambda:ns["verify_phase"](c,baseline,ref,"revoke"));c.rollback()
c.execute("UPDATE remote_invitations SET expires=expires+1");denied(lambda:ns["verify_phase"](c,baseline,ref,"revoke"));c.rollback()

# Reuse existing fixture terminal; no root/host, no invocation of either main.
import hmac
p=Path("agents/efrain/H43-TERMINAL-PROOF04-RO.py");proofns={"__name__":"testonly"}
exec(compile(p.read_text(),str(p),"exec"),proofns)
key=bytes.fromhex("7"*64)
before=ns["logical"](c);obj=proofns["proof"](c,key,ns)
short={"job_id":job,"attempt_id":attempt,"generation":1}
full={**short,"owner":owner,"project":project,"device":d2,"task_id":task,"request_id":"synthetic-key","mix_revision_id":r2,"mix_plan_sha256":ns["digest"](plan)}
def tag(v):return hmac.new(key,canon(v).encode(),hashlib.sha256).hexdigest()
assert obj=={"schema":1,"authority":"after-recovery04-operator-v1","state":"cancelled","device_revoked":True,"grants":0,"ref":tag(short),"full":tag(full),"envelope":tag({"envelope_sha256":ns["digest"](envelope)})}
assert ns["logical"](c)==before
assert all(v not in json.dumps(obj) for v in (owner,project,d2,job,task,attempt,r2,"synthetic-key",key.hex()))
def invalid(sql,args=()):
    c.execute(sql,args)
    denied(lambda:proofns["proof"](c,key,ns))
    c.rollback()
invalid("UPDATE attempts SET generation=2")
invalid("UPDATE jobs SET state='running'")
invalid("UPDATE channel_devices SET revoked=0 WHERE id=?",(d2,))
invalid("UPDATE channel_credentials SET revoked=0 WHERE device_id=?",(d2,))
invalid("INSERT INTO companion_grants VALUES(?,?, 'execute',70,0)",("3"*64,attempt))
invalid("UPDATE companion_deliveries SET envelope='{}'")
invalid("UPDATE channel_assignments SET request_id='wrong'")
invalid("UPDATE mix_revisions SET parent_id=NULL WHERE id=?",(r2,))
raw=p.read_bytes()
print("H43_TERMINAL_PROOF04_FOCAL=PASS EXACT_DDL12=1 TERMINAL_HMAC_3_OF_3=1 NEGATIVE=8 NO_MUTATION=1 NO_ID_KEY_OUTPUT=1")
print("SCRIPT04="+json.dumps({"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}))
print("REAL_HOST=0 ROOT_SCRIPT_EXECUTION=0 WAN=0 AV=0")
