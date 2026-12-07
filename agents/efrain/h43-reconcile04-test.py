"""Only exact after04 correlation, synthetic DDL. Never execute main/root."""
import hashlib,json,sqlite3
from pathlib import Path
from uuid import uuid4
p=Path("agents/efrain/H43-RECONCILE04-RO.py");ns={"__name__":"testonly"}
exec(compile(p.read_text(),str(p),"exec"),ns)
schema={};exec(Path("agents/efrain/h43-reconcile04-schema-qa.py").read_text(),schema)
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
c.execute("INSERT INTO companion_grants VALUES(?,?, 'receipt',90,0)",("2"*64,attempt))
a=check("RUNNING_DELIVERY_SEALED_NO_RECEIPT")
assert a["grants_by_operation"]["execute"]["expired_unrevoked"]==1 and a["grants_by_operation"]["receipt"]["unrevoked"]==1
# Same private transfer as local reader; synthetic key, no token output.
import hmac
def tag(obj):
    return hmac.new(bytes.fromhex("7"*64),canon(obj).encode("utf-8"),hashlib.sha256).hexdigest()
ref={"job_id":job,"attempt_id":attempt,"generation":1}
full={**ref,"owner":owner,"project":project,"device":d2,"task_id":task,"request_id":key,"mix_revision_id":r2,"mix_plan_sha256":dg}
proof=ns["parse_proof"](canon({"key":"7"*64,"ref":tag(ref),"full":tag(full),"envelope":tag({"envelope_sha256":ns["digest"](envelope)})}))
x=ns["correlate04"](old,c,80,proof)
assert x["private_crosscheck"]=={"ref":"MATCH","full":"MATCH","envelope":"MATCH"} and not x["cross_identity_mismatch"]
assert all(v not in json.dumps(x) for v in proof.values())
proof["full"]="0"*64;proof["envelope"]=None
x=ns["correlate04"](old,c,80,proof)
assert x["private_crosscheck"]=={"ref":"MATCH","full":"MISMATCH","envelope":"NOT_AVAILABLE"} and x["cross_identity_mismatch"]
assert ns["correlate04"](old,c,80)["private_crosscheck"]==dict.fromkeys(("ref","full","envelope"),"NOT_AVAILABLE")
try:ns["parse_proof"](canon({"key":"bad","ref":None,"full":None,"envelope":None}))
except ValueError:pass
else:raise AssertionError("invalid proof accepted")
print("H43_RECONCILE04_PRIVATE_CROSSCHECK=PASS MATCH_MISMATCH_ABSENT_INVALID=1 NO_PROOF_OUTPUT=1")

c.commit()
def negative(sql,args=()):
    c.execute(sql,args)
    try:ns["correlate04"](old,c,80)
    except (ValueError,KeyError):pass
    else:raise AssertionError("incorrectly accepted")
    c.rollback()
negative("UPDATE channel_assignments SET request_id='wrong'")
negative("UPDATE mix_revisions SET plan_sha256=? WHERE id=?",("0"*64,r1))
negative("UPDATE mix_revisions SET parent_id=NULL WHERE id=?",(r2,))
bad=json.loads(canon(envelope));bad["scope"]["generation"]=2
negative("UPDATE companion_deliveries SET envelope=?",(canon(bad),))
negative("UPDATE attempts SET generation=2")
# A committed receipt is structural only; never treated as approval for cancellation or local availability.
asset,rep,loc=u(),u(),u();sha="f"*64;size=4096
c.execute("INSERT INTO assets VALUES(?,?, 'audio')",(asset,project))
c.execute("INSERT INTO representations VALUES(?,?,1,?,?)",(rep,asset,sha,size))
manifest={"mix_revision_id":r2,"mix_plan_sha256":dg,"master":{"sha256":sha,"size_bytes":size}}
binding={"representation_id":rep,"mix_revision_id":r2,"mix_plan_sha256":dg,"sha256":sha,"size_bytes":size}
receipt={"schema":1,"receipt_id":attempt,"job_id":job,"task_id":task,"attempt_id":attempt,"generation":1,"request_id":key,"mix_revision_id":r2,"mix_plan_sha256":dg,"envelope_sha256":ns["digest"](envelope),"binding":binding,"location":{"kind":"local","id":loc,"device":d2},"availability":"unverified_local"}
c.execute("UPDATE mix_tasks SET representation_id=?,manifest_json=?",(rep,canon(manifest)))
c.execute("UPDATE companion_deliveries SET receipt=?,location_id=?",(canon(receipt),loc))
c.execute("UPDATE jobs SET state='succeeded',result=?",(attempt,))
c.execute("UPDATE tasks SET state='succeeded'")
c.execute("UPDATE attempts SET state='succeeded'")
assert check("COMMITTED_RECEIPT_STRUCTURAL_REVIEW")["receipt_present"]
c.rollback()
c.execute("UPDATE jobs SET state='cancelled'")
c.execute("UPDATE tasks SET state='cancelled'")
c.execute("UPDATE attempts SET state='cancelled'")
check("NONRUNNING_NO_RECEIPT_REVIEW")
assert c.execute("PRAGMA foreign_key_check").fetchall()==[]
assert len(ns["REPORT04"])==1871
raw=p.read_bytes()
print("H43_RECONCILE04_FOCAL=PASS EXACT_DDL12=1 ASSIGN_ONLY=1 SEALED=1 GRANT_EXPIRY=1 RECEIPT_STRUCTURAL_ONLY=1 TERMINAL=1 NEGATIVE=5 NO_IDS=1 NO_MUTATION=1")
print("REPORT04_SHA256="+hashlib.sha256(ns["REPORT04"]).hexdigest())
print("SCRIPT04="+json.dumps({"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}))
print("REAL_HOST=0 ROOT_SCRIPT_EXECUTION=0 WAN=0 AV=0")
