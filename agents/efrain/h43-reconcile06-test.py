"""Focal after06 classifier on exact DDL12; no host/root/WAN/AV or repeated tests."""
import hashlib,json,sqlite3,sys,types
from pathlib import Path
from uuid import uuid4
p=Path("agents/efrain/H43-RECONCILE06-RO.py")
ns={"__name__":"testonly"}
exec(compile(p.read_text(),str(p),"exec"),ns)
schema={};exec(Path("agents/efrain/h43-reconcile06-schema-qa.py").read_text(),schema)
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
    dg=hashlib.sha256(canon(plan).encode()).hexdigest()
    c.execute("INSERT INTO mix_revisions VALUES(?,?,?,?,?,?,?)",(mix,project,rev,parent,dev,canon(plan),dg))
    return mix,plan,dg
tracks1,_=device(d1,1,"a")
r1,_,_=save(d1,1,None,tracks1)
c.commit()
tracks2,sources=device(d2,0,"b")
r2,plan,dg=save(d2,2,r1,tracks2)
job,task,attempt=u(),u(),u();key="synthetic-key"
c.execute("INSERT INTO jobs(id,project_id,request_key,state,generation) VALUES(?,?,?,'running',1)",(job,project,key))
c.execute("INSERT INTO tasks VALUES(?,?, 'mix',NULL,'running')",(task,job))
c.execute("INSERT INTO attempts VALUES(?,?,?,1,'running')",(attempt,job,task))
c.execute("INSERT INTO companion_tasks VALUES(?)",(task,))
c.execute("INSERT INTO mix_tasks(task_id,mix_revision_id) VALUES(?,?)",(task,r2))
c.execute("INSERT INTO channel_assignments VALUES(?,?,?)",(attempt,d2,key))

# Seed the already accepted terminal state directly, without replaying
# recovery04, its tests, any Core operation or any host action.
scope={"owner":owner,"device":d2,"origin":origin,"environment":env,"project":project,"job":job,"task":task,"attempt":attempt,"generation":1,"operation":"mix"}
envelope={"schema":1,"protocol":1,"capability":"mix.pcm.v1","profile":plan["profile"],"scope":scope,"request_id":key,"snapshot_sha256":dg,"snapshot":plan,"sources":sources,"max_candidate_bytes":32*1024**2}
c.execute("INSERT INTO companion_deliveries(attempt_id,request_id,envelope) VALUES(?,?,?)",(attempt,key,canon(envelope)))
for table in ("jobs","tasks","attempts"):c.execute("UPDATE "+table+" SET state='cancelled'")
c.execute("UPDATE channel_devices SET revoked=1 WHERE id=?",(d2,))
c.execute("UPDATE channel_credentials SET revoked=1 WHERE device_id=?",(d2,))
c.execute("INSERT INTO pairing_nonce_history VALUES(?,?)",("a"*64,"enrolled-historical"))
c.execute("INSERT INTO pairing_nonce_history VALUES(?,?)",("9"*64,"unregistered-historical"))
c.commit()

# R3 on a fresh still-active device with valid committed receipt and saved frame.
d3=u();tracks3,sources3=device(d3,0,"4")
# fixture helper uses short expiry; extend only synthetic R3 identity.
c.execute("UPDATE channel_credentials SET expires=10000 WHERE device_id=?",(d3,))
c.execute("UPDATE remote_issued_keys SET expires=10000 WHERE fingerprint=?",("4"*64,))
r3,p3,dg3=save(d3,3,r2,tracks3)
job3,task3,attempt3=u(),u(),u();key3="synthetic-key-three"
master,asset,loc=u(),u(),u()
sha="9"*64;size=288000*2*3+44
c.execute("INSERT INTO jobs(id,project_id,request_key,state,generation,result) VALUES(?,?,?,'succeeded',1,?)",(job3,project,key3,attempt3))
c.execute("INSERT INTO tasks VALUES(?,?, 'mix',NULL,'succeeded')",(task3,job3))
c.execute("INSERT INTO attempts VALUES(?,?,?,1,'succeeded')",(attempt3,job3,task3))
c.execute("INSERT INTO companion_tasks VALUES(?)",(task3,))
c.execute("INSERT INTO assets VALUES(?,?,?)",(asset,project,"audio"))
c.execute("INSERT INTO representations VALUES(?,?,1,?,?)",(master,asset,sha,size))
manifest={"schema":1,"profile":p3["profile"],"mix_revision_id":r3,"mix_plan_sha256":dg3,"mixer_revision":p3["mixer_revision"],"wrapper_revision":p3["wrapper_revision"],"master":{"sha256":sha,"size_bytes":size,"sample_rate":48000,"channels":2,"frames":288000,"sample_width":3,"codec":"pcm_s24le"},"meter":{"integrated_lufs":-15,"true_peak_dbfs":-1.2,"target_lufs":-15,"ceiling_dbfs":-1},"applied_controls_sha256":"8"*64}
c.execute("INSERT INTO mix_tasks VALUES(?,?,?,?)",(task3,r3,master,canon(manifest)))
c.execute("INSERT INTO channel_assignments VALUES(?,?,?)",(attempt3,d3,key3))
scope3={"owner":owner,"device":d3,"origin":origin,"environment":env,"project":project,"job":job3,"task":task3,"attempt":attempt3,"generation":1,"operation":"mix"}
envelope3={"schema":1,"protocol":1,"capability":"mix.pcm.v1","profile":p3["profile"],"scope":scope3,"request_id":key3,"snapshot_sha256":dg3,"snapshot":p3,"sources":sources3,"max_candidate_bytes":32*1024**2}
binding={"representation_id":master,"mix_revision_id":r3,"mix_plan_sha256":dg3,"sha256":sha,"size_bytes":size}
receipt={"schema":1,"receipt_id":attempt3,"job_id":job3,"task_id":task3,"attempt_id":attempt3,"generation":1,"request_id":key3,"mix_revision_id":r3,"mix_plan_sha256":dg3,"envelope_sha256":ns["digest"](envelope3),"binding":binding,"location":{"kind":"local","id":loc,"device":d3},"availability":"unverified_local"}
c.execute("INSERT INTO companion_deliveries VALUES(?,?,?,?,?)",(attempt3,key3,canon(envelope3),canon(receipt),loc))
cams=[v[0] for v in c.execute("SELECT l.representation_id FROM lifecycle_originals l JOIN representations r ON r.id=l.representation_id JOIN assets a ON a.id=r.asset_id WHERE l.device_id=? AND a.kind='video' ORDER BY l.representation_id",(d3,))]
shots=[{"representation_id":cams[0],"song_start_frame":0,"source_start_frame":0,"frame_count":90},{"representation_id":cams[1],"song_start_frame":90,"source_start_frame":90,"frame_count":90}]
profile={"width":1920,"height":1080,"fps":30,"video_codec":"h264","audio_codec":"aac","container":"mp4"}
recipe3=u()
c.execute("INSERT INTO recipe_revisions VALUES(?,?,1,NULL,?,?,?)",(recipe3,project,master,canon({"schema":2,"shots":shots}),canon(profile)))
c.executemany("INSERT INTO recipe_inputs VALUES(?,?)",[(recipe3,r) for r in cams+[master]])
for token,op,expiry in (("6"*64,"execute",110),("7"*64,"receipt",120)):
    c.execute("INSERT INTO companion_grants VALUES(?,?,?,?,0)",(token,attempt3,op,expiry))
c.commit()
baseline=ns["logical"](c)
def classify(now):
    prior=ns["logical"](c);out,private=ns["chain06"](c,now)
    assert ns["logical"](c)==prior
    assert all(v not in json.dumps(out) for v in (owner,project,d3,job3,attempt3,r3,master,recipe3,sha))
    return out,private
out,private=classify(200)
assert out["classification"]=="R3_COMMITTED_FRAME_SAVED_EXISTING_CANDIDATE",out
assert out["domain_validation"]=="MIX_FRAME_PURE_PASS" and out["frame_snapshot_reconstructed"] and out["mix_receipt_exact"] and out["frame_recipe_exact"]
assert out["export_jobs"]==0 and out["terminal_grants_expired_or_revoked"] and not out["continuation_authorized"]
assert private["receipt"]==receipt and private["manifest"]==manifest and private["identity"]=={"owner":owner,"project":project,"device":d3,"fingerprint":"4"*64,"expires_at":10000} and private["recipe"]["id"]==recipe3
assert len(private["originals"])==4 and private["originals"]==sorted(private["originals"],key=lambda x:x["representation_id"])
import hmac
k=bytes.fromhex("5"*64);token={"key":k.hex(),**{name:hmac.new(k,canon(value).encode(),hashlib.sha256).hexdigest() for name,value in private.items()}}
assert set(ns["compare_token"](private,canon(token).encode()).values())=={"MATCH"}
token["recipe"]=None;token["identity"]="0"*64;cross=ns["compare_token"](private,canon(token).encode());assert cross["recipe"]=="NOT_AVAILABLE" and cross["identity"]=="MISMATCH" and cross["originals"]=="MATCH"
assert classify(115)[0]["classification"]=="R3_COMMITTED_FRAME_SAVED_WAIT_GRANTS"
assert classify(9000)[0]["classification"]=="R3_COMMITTED_FRAME_SAVED_CREDENTIAL_REVIEW"
def negative(sql,args=()):
    c.execute(sql,args);assert classify(200)[0]["classification"]=="REVIEW_PRESERVE_STATE";c.rollback()
negative("UPDATE companion_deliveries SET receipt='{}' WHERE attempt_id=?",(attempt3,))
negative("UPDATE mix_tasks SET manifest_json='{}' WHERE task_id=?",(task3,))
negative("UPDATE recipe_revisions SET profile_json='{}' WHERE id=?",(recipe3,))
negative("DELETE FROM recipe_inputs WHERE recipe_id=? AND representation_id=?",(recipe3,cams[0]))
negative("UPDATE channel_devices SET revoked=1 WHERE id=?",(d3,))
negative("INSERT INTO companion_grants VALUES(?,?, 'execute',300,0)",("2"*64,attempt,))
# A queued export is not absent merely because no attempt/delivery exists.
j,t=u(),u();c.execute("INSERT INTO jobs(id,project_id,request_key,state,generation) VALUES(?,?,?,'queued',0)",(j,project,"export-new"))
c.execute("INSERT INTO tasks VALUES(?,?, 'export',?,'queued')",(t,j,recipe3))
o,_=classify(200);assert o["classification"]=="REVIEW_PRESERVE_STATE" and o["export_jobs"]==1 and o["ledger_counts"]["unsettled_jobs"]==1
c.rollback();assert ns["logical"](c)==baseline
raw=p.read_bytes()
print("H43_RECONCILE06_FOCAL=PASS EXACT_DDL12=1 R3_RECEIPT_MASTER_FRAME=1 PURE_CORE_VALIDATORS=1 EXPIRED_GRANTS=1 LIVE_GRANTS_WAIT=1 CREDENTIAL_REVIEW=1 NEGATIVE=7 QUEUED_EXPORT_DETECTED=1 HMAC_PRIVATE=1 NO_MUTATION=1 NO_ID_OUTPUT=1")
print("SCRIPT06_RO="+json.dumps({"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}))
print("REAL_HOST=0 ROOT_SCRIPT_EXECUTION=0 WAN=0 AV=0")
