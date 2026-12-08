"""Only new 07 differential; seeded historical state, no full prior tests."""
import hashlib,json,sqlite3
from pathlib import Path
from uuid import uuid4
p=Path("agents/efrain/H43-RECONCILE07-DELTA-RO.py")
ns={"__name__":"testonly"};exec(compile(p.read_text(),str(p),"exec"),ns)
schema={};exec(Path("agents/efrain/h43-reconcile07-schema-qa.py").read_text(),schema)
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
receipt={"schema":1,"receipt_id":attempt3,"job_id":job3,"task_id":task3,"attempt_id":attempt3,"generation":1,"request_id":key3,"mix_revision_id":r3,"mix_plan_sha256":dg3,"envelope_sha256":hashlib.sha256(canon(envelope3).encode()).hexdigest(),"binding":binding,"location":{"kind":"local","id":loc,"device":d3},"availability":"unverified_local"}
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


# Before07 already accepted by 06 4/4; seed expired/fresh previous nonces.
c.execute("UPDATE lifecycle_clock SET high_water=200")
c.execute("INSERT INTO lifecycle_nonces VALUES(?,?,?)",("4"*64,"old",100))
c.execute("INSERT INTO lifecycle_nonces VALUES(?,?,?)",("4"*64,"recent",199))
c.execute("INSERT INTO channel_nonces VALUES(?,?)",("4"*64,"prior-channel"))
c.commit()
before=sqlite3.connect(":memory:");c.backup(before)
baseline=ns["logical"](before);roots={"media":0,"work":0,"artifacts":0}
def compare(now=300,roots=roots,status="REVIEW"):
    left=ns["logical"](before);right=ns["logical"](c)
    out=ns["compare07"](before,c,now,roots,status)
    assert ns["logical"](before)==left==baseline and ns["logical"](c)==right
    serialized=json.dumps(out)
    assert all(v not in serialized for v in (owner,project,d3,master,r3,recipe3,attempt3,"4"*64,"6"*64,"7"*64,sha))
    assert not out["continuation_authorized"]
    return out
# Normal read-only calls may advance replay ledger and prune aged nonce.
c.execute("UPDATE lifecycle_clock SET high_water=300")
c.execute("DELETE FROM lifecycle_nonces WHERE nonce='old'")
c.execute("INSERT INTO lifecycle_nonces VALUES(?,?,?)",("4"*64,"new",300))
c.execute("INSERT INTO channel_nonces VALUES(?,?)",("4"*64,"new-channel"))
out=compare()
assert out["classification"]=="EXISTING_DELTA_CLEAN_CANDIDATE" and out["durable_delta"]=={} and out["nonce_delta_contract_compatible"] and out["no_new_export"]
assert out["ephemeral_delta"]["lifecycle_nonces"]=={"before":2,"after":2,"added":1,"removed":1}
assert out["previous_review_relation"]=="NOT_EXPLAINED_BY_CURRENT_DELTA" and out["clock_advance_s"]==100
c.rollback()
# Unexpected changes: no evidence transfer, no cancellation, no false GO.
def negative(sql,args,issue):
    c.execute(sql,args);out=compare();assert out["classification"]=="REVIEW_PRESERVE_STATE" and issue in out["issues"],out;c.rollback()
negative("DELETE FROM lifecycle_nonces WHERE nonce='recent'",(),"LIFECYCLE_NONCE_DELTA")
negative("INSERT INTO lifecycle_nonces VALUES(?,?,?)",("a"*64,"foreign",200),"LIFECYCLE_NONCE_DELTA")
negative("DELETE FROM channel_nonces WHERE nonce='prior-channel'",(),"CHANNEL_NONCE_DELTA")
negative("UPDATE lifecycle_clock SET high_water=199",(),"CLOCK_REGRESSION_OR_FUTURE")
negative("UPDATE channel_credentials SET revoked=1 WHERE device_id=?",(d3,),"CREDENTIAL_REVIEW")
negative("UPDATE recipe_revisions SET profile_json='{}' WHERE id=?",(recipe3,),"DURABLE_DELTA")
negative("INSERT INTO companion_grants VALUES(?,?, 'receipt',350,0)",("2"*64,attempt3),"GRANT_DELTA_OR_FOREIGN")
ej,et=u(),u()
c.execute("INSERT INTO jobs(id,project_id,request_key,state,generation) VALUES(?,?,?,'queued',0)",(ej,project,"export-new"))
c.execute("INSERT INTO tasks VALUES(?,?, 'export',?,'queued')",(et,ej,recipe3))
out=compare();assert not out["no_new_export"] and out["unsettled_jobs"]==1 and "NEW_OR_PENDING_WORK" in out["issues"] and out["previous_review_relation"]=="COMPATIBLE_WITH_OBSERVED_DELTA";c.rollback()
assert "NONEMPTY_SERVER_ROOTS" in compare(roots={"media":0,"work":1,"artifacts":0})["issues"]
assert "CREDENTIAL_REVIEW" in compare(now=6100)["issues"]
assert compare(status="MISSING")["previous_review_relation"]=="STATUS_MISSING"
assert ns["logical"](c)==baseline
raw=p.read_bytes()
print("H43_RECONCILE07_DELTA_QA=PASS DURABLE_EQUAL NONCE_ADD_AND_EXPIRE CLOCK_ADVANCE NEGATIVE7 QUEUED_EXPORT ROOTS EXPIRY STATUS_SEPARATE NO_ID_OUTPUT NO_MUTATION")
print("SCRIPT07_RO="+json.dumps({"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}))
print("REAL_HOST=0 ROOT_SCRIPT_EXECUTION=0 WAN=0 AV=0 PRIOR06_NOT_REPEATED=1")
