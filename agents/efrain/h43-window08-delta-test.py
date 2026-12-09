"""Only window08 R2/namespace delta. No real backup, root execution or AV."""
import ast,hashlib,json,sqlite3,subprocess
from pathlib import Path
from uuid import uuid4
p=Path("agents/efrain/H43-CONTABO-WINDOW-08.sh")
raw=p.read_bytes();source=raw.decode("utf-8")
base=Path("agents/efrain/H43-CONTABO-WINDOW-07.sh").read_text()
def heredoc(s,tag):
    start=s.index("\n",s.index("<<'"+tag+"'"))+1
    return s[start:s.index("\n"+tag+"\n",start)]+"\n"
ns={"__name__":"testonly"};exec(compile(heredoc(source,"PYTERMINAL"),"terminal.py","exec"),ns)
schema={};exec(Path("agents/efrain/h43-window08-schema-qa.py").read_text(),schema)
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


# Reproduce ONLY physically accredited R2 change signature (not actual shots).
# R1 retained, same references/master/profile, two changed frame counts,
# one changed song offset, one changed source offset, 180f/2 shots.
recipe2=u();cuts=[dict(s) for s in shots];cuts[0]["frame_count"]=80;cuts[1]["song_start_frame"]=80;cuts[1]["frame_count"]=100;cuts[1]["source_start_frame"]=80
c.execute("INSERT INTO recipe_revisions VALUES(?,?,2,?,?,?,?)",(recipe2,project,recipe3,master,canon({"schema":2,"shots":cuts}),canon(profile)))
c.executemany("INSERT INTO recipe_inputs VALUES(?,?)",[(recipe2,r) for r in cams+[master]])
c.commit()
baseline=ns["logical"](c)
assert ns["validate_existing"](c,200)==(project,owner,"synthetic",d3,recipe2,10000)
assert ns["logical"](c)==baseline
def denied(fn):
    try:fn()
    except (ValueError,AssertionError):return
    raise AssertionError("incorrectly admitted")
def negative(sql,args=()):
    c.execute(sql,args);denied(lambda:ns["validate_existing"](c,200));c.rollback()
negative("UPDATE recipe_revisions SET parent_id=NULL WHERE id=?",(recipe2,))
negative("UPDATE recipe_revisions SET shots_json=? WHERE id=?",(canon({"schema":2,"shots":shots}),recipe2))
negative("DELETE FROM recipe_inputs WHERE recipe_id=? AND representation_id=?",(recipe2,cams[0]))
negative("UPDATE recipe_revisions SET profile_json='{}' WHERE id=?",(recipe2,))
denied(lambda:ns["validate_existing"](c,6100))
prior=sqlite3.connect(":memory:");c.backup(prior)
expected={"project":project,"owner":owner,"device":d3,"recipe":recipe2}
def close():
    a=ns["logical"](prior);z=ns["logical"](c)
    ns["history_preserved"](prior,c);out=ns["continuation_state"](prior,c,expected)
    assert ns["logical"](prior)==a and ns["logical"](c)==z
    return out
assert close()=="NO_NEW_EXPORT"
c.execute("INSERT INTO recipe_revisions VALUES(?,?,3,?,?,?,?)",(u(),project,recipe2,master,canon({"schema":2,"shots":cuts}),canon(profile)));denied(close);c.rollback()
# Exact export document and receipt shape confirmed in protected Core
# 5895e883 execution.snapshot_document / sqlite_companion.commit_companion.
ENGINE_REVISION = "9af275b18535005e36bd289a68ceb4a1d2f6c506"
ENGINE_VERSION = "2.6.20"
RENDERER_REVISION = "1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d"
STAGE_SEMANTICS = "stage-engineering-v0"
FRAME_SEMANTICS = "stage-frame-v1"


def stage_semantics(schema=1):
    """Versioned attestation. Schema1 bytes and pins remain unchanged."""
    if type(schema) is not int or schema not in (1, 2):
        raise ValueError("unsupported snapshot schema")
    return {"id": STAGE_SEMANTICS if schema == 1 else FRAME_SEMANTICS, "renderer_revision": RENDERER_REVISION,
            "engine_revision": ENGINE_REVISION, "engine_version": ENGINE_VERSION,
            "platform": "youtube", "branding": "none",
            "presentation": "in-content-stage-defaults",
            "video_color": "stage-default-matching", "video_light": "disabled",
            "edge_fades": "stage-default-audio-video", "extra_bookends": False,
            "manual_effects": False, "neutral": False,
            "master": "continuous-from-zero-full-content-coverage",
            "padding": "preserve-mux-policy-no-missing-content"}




ej,et,ea,el=u(),u(),u(),u();ek="export-r2-new"
def digest(v):return hashlib.sha256(canon(v).encode()).hexdigest()
c.execute("INSERT INTO jobs VALUES(?,?,?,'succeeded',1,?)",(ej,project,ek,ea))
c.execute("INSERT INTO tasks VALUES(?,?, 'export',?,'succeeded')",(et,ej,recipe2))
c.execute("INSERT INTO attempts VALUES(?,?,?,1,'succeeded')",(ea,ej,et))
c.execute("INSERT INTO companion_tasks VALUES(?)",(et,))
c.execute("INSERT INTO channel_assignments VALUES(?,?,?)",(ea,d3,ek))
inputs=[{"representation_id":r,"sha256":h,"size_bytes":n} for r,h,n in c.execute("SELECT r.id,r.sha256,r.size_bytes FROM recipe_inputs i JOIN representations r ON r.id=i.representation_id WHERE i.recipe_id=? ORDER BY r.id",(recipe2,))]
doc={"schema":2,"recipe_revision_id":recipe2,"master_representation_id":master,"shots":cuts,"profile":profile,"inputs":inputs,"stage_semantics":stage_semantics(2)}
envdoc={"schema":1,"protocol":1,"capability":"export.stage-frame-v1","profile":"stage-frame-v1","scope":{"owner":owner,"project":project,"device":d3,"origin":origin,"environment":env,"job":ej,"task":et,"attempt":ea,"generation":1,"operation":"export"},"snapshot":doc,"snapshot_sha256":digest(doc),"request_id":ek,"sources":[],"max_candidate_bytes":268435456}
rec={"schema":1,"receipt_id":ea,"job_id":ej,"task_id":et,"attempt_id":ea,"generation":1,"request_id":ek,"recipe_revision_id":recipe2,"snapshot_sha256":digest(doc),"envelope_sha256":digest(envdoc),"stage_semantics":doc["stage_semantics"],"location":{"kind":"local","id":el,"device":d3},"availability":"unverified_local","sha256":"8"*64,"size_bytes":1234}
c.execute("INSERT INTO export_snapshots VALUES(?,?)",(et,canon(doc)))
c.execute("INSERT INTO companion_deliveries VALUES(?,?,?,?,?)",(ea,ek,canon(envdoc),canon(rec),el))
c.execute("INSERT INTO companion_grants VALUES(?,?, 'receipt',350,0)",("1"*64,ea))
assert close()=="EXPORT_COMMITTED_STRUCTURAL"
# A historical recipe cannot be reported as committed R2.
c.execute("UPDATE tasks SET recipe_id=? WHERE id=?",(recipe3,et));assert close()=="REVIEW"
c.execute("UPDATE tasks SET recipe_id=? WHERE id=?",(recipe2,et))
rec["recipe_revision_id"]=recipe3
c.execute("UPDATE companion_deliveries SET receipt=? WHERE attempt_id=?",(canon(rec),ea));assert close()=="REVIEW"
c.rollback();assert ns["logical"](c)==baseline
# Byte equality of transport aside from namespace, prior collision only.
assert hashlib.sha256(base.encode()).hexdigest()=="b96f858a73f307f073f1d2b661997f91b3d7cf92590009c8b4ae9904dc6d3a33"
assert heredoc(source,"PYBASE")==heredoc(base,"PYBASE")
expected_net=heredoc(base,"PYNET").replace('SET="h43_src_07"; TAG="montara-h43-07"','SET="h43_src_08"; TAG="montara-h43-08"').replace('<guard-07-exact>','<guard-08-exact>').replace('"montara-h43-06","montara-wan73-01"','"montara-h43-06","montara-h43-07","montara-wan73-01"')
assert heredoc(source,"PYNET")==expected_net
def functions(tag,s):return {n.name:ast.dump(n,include_attributes=False) for n in ast.parse(heredoc(s,tag)).body if isinstance(n,ast.FunctionDef)}
old=functions("PYTERMINAL",base);new=functions("PYTERMINAL",source)
assert {k:v for k,v in old.items() if k not in ("main","validate_existing")}=={k:v for k,v in new.items() if k not in ("main","validate_existing")}
assert heredoc(source,"PYBACKUP")==heredoc(base,"PYBACKUP").replace("after-06","after-07")
assert 'snapshot(b,"after-07","after",pin,identity,False)' in source and 'snapshot(b,"before-08","before",pin,identity,False)' in source and 'snapshot(b,"after-08","after",pin,identity,False)' in source
assert '1929 and hashlib.sha256(raw).hexdigest()=="eaad986b7d2db08aae6d96c7d69fff60cc9cb6c393ab37703b7052fff92926cc"' in source
assert 'expected["credential_expiry"]>int(time.time())+3900' in source
assert 'deadline=$(( $(date +%s) + 3600 ))' in source and '--on-active=55min' in source and 'deadline-600' in source
assert 'schema2 existing' in source and 'schema2 initial' not in source and 'H43_AFTER07_DIGEST_UNCHANGED_BEFORE_ADMISSION=PASS' in source
assert 'H43_EXISTING_CONTINUITY=PASS EXPORT_COMMITTED_STRUCTURAL NO_ACTIVE_WORK LINK_PRESERVED' in source
assert 'montara-h43-cutoff-07.timer montara-h43-cutoff-07.service; do' in source
assert 'snapshot(b,"after-06"' not in source
subprocess.run(["bash","-n",str(p)],check=True)
for tag in ("SNAPSHOT","CLOSE"):subprocess.run(["bash","-n"],input=heredoc(source,tag),text=True,check=True)
for tag in ("PYPRIOR","PYNET","PYBACKUP","PYTERMINAL","PYBASE"):compile(heredoc(source,tag),tag,"exec")
lines=source.splitlines(keepends=True);split=sum(len(l.encode()) for l in lines[:len(lines)//2])
print("H43_WINDOW08_DELTA=PASS ACCEPTED_CHANGED_R2 LATEST_PARENT_MASTER_INPUTS CREDENTIAL_MARGIN R2_NO_SAVE NO_NEW_EXPORT ONE_EXACT_R2_EXPORT HISTORICAL_R1_REJECTED TRANSPORT_UNCHANGED BASH_AST")
print("SCRIPT08="+json.dumps({"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),"split_lines":len(lines)//2,"part1":split,"part2":len(raw)-split}))
print("REAL_HOST=0 ROOT_SCRIPT_EXECUTION=0 WAN=0 AV=0 PRIOR_TESTS_REPEATED=0 R2_PHYSICAL_REPEATED=0")
