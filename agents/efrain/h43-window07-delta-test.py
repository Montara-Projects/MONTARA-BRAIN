"""Only window07 admission/withdrawal delta. No repeated reconciliation/host/AV."""
import ast,hashlib,json,sqlite3,subprocess,tempfile,time
from pathlib import Path
from uuid import uuid4
p=Path("agents/efrain/H43-CONTABO-WINDOW-07.sh")
raw=p.read_bytes();source=raw.decode("utf-8")
base=Path("agents/efrain/H43-CONTABO-WINDOW-06.sh").read_text()
def heredoc(s,tag):
    start=s.index("\n",s.index("<<'"+tag+"'"))+1
    return s[start:s.index("\n"+tag+"\n",start)]+"\n"
ns={"__name__":"testonly"};exec(compile(heredoc(source,"PYTERMINAL"),"terminal.py","exec"),ns)
schema={};exec(Path("agents/efrain/h43-window07-schema-qa.py").read_text(),schema)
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

baseline=ns["logical"](c)
assert ns["validate_existing"](c,200)==(project,owner,"synthetic",d3,recipe3,10000)
assert ns["logical"](c)==baseline and not all(ns["counts"](c)[k]==0 for k in ns["QUIET"])
def denied(fn):
    try:fn()
    except (ValueError,AssertionError):return
    raise AssertionError("incorrectly admitted")
denied(lambda:ns["validate_existing"](c,115))
denied(lambda:ns["validate_existing"](c,6100))
def negative(sql,args=()):
    c.execute(sql,args);denied(lambda:ns["validate_existing"](c,200));c.rollback()
negative("UPDATE channel_devices SET revoked=1 WHERE id=?",(d3,))
negative("UPDATE lifecycle_clock SET high_water=201")
negative("INSERT INTO companion_grants VALUES(?,?, 'execute',300,0)",("2"*64,attempt,))
# New backup predicate uses exact digest, no global quiet requirement; not actual backup.
tree=ast.parse(heredoc(source,"PYBACKUP"))
functions=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in ("counts","quiet","logical","continuation_guard")]
with tempfile.TemporaryDirectory() as tmp:
    d=Path(tmp)
    for n in ("media","work","artifacts"):(d/n).mkdir()
    guard={"d":d,"hashlib":hashlib,"time":time}
    exec(compile(ast.Module(body=functions,type_ignores=[]),"backup_guard","exec"),guard)
    guard["continuation_guard"](c,baseline,200)
    denied(lambda:guard["continuation_guard"](c,baseline,6100))
    c.execute("UPDATE jobs SET request_key='wrong' WHERE id=?",(job3,))
    denied(lambda:guard["continuation_guard"](c,baseline,200));c.rollback()
    (d/"work"/"unexpected").touch();denied(lambda:guard["continuation_guard"](c,baseline,200))
prior=sqlite3.connect(":memory:");c.backup(prior)
expected={"project":project,"owner":owner,"device":d3,"recipe":recipe3}
def close():
    a=ns["logical"](prior);z=ns["logical"](c)
    ns["history_preserved"](prior,c)
    state=ns["continuation_state"](prior,c,expected)
    assert ns["logical"](prior)==a and ns["logical"](c)==z
    return state
assert close()=="NO_NEW_EXPORT"
# Same identity and recipe are mandatory, not merely a historical subset.
c.execute("UPDATE channel_credentials SET revoked=1 WHERE device_id=?",(d3,));denied(close);c.rollback()
c.execute("UPDATE recipe_revisions SET profile_json='{}' WHERE id=?",(recipe3,));denied(close);c.rollback()
c.execute("INSERT INTO recipe_revisions VALUES(?,?,2,?,?,?,?)",(u(),project,recipe3,master,canon({"schema":2,"shots":shots}),canon(profile)));denied(close);c.rollback()
# Queued export is preserved and reviewed, not treated as an empty session.
ej,et=u(),u();ek="export-new"
c.execute("INSERT INTO jobs(id,project_id,request_key,state,generation) VALUES(?,?,?,'queued',0)",(ej,project,ek))
c.execute("INSERT INTO tasks VALUES(?,?, 'export',?,'queued')",(et,ej,recipe3))
assert close()=="REVIEW";c.rollback()
# One structurally exact export of the existing saved frame, no physical render.
ea,el=u(),u()
c.execute("INSERT INTO jobs VALUES(?,?,?,'succeeded',1,?)",(ej,project,ek,ea))
c.execute("INSERT INTO tasks VALUES(?,?, 'export',?,'succeeded')",(et,ej,recipe3))
c.execute("INSERT INTO attempts VALUES(?,?,?,1,'succeeded')",(ea,ej,et))
c.execute("INSERT INTO companion_tasks VALUES(?)",(et,))
c.execute("INSERT INTO channel_assignments VALUES(?,?,?)",(ea,d3,ek))
inputs=[{"representation_id":r,"sha256":h,"size_bytes":n} for r,h,n in c.execute("SELECT r.id,r.sha256,r.size_bytes FROM recipe_inputs i JOIN representations r ON r.id=i.representation_id WHERE i.recipe_id=? ORDER BY r.id",(recipe3,))]
doc={"schema":2,"recipe_revision_id":recipe3,"master_representation_id":master,"shots":shots,"profile":profile,"inputs":inputs,"stage_semantics":{"id":"stage-frame-v1"}}
def digest(v):return hashlib.sha256(canon(v).encode()).hexdigest()
envdoc={"scope":{"owner":owner,"project":project,"device":d3,"origin":origin,"environment":env,"job":ej,"task":et,"attempt":ea,"generation":1,"operation":"export"},"snapshot":doc,"snapshot_sha256":digest(doc),"request_id":ek}
rec={"schema":1,"receipt_id":ea,"job_id":ej,"task_id":et,"attempt_id":ea,"generation":1,"request_id":ek,"recipe_revision_id":recipe3,"snapshot_sha256":digest(doc),"envelope_sha256":digest(envdoc),"stage_semantics":doc["stage_semantics"],"location":{"kind":"local","id":el,"device":d3},"availability":"unverified_local","sha256":"8"*64,"size_bytes":1234}
c.execute("INSERT INTO export_snapshots VALUES(?,?)",(et,canon(doc)))
c.execute("INSERT INTO companion_deliveries VALUES(?,?,?,?,?)",(ea,ek,canon(envdoc),canon(rec),el))
c.execute("INSERT INTO companion_grants VALUES(?,?, 'receipt',350,0)",("1"*64,ea))
assert close()=="EXPORT_COMMITTED_STRUCTURAL"
rec["snapshot_sha256"]="0"*64
c.execute("UPDATE companion_deliveries SET receipt=? WHERE attempt_id=?",(canon(rec),ea));assert close()=="REVIEW"
c.rollback();assert ns["logical"](c)==baseline
# Byte equality of transport aside from namespace, prior collision only.
assert hashlib.sha256(base.encode()).hexdigest()=="5ab41ad444505cf0892b39aa4ebf25a5f27c21a2b4f73db0a7afc3eb86fc3f67"
assert heredoc(source,"PYBASE")==heredoc(base,"PYBASE")
expected_net=heredoc(base,"PYNET").replace('SET="h43_src_06"; TAG="montara-h43-06"','SET="h43_src_07"; TAG="montara-h43-07"').replace('<guard-06-exact>','<guard-07-exact>').replace('"montara-h43-05","montara-wan73-01"','"montara-h43-05","montara-h43-06","montara-wan73-01"')
assert heredoc(source,"PYNET")==expected_net
def functions(tag,s):return {n.name:ast.dump(n,include_attributes=False) for n in ast.parse(heredoc(s,tag)).body if isinstance(n,ast.FunctionDef)}
old=functions("PYTERMINAL",base);new=functions("PYTERMINAL",source)
assert {k:v for k,v in old.items() if k not in ("main","validate_terminal")}=={k:v for k,v in new.items() if k not in ("main","validate_existing","continuation_state")}
assert 'snapshot(b,"after-06","after",pin,identity,False)' in source and 'snapshot(b,"before-07","before",pin,identity,False)' in source and 'snapshot(b,"after-07","after",pin,identity,False)' in source
assert 'expected["credential_expiry"]>int(time.time())+3900' in source
assert 'deadline=$(( $(date +%s) + 3600 ))' in source and '--on-active=55min' in source and 'deadline-600' in source
assert 'schema2 existing' in source and 'schema2 initial' not in source and 'H43_AFTER06_DIGEST_UNCHANGED_BEFORE_ADMISSION=PASS' in source
assert 'H43_EXISTING_CONTINUITY=PASS NO_NEW_EXPORT NO_ACTIVE_WORK LINK_PRESERVED' in source and 'H43_EXISTING_CONTINUITY=PASS EXPORT_COMMITTED_STRUCTURAL NO_ACTIVE_WORK LINK_PRESERVED' in source
assert 'after-05' not in source
subprocess.run(["bash","-n",str(p)],check=True)
for tag in ("SNAPSHOT","CLOSE"):subprocess.run(["bash","-n"],input=heredoc(source,tag),text=True,check=True)
for tag in ("PYPRIOR","PYNET","PYBACKUP","PYTERMINAL","PYBASE"):compile(heredoc(source,tag),tag,"exec")
lines=source.splitlines(keepends=True);split=sum(len(l.encode()) for l in lines[:len(lines)//2])
print("H43_WINDOW07_DELTA=PASS EXISTING_ACTIVE_IDENTITY GRANTS_EXPIRED CREDENTIAL_MARGIN DIGEST_ROOTS PRESERVE_R3_FRAME_LINK NO_EXPORT_OR_ONE_EXACT_EXPORT QUEUED_REVIEW RECEIPT_MISMATCH_REVIEW TRANSPORT_UNCHANGED BASH_AST")
print("SCRIPT07="+json.dumps({"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),"split_lines":len(lines)//2,"part1":split,"part2":len(raw)-split}))
print("REAL_HOST=0 ROOT_SCRIPT_EXECUTION=0 WAN=0 AV=0 PRIOR_TESTS_REPEATED=0")
