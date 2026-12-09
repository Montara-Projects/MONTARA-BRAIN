"""Focal observer boundary, no live SSH/sudo/Contabo or replay of 06/07/R2."""
import hashlib,json,sqlite3,subprocess,sys,os,tempfile
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch
from contextlib import ExitStack
P=Path("agents/efrain/observer-ro-v1")
def load(n):
    ns={"__name__":"testonly"};exec(compile((P/n).read_text(),n,"exec"),ns);return ns
ns=load("reader.py");dispatch=load("dispatch.py")
reader=(P/"reader.py").read_bytes()
sha=hashlib.sha256(reader).hexdigest()
wrappers={name:(P/name).read_bytes() for name in ("inspect-state","inspect-closed")}
wrapper_hash={name:hashlib.sha256(raw).hexdigest() for name,raw in wrappers.items()}
expected='# Only dedicated observer. Exact digest and empty argument list.\nmontara-observer ALL=(root) NOPASSWD: NOSETENV: sha256:'+wrapper_hash["inspect-state"]+' /usr/local/sbin/montara-h43-inspect-state "", sha256:'+wrapper_hash["inspect-closed"]+' /usr/local/sbin/montara-h43-inspect-closed ""\n'
assert (P/"sudoers").read_text()==expected
# Linux descriptor execution really changes interpreter argv[0]. Fixed wrapper
# does not depend on it. Substitute only fixture path and fixture digest.
with tempfile.TemporaryDirectory() as d:
    fixture=Path(d)/"shared-reader.py"
    fixture.write_text('import sys,json\nprint(json.dumps(sys.argv[1:]))\n')
    digest=hashlib.sha256(fixture.read_bytes()).hexdigest()
    for name,op in (("inspect-state","estado"),("inspect-closed","conciliacion")):
        raw=wrappers[name].decode("ascii")
        assert raw.count(sha)==1 and raw.count("/usr/local/libexec/montara-observer-reader.py")==2
        assert raw.endswith(" "+op+" </dev/null\n")
        wrapper=Path(d)/name;wrapper.write_text(raw.replace(sha,digest).replace("/usr/local/libexec/montara-observer-reader.py",str(fixture)));wrapper.chmod(0o755)
        fd=os.open(wrapper,os.O_RDONLY)
        try:
            os.set_inheritable(fd,True)
            invoke_fd=[sys.executable,"-I","-B","-c","import os,sys;os.execve(int(sys.argv[1]),sys.argv[2:],os.environ)",str(fd),str(wrapper)]
            assert json.loads(subprocess.check_output(invoke_fd,pass_fds=(fd,),stdin=subprocess.DEVNULL))==[op]
            assert subprocess.run(invoke_fd+["extra"],pass_fds=(fd,),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==2
        finally:os.close(fd)
    fixture.write_text("raise SystemExit(99)\n")
    assert subprocess.run([str(wrapper)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode!=0
print("OBSERVER_FDEXEC=PASS TWO_FIXED_LITERALS REAL_LINUX_DESCRIPTOR_EXEC ARG_DENIED SHARED_READER_DIGEST_DRIFT_DENIED FIXTURE_PATH_ONLY")
assert dispatch["COMMANDS"]=={"estado":"/usr/local/sbin/montara-h43-inspect-state","conciliacion":"/usr/local/sbin/montara-h43-inspect-closed"}
# Policy model from exact reviewed rule: grant only two no-argument commands,
# same principal + digest. Revoked rule or key never authorizes.
def permits(principal,key_enabled,rule_enabled,cmd,args,digest,environment=False):
    return principal=="montara-observer" and key_enabled and rule_enabled and cmd in dispatch["COMMANDS"].values() and args==[] and digest==wrapper_hash["inspect-state" if cmd.endswith("-state") else "inspect-closed"] and not environment
for label,path in dispatch["COMMANDS"].items():
    valid_hash=wrapper_hash["inspect-state" if label=="estado" else "inspect-closed"]
    assert dispatch["select"](label)==path and permits("montara-observer",True,True,path,[],valid_hash)
    for scenario in [("other",True,True,path,[],valid_hash,False),("montara-observer",False,True,path,[],valid_hash,False),("montara-observer",True,False,path,[],valid_hash,False),("montara-observer",True,True,path,["x"],valid_hash,False),("montara-observer",True,True,path,[],"0"*64,False),("montara-observer",True,True,path,[],valid_hash,True)]:
        assert not permits(*scenario)
for cmd in (None,"","estado "," estado","estado\n","estado;id","estado --help","conciliacion /etc/passwd","/bin/sh","scp -t .","internal-sftp","\x00","ESTADO","\u00e9stado","A"*8192):
    assert dispatch["select"](cmd) is None
# Execute real dispatcher function with mocked only elevation boundary.
def invoke(command,status,code):
    with patch.object(dispatch["os"],"geteuid",return_value=12345), patch.object(dispatch["sys"],"argv",["/usr/local/libexec/montara-observer-dispatch"]), patch.dict(os.environ,{"SSH_ORIGINAL_COMMAND":command},clear=True),patch.object(subprocess,"run") as run:
        run.return_value=subprocess.CompletedProcess([],code,json.dumps({"version":"observer-ro-v1","operation":command,"status":status,"continuation_authorized":False}).encode())
        rc=dispatch["main"]()
        if command in dispatch["COMMANDS"]:
            assert run.call_args.args[0]==["/usr/bin/sudo","-n","--",dispatch["COMMANDS"][command]]
            assert run.call_args.kwargs["stdin"]==subprocess.DEVNULL and run.call_args.kwargs["env"]==dispatch["ENV"] and run.call_args.kwargs["timeout"]==45
        else:run.assert_not_called()
        return rc
assert sys.flags.isolated
assert invoke("estado","READ_ONLY",0)==0
assert invoke("conciliacion","BUSY",3)==3
assert invoke("estado","STOP_PRESERVE",4)==4
assert invoke("estado --help","READ_ONLY",0)==2
assert invoke("estado","READ_ONLY",1)==4
# Fixed enumeration of most recent complete closed pair. No caller path.
assert ns["latest_pair"](["before-06","after-06","before-07","after-07"])=="07"
def denied(fn):
    try:fn()
    except ns["Guard"]:return
    raise AssertionError("incorrectly admitted")
for names in (["before-07","after-06"],["after-07"],["before-07","after-07","before-08"],["before-07","after-07","after-../etc"],[]):
    denied(lambda:ns["latest_pair"](names))
schema={};exec(Path("agents/efrain/observer-ro-v1/schema-qa.py").read_text(),schema)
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


assert ns["schema"](c)
c.commit()
before=sqlite3.connect(":memory:");c.backup(before)
baseline=ns["logical"](before)
assert ns["deltas"](before,c)=={}
new=u()
c.execute("INSERT INTO recipe_revisions VALUES(?,?,2,?,?,?,?)",(new,project,recipe3,master,canon({"schema":2,"shots":shots}),canon(profile)))
c.executemany("INSERT INTO recipe_inputs VALUES(?,?)",[(new,r) for r in cams+[master]])
diff=ns["deltas"](before,c)
assert diff=={"recipe_revisions":{"added":1,"removed":0,"before":1,"after":2},"recipe_inputs":{"added":3,"removed":0,"before":3,"after":6}}
meta=ns["recipe_delta"](c,diff)
assert meta["classification"]=="EQUIVALENT_METADATA" and meta["requires_separate_acceptance"] is True
out=json.dumps({"delta":diff,"recipe":meta})
assert all(v not in out for v in (owner,project,d3,master,r3,recipe3,new,sha,*cams))
changed=[dict(s) for s in shots];changed[0]["source_start_frame"]+=1
c.execute("UPDATE recipe_revisions SET shots_json=? WHERE id=?",(canon({"schema":2,"shots":changed}),new))
assert ns["recipe_delta"](c,diff)["classification"]=="CONTENT_CHANGED"
c.rollback();assert ns["logical"](c)==baseline==ns["logical"](before)
# Confirm new reader uses actual SQLite query_only and refuses WAL sidecars in scratch.
with tempfile.TemporaryDirectory() as tmp:
    path=Path(tmp)/"core.sqlite"
    disk=sqlite3.connect(path);before.backup(disk);disk.close();path.chmod(0o600)
    with ExitStack() as stack:
        ro,st=ns["open_ro"](stack,path,os.geteuid())
        assert ns["logical"](ro)==baseline
        try:ro.execute("DELETE FROM accounts")
        except sqlite3.OperationalError:pass
        else:raise AssertionError("mutation permitted")
    assert ns["dbstat"](path,os.geteuid())==st
    (Path(str(path)+"-wal")).touch()
    denied(lambda:ns["dbstat"](path,os.geteuid()))
# Static policy scope; live sshd -T / visudo parse separately in CI.
ssh=(P/"sshd.conf").read_text()
assert ssh.count("Match User montara-observer")==1 and "Match all" in ssh
for exact in ("AuthenticationMethods publickey","PasswordAuthentication no","KbdInteractiveAuthentication no","AuthorizedKeysFile /etc/ssh/montara-observer.keys","AuthorizedKeysCommand none","ForceCommand /usr/local/libexec/montara-observer-dispatch","DisableForwarding yes","AllowTcpForwarding no","AllowAgentForwarding no","X11Forwarding no","PermitTunnel no","PermitTTY no","PermitUserRC no"):
    assert exact in ssh
print("OBSERVER_RO_FOCAL=PASS TWO_LITERAL_COMMANDS REVOKED_KEY_OR_RULE_DENIED ARG_ENV_DIGEST_DENIED DISPATCH_DEVNULL SCOPE_CLOSED_PAIR DDL12_DELTA_RECIPE_METADATA QUERY_ONLY NO_ID_OUTPUT")
for name in ("reader.py","dispatch.py","sshd.conf","sudoers","inspect-state","inspect-closed"):
    raw=(P/name).read_bytes()
    print("PIN",name,len(raw),hashlib.sha256(raw).hexdigest(),hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
print("REAL_HOST=0 PERMISSIONS_APPLIED=0 REAL_SSH_AUTH=0 REAL_SUDO_EXECUTION=0 R2_PHYSICAL=0 BUILD=0 WAN=0")
