"""Window05 focal only: terminal baseline and history guard; never invoke wrapper/main."""
import hashlib,json,sqlite3
from pathlib import Path
from uuid import uuid4
import ast,re,subprocess,tempfile
p=Path("agents/efrain/H43-CONTABO-WINDOW-05.sh");raw=p.read_bytes();source=raw.decode("utf-8")
base=Path("agents/efrain/H43-CONTABO-WINDOW-04.sh").read_text()
def heredoc(s,tag):
    start=s.index("\n",s.index("<<\'"+tag+"\'"))+1
    return s[start:s.index("\n"+tag+"\n",start)]+"\n"
ns={"__name__":"testonly"};exec(compile(heredoc(source,"PYTERMINAL"),"terminal.py","exec"),ns)
schema={};exec(Path("agents/efrain/h43-window05-schema-qa.py").read_text(),schema)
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
baseline=ns["logical"](c);assert ns["validate_terminal"](c)==(project,owner,"synthetic") and ns["logical"](c)==baseline
assert ns["image_schema"](c)
def denied(fn):
    try:fn()
    except (ValueError,AssertionError):return
    raise AssertionError("incorrectly accepted")
def invalid(sql,args=()):
    c.execute(sql,args)
    denied(lambda:ns["validate_terminal"](c))
    c.rollback()
invalid("UPDATE attempts SET generation=2")
invalid("UPDATE jobs SET state='running'")
invalid("UPDATE channel_credentials SET revoked=0 WHERE device_id=?",(d2,))
invalid("UPDATE channel_devices SET revoked=0 WHERE id=?",(d2,))
invalid("INSERT INTO companion_grants VALUES(?,?, 'execute',70,0)",("3"*64,attempt))
invalid("UPDATE mix_revisions SET parent_id=NULL WHERE id=?",(r2,))
# Reuse exact backup guard, extract only pure defs; no invocation of backup.py.
backup=heredoc(source,"PYBACKUP")
tree=ast.parse(backup);functions=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in ("counts","quiet","logical","continuation_guard")]
with tempfile.TemporaryDirectory() as tmp:
    d=Path(tmp)
    for n in ("media","work","artifacts"):(d/n).mkdir()
    guard={"d":d,"hashlib":hashlib,"time":__import__("time")}
    exec(compile(ast.Module(body=functions,type_ignores=[]),"backup_guard","exec"),guard)
    guard["continuation_guard"](c,baseline,0)
    # Same counts but changed row must be rejected before backup.
    c.execute("UPDATE jobs SET request_key='wrong'")
    denied(lambda:guard["continuation_guard"](c,baseline,0));c.rollback()
    (d/"work"/"unexpected").touch()
    denied(lambda:guard["continuation_guard"](c,baseline,0))
    (d/"work"/"unexpected").unlink()
    # Read-only gate uses exact same iterdump definition as backup.
    gate=source[source.index('phase=OWNER_INIT_GATE'):source.index('phase=UFW_EXACT')]
    assert 'expected["logical_sha256"]' in gate and 'h.update(line.encode("utf-8")+b"\\n")' in gate
# Post-window new fresh device and R3 are additive, old cancellation stays exact.
prior=sqlite3.connect(":memory:");c.backup(prior)
tracks3,_=device(u(),0,"4")
new_dev=c.execute("SELECT id FROM channel_devices WHERE revoked=0").fetchone()[0]
r3,_,_=save(new_dev,3,r2,tracks3)
c.execute("UPDATE lifecycle_clock SET high_water=100 WHERE singleton=1")
c.execute("DELETE FROM pairing_nonce_history WHERE fingerprint IN (SELECT fingerprint FROM channel_credentials)")
c.commit()
post=ns["logical"](c)
ns["history_preserved"](prior,c)
assert ns["logical"](prior)==baseline and ns["logical"](c)==post
denied(lambda:ns["validate_terminal"](c)) # not another admissible baseline
def history_invalid(sql,args=()):
    c.execute(sql,args);denied(lambda:ns["history_preserved"](prior,c));c.rollback()
history_invalid("UPDATE jobs SET request_key='changed' WHERE id=?",(job,))
history_invalid("UPDATE mix_revisions SET plan_sha256=? WHERE id=?",("0"*64,r1))
history_invalid("UPDATE companion_deliveries SET envelope='{}' WHERE attempt_id=?",(attempt,))
history_invalid("UPDATE channel_devices SET revoked=0 WHERE id=?",(d1,))
history_invalid("UPDATE remote_invitations SET expires=expires+1 WHERE device_id=?",(d1,))
history_invalid("DELETE FROM lifecycle_originals WHERE device_id=?",(d2,))
history_invalid("DELETE FROM pairing_nonce_history WHERE fingerprint=?",("9"*64,))
assert ns["logical"](c)==post
# No network/root script execution. Compile only and compare transport byte-for-byte
# except explicit namespace/old-tag collision checks and trace labels.
assert heredoc(source,"PYBASE")==heredoc(base,"PYBASE")
expected_net=heredoc(base,"PYNET").replace('SET="h43_src_04"; TAG="montara-h43-04"','SET="h43_src_05"; TAG="montara-h43-05"').replace('<guard-04-exact>','<guard-05-exact>').replace('(TAG,"montara-h43-01","montara-h43-02","montara-h43-03",','(TAG,"montara-h43-01","montara-h43-02","montara-h43-03","montara-h43-04",')
assert heredoc(source,"PYNET")==expected_net
assert heredoc(source,"PYBACKUP")==heredoc(base,"PYBACKUP").replace("sealed H43 after-03","sealed H43 after-recovery04")
# Check all bash and Python heredocs using syntax only. No shell main.
subprocess.run(["bash","-n",str(p)],check=True)
for tag in ("SNAPSHOT","CLOSE"):
    subprocess.run(["bash","-n"],input=heredoc(source,tag),text=True,check=True)
# Identify Python heredocs by command header; multiple PY labels supported.
lines=source.splitlines(keepends=True)
i=0;compiled=0
while i<len(lines):
    line=lines[i]
    if "<<" in line and (line.lstrip().startswith("python3 ") or line.lstrip().startswith("cat >") or "python3 -I -B" in line):
        m=re.search(r"<<'([A-Z]+)'",line)
        if m and m[1] not in ("SNAPSHOT","CLOSE","UNIT"):
            tag=m[1];j=i+1
            while j<len(lines) and lines[j].strip()!=tag:j+=1
            assert j<len(lines)
            compile("".join(lines[i+1:j]),"heredoc-"+tag,"exec");compiled+=1;i=j
    i+=1
assert compiled>=12
order=['phase=BACKUP_BEFORE','phase=ARM_WAN','phase=CORE_LOCAL_READY','phase=TUNNEL_READY','phase=OWNER_INIT_GATE','H43_AFTER_RECOVERY04_DIGEST_UNCHANGED_BEFORE_ADMISSION=PASS','phase=UFW_EXACT','phase=RELAY_CLOSED_GATE','phase=ADMIT_ONE','phase=ATTENDED_WAN']
indices=[source.index(t) for t in order];assert indices==sorted(indices)
assert 'snapshot(b,"after-recovery04","after",pin,identity,True)' in source
assert 'snapshot(b,"before-05","before",pin,identity,True)' in source and 'snapshot(b,"after-05","after",pin,identity,False)' in source
assert 'H43_HISTORICAL_ROWS=REVIEW_PRESERVE_STATE' in source and 'POST_WINDOW_DB_CA_BACKUP=PASS' in source
assert "FER_JM_H43_WAN05_ORDINARY_APPROVED" in source and "FER_JM_H43_WAN04_APPROVED" not in source
assert 'read -r prior_digest < <(python3 -I -B "$T/terminal.py" before' in source
assert 'deadline=$(( $(date +%s) + 3600 ))' in source and '--on-active=55min' in source and 'deadline-600' in source
# All staging is by exact bytes, split only at complete line, not arbitrary truncation.
split=sum(len(l.encode("utf-8")) for l in lines[:len(lines)//2])
print("H43_WINDOW05_FOCAL=PASS TERMINAL_BASELINE=1 DDL12=1 NEGATIVE_BASELINE=6 DIGEST_AND_ROOTS=2 ADDITIVE_R3=1 HISTORICAL_NEGATIVE=7 CONTRACT_NONCE_COLLECTION=1 NO_MUTATION=1")
print("H43_WINDOW05_TRANSPORT=PASS PYBASE_EXACT PYNET_NAMESPACE_ONLY BACKUP_GUARD_ONLY BASH_AST_ORDER CUTOFF_UNCHANGED")
print("SCRIPT05="+json.dumps({"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),"split_lines":len(lines)//2,"part1":split,"part2":len(raw)-split}))
print("REAL_HOST=0 ROOT_SCRIPT_EXECUTION=0 WAN=0 AV=0")
