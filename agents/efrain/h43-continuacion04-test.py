"""Only window04 differential. No wrapper execution, network, host or AV."""
import ast,hashlib,json,re,sqlite3,subprocess,tempfile
from pathlib import Path
from uuid import UUID,uuid4
base=Path("agents/efrain")
p=base/"H43-CONTABO-WINDOW-04.sh"
s=p.read_text();old=(base/"H43-CONTABO-WINDOW-03.sh").read_text()
def blocks(text):
    lines=text.splitlines()
    result=[]
    for i,line in enumerate(lines):
        match=re.search(r"<<'([A-Z]+)'",line)
        if match:
            name=match[1]
            end=lines.index(name,i+1)
            result.append((name,"\n".join(lines[i+1:end])+"\n"))
    return result
new=blocks(s);prior=blocks(old)
assert len(new)==len(prior)
subprocess.run(["bash","-n",str(p)],check=True)
for label,body in new:
    if label in ("SNAPSHOT","CLOSE"):
        subprocess.run(["bash","-n"],input=body,text=True,check=True)
    elif label.startswith("PY"):
        ast.parse(body)
def unique(items,name):
    return next(v for k,v in items if k==name)
assert unique(new,"PYBASE")==unique(prior,"PYBASE")
old_net=unique(prior,"PYNET")
assert unique(new,"PYNET")==old_net.replace('SET="h43_src_03"; TAG="montara-h43-03"','SET="h43_src_04"; TAG="montara-h43-04"').replace('(TAG,"montara-h43-01","montara-h43-02",','(TAG,"montara-h43-01","montara-h43-02","montara-h43-03",').replace("<guard-03-exact>","<guard-04-exact>")
assert unique(new,"CLOSE")==unique(prior,"CLOSE").replace("-03","-04")
report_ns={"__name__":"testonly"}
exec(compile((base/"H43-RECONCILE03-RO.py").read_text(),"reconcile","exec"),report_ns)
prior_report=ast.parse(unique(new,"PYPRIOR")).body[2] if False else next(n for n in ast.parse(unique(new,"PYPRIOR")).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="expected" for t in n.targets))
assert eval(compile(ast.Expression(prior_report.value),"literal","eval"))==report_ns["REPORT03"]
root=next(body for label,body in new if label=="PY" and "def validate_saved" in body)
backup=unique(new,"PYBACKUP")
gate=next(body for label,body in new if label=="PY" and "unexpected persisted effect before admission" in body)
def selected(code,names):
    tree=ast.parse(code)
    return ast.Module(body=[n for n in tree.body if (isinstance(n,ast.FunctionDef) and n.name in names) or (isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id in names for t in n.targets))],type_ignores=[])
ns={"UUID":UUID,"hashlib":hashlib}
exec(compile(selected(root,{"COUNT_SQL","QUIET","TABLES","need","one","counts","logical","scope","histogram","summarize","classify","validate_saved"}),"guard","exec"),ns)
schema={}
exec(Path("agents/efrain/h43-continuacion04-schema-qa.py").read_text(),schema)
c=sqlite3.connect(":memory:")
c.execute("PRAGMA foreign_keys=ON")
for ddl in schema["_mix_schema"](True):c.execute(ddl)
c.execute("PRAGMA user_version=12")
def u():return str(uuid4())
owner,project,device,other=u(),u(),u(),u()
# Use exact columns and constraints from pinned DDL.
c.execute("INSERT INTO accounts VALUES(?)",(owner,))
c.execute("INSERT INTO projects VALUES(?,?,?)",(project,owner,"H4.3 Stage ensayo físico"))
c.execute("INSERT INTO oidc_identities(issuer,subject,account_id) VALUES(?,?,?)",("https://accounts.google.com","synthetic",owner))
c.execute("INSERT INTO pairing_scope VALUES(1,?,?)",("https://example.invalid","h43-physical"))
c.execute("INSERT INTO lifecycle_clock VALUES(1,0)")
c.execute("INSERT INTO channel_devices VALUES(?,?,?,?,?,1)",(device,owner,project,"https://example.invalid","h43-physical"))
c.execute("INSERT INTO channel_credentials VALUES(?,?,?,1)",("a"*64,device,1))
c.execute("INSERT INTO remote_issued_keys VALUES(?,?,?)",("a"*64,"b"*64,1))
c.execute("INSERT INTO remote_invitations(code_hash,owner_id,session_hash,project_id,device_id,expires,confirmed) VALUES(?,?,?,?,?,?,1)",("c"*64,owner,"d"*64,project,device,1))
reps=[]
for kind in ("video","video","audio","audio"):
    asset,rep,loc,selection=u(),u(),u(),u();reps.append(rep)
    c.execute("INSERT INTO assets VALUES(?,?,?)",(asset,project,kind))
    c.execute("INSERT INTO representations VALUES(?,?,1,?,?)",(rep,asset,"e"*64,1))
    c.execute("INSERT INTO lifecycle_originals VALUES(?,?,?,?)",(loc,rep,device,selection))

mix=u()
c.execute("INSERT INTO mix_revisions VALUES(?,?,1,NULL,?,?,?)",(mix,project,device,"{}","f"*64))
c.commit()
assert ns["validate_saved"](c)==(project,owner,"synthetic")
digest=ns["logical"](c);manifest=ns["counts"](c)
with tempfile.TemporaryDirectory() as td:
    d=Path(td)
    for n in ("media","work","artifacts"):(d/n).mkdir()
    backup_ns={"hashlib":hashlib,"d":d}
    exec(compile(selected(backup,{"counts","quiet","logical","continuation_guard"}),"backup_guard","exec"),backup_ns)
    # Exercise exact preadmission statements, without root/host or the open call.
    body=next(n.body for n in ast.parse(gate).body if isinstance(n,ast.With))
    gate_code=compile(ast.Module(body=body,type_ignores=[]),"admission","exec")
    def check_gate(expected_digest):
        c.commit()
        try:exec(gate_code,{"c":c,"expected":{"project":project,"owner":owner,"logical_sha256":expected_digest},"p":{"allowed_subjects":["synthetic"]}})
        finally:c.rollback();c.execute("PRAGMA query_only=OFF")
    def denied(f):
        try:f()
        except (AssertionError,ValueError):return
        raise AssertionError("unexpected approval")
    backup_ns["continuation_guard"](c,digest,0);check_gate(digest)
    assert ns["logical"](c)==digest
    # Change bytes without changing counts: digest, not counters, is decisive.
    c.execute("UPDATE mix_revisions SET plan_sha256=? WHERE id=?",("0"*64,mix))
    assert ns["counts"](c)==manifest
    denied(lambda:backup_ns["continuation_guard"](c,digest,0));denied(lambda:check_gate(digest))
    c.execute("UPDATE mix_revisions SET plan_sha256=? WHERE id=?",("f"*64,mix));c.commit()
    assert ns["logical"](c)==digest
    c.execute("UPDATE mix_revisions SET revision=2 WHERE id=?",(mix,))
    denied(lambda:ns["validate_saved"](c));c.rollback()
    c.execute("UPDATE channel_devices SET revoked=0")
    denied(lambda:ns["validate_saved"](c));c.rollback()
    c.execute("UPDATE channel_credentials SET revoked=0")
    denied(lambda:ns["validate_saved"](c));c.rollback()
    job=u();c.execute("INSERT INTO jobs(id,project_id,request_key,state,generation) VALUES(?,?,?,'cancelled',0)",(job,project,"synthetic"))
    denied(lambda:ns["validate_saved"](c));c.rollback()
    c.execute("DELETE FROM mix_revisions");denied(lambda:ns["validate_saved"](c));c.rollback()
    (d/"work"/"unexpected").touch();denied(lambda:backup_ns["continuation_guard"](c,digest,0))
    assert ns["logical"](c)==digest
# Ordering assertions must look at executable lines, not embedded reports.
order=['mark "H43_AFTER03_STATE_EXACT=PASS"','mark "CUTOFF_ARMED_EMPTY_ADMISSION=PASS','mark "H43_WEB_READY_COMPANION_DENIED=PASS"','mark "H43_AFTER03_DIGEST_UNCHANGED_BEFORE_ADMISSION=PASS"','logged python3 -I -B "$T/net.py" allow','mark "H43_WAN_READY=PASS"']
indices=[s.index("\n"+k) for k in order];assert indices==sorted(indices)
raw=p.read_bytes();lines=raw.splitlines(keepends=True)
split=next(i for i in range(len(lines)) if sum(map(len,lines[:i]))>=len(raw)//2)
part1=b"".join(lines[:split]);part2=b"".join(lines[split:])
assert max(len(part1),len(part2))<65536
print("H43_WINDOW04_FOCAL=PASS exact_DDL=1 same_counts_different_digest_DENIED=1 historical_R1=1 revoked_only=1 no_work=1 roots_empty=1 order=1")
print("H43_WINDOW04_HASHES="+json.dumps({"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),"split_after_line":split,"part1":len(part1),"part2":len(part2)}))
print("REAL_HOST=0 ROOT_SCRIPT_EXECUTION=0 WAN=0 AV=0")
