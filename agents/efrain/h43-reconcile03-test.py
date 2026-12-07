"""Focal reconciliation queries against exact schema12 DDL; synthetic only."""
import ast,hashlib,json,sqlite3,sys
from pathlib import Path
from uuid import uuid4
p=Path("agents/efrain/H43-RECONCILE03-RO.py")
s=p.read_text();ns={"__name__":"testonly"}
exec(compile(s,str(p),"exec"),ns)
schema={}
exec(Path("agents/efrain/h43-reconcile03-schema-qa.py").read_text(),schema)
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
summary=ns["summarize"]
digest=ns["logical"](c)
a=summary(c);assert a["classification"]=="ORIGINALS_ONLY_NO_PERSISTED_MIX" and a["original_kinds"]=={"audio":2,"video":2}
assert ns["logical"](c)==digest
mix=u()
c.execute("INSERT INTO mix_revisions VALUES(?,?,1,NULL,?,?,?)",(mix,project,device,"{}","f"*64))
assert summary(c)["classification"]=="MIX_SAVED_NO_PERSISTED_WORK"
job,task=u(),u()
c.execute("INSERT INTO jobs(id,project_id,request_key,state,generation) VALUES(?,?,?,'cancelled',0)",(job,project,"synthetic"))
c.execute("INSERT INTO tasks(id,job_id,kind,recipe_id,state) VALUES(?,?,'mix',NULL,'cancelled')",(task,job))
c.execute("INSERT INTO mix_tasks(task_id,mix_revision_id) VALUES(?,?)",(task,mix))
assert summary(c)["classification"]=="REVIEW_PERSISTED_WORK_OR_RECIPE"
assert summary(c)["mix_stage_counts"]["task_without_master"]==1
c.execute("UPDATE channel_devices SET revoked=0")
assert summary(c)["classification"]=="REVIEW_LEDGER_OR_SCOPE"
assert c.execute("PRAGMA foreign_key_check").fetchall()==[]
a=summary(c)
out=json.dumps(a)
assert all(x not in out for x in (owner,project,device,mix,job,task,*reps)) and "synthetic" not in a["flags"]
assert len(ns["REPORT03"])==1810 and len(ns["REPORT03"].splitlines())==46
print("H43_RECONCILE03_REPORT_SHA256="+hashlib.sha256(ns["REPORT03"]).hexdigest())
print("H43_RECONCILE03_FOCAL=PASS EXACT_SCHEMA12=1 CASES=4 NO_PRIVATE_IDS=1 NO_DB_MUTATION_BY_QUERY=1")
raw=p.read_bytes()
print("H43_RECONCILE03_SCRIPT="+json.dumps({"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}))
print("REAL_HOST=0 WAN=0 AV=0 ROOT_SCRIPT_EXECUTION=0")
