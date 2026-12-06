"""Only syntax, new continuation predicate and source comparison. No operator execution."""
import ast,hashlib,json,re,sqlite3,subprocess,tempfile
from pathlib import Path
from uuid import uuid4
p=Path("agents/efrain/H43-CONTABO-WINDOW-03.sh")
s=p.read_text()
old=subprocess.check_output(["git","show","e1411b26cbf33ca4213025aa9f3879eb0d1d3b63:agents/alfred/H43-CONTABO-WINDOW-02.sh"],text=True)
def block(s,tag):
    a=s.split("<<'"+tag+"'\n");assert len(a)==2,tag
    return a[1].split("\n"+tag+"\n")[0]
counts={"shell":0,"python":0}
parsed=[]
def syntax(s):
    subprocess.run(["bash","-n"],input=s,text=True,check=True)
    counts["shell"]+=1
    lines=s.splitlines(keepends=True)
    j=0
    while j<len(lines):
        line=lines[j];j+=1
        m=re.search(r"<<'([A-Z_0-9]+)'",line)
        if not m:continue
        tag=m.group(1);start=j
        while j<len(lines) and lines[j].rstrip("\n")!=tag:j+=1
        assert j<len(lines),(tag,start)
        body="".join(lines[start:j]);j+=1
        if tag.startswith("PY"):
            t=ast.parse(body,filename=tag);parsed.append(t);counts["python"]+=1
        if tag in ("CLOSE","SNAPSHOT"):syntax(body)
syntax(s)
assert block(s,"PYBASE")==block(old,"PYBASE")
n=block(old,"PYNET")
for a,b in [('SET="h43_src_02"; TAG="montara-h43-02"','SET="h43_src_03"; TAG="montara-h43-03"'),('(TAG,"montara-h43-01","montara-wan73-01"','(TAG,"montara-h43-01","montara-h43-02","montara-wan73-01"')]:
    assert n.count(a)==1;n=n.replace(a,b)
assert block(s,"PYNET")==n
oldbackup=block(old,"PYBACKUP");newbackup=block(s,"PYBACKUP")
a=oldbackup.index("def continuation_guard(");b=oldbackup.index('target=stage/"core.sqlite"',a)
x=newbackup.index("def preserved_scope(");y=newbackup.index('target=stage/"core.sqlite"',x)
assert oldbackup[:a]==newbackup[:x] and oldbackup[b:]==newbackup[y:]
# Same actual predicate embedded in three different read-only boundaries.
scopes=[n for t in parsed for n in ast.walk(t) if isinstance(n,ast.FunctionDef) and n.name=="preserved_scope"]
assert len(scopes)==3 and len(set(ast.dump(n,include_attributes=False) for n in scopes))==1
close=block(s,"CLOSE")
oldclose=block(old,"CLOSE")
assert close==oldclose.replace("h43-window-02","h43-window-03").replace("90-h43-02.conf","90-h43-03.conf").replace("/var/lib/montara-h43-backups/after-02","/var/lib/montara-h43-backups/after-03").replace("h43-contabo-cutoff-02.txt","h43-contabo-cutoff-03.txt")
opening=s[s.index('phase=ARM_WAN\n'):]
assert opening.index('systemd-run --unit="$CUT" --on-active=55min')<opening.index('"$T/net.py" arm')<opening.index('systemctl start "$CORE"')<opening.index('H43_WEB_READY_COMPANION_DENIED=PASS')<opening.index('read -r -t "$remaining" approval')<opening.index('H43_INIT_READY_NO_EFFECTS_OPERATOR_CONFIRMED=PASS')<opening.index('"$T/net.py" allow')<opening.index('systemctl start "$RELAY"')<opening.index('"$T/net.py" open "$deadline"')
assert s.count('mark "WAN_CONTROL_CLOSE_AT_EPOCH=')==1 and s.count('mark "CORE_CLOSE_AT_EPOCH=')==1
assert '"$BK" "$pin" "$dev" "$ino" "$T"' in s
assert 'd=b/"after-02"' in s and 'print(v["logical_sha256"])' in s and 'state differs from sealed H43 after-02' in s
assert 'assert {"project":project,"owner":owner}==expected' in s and 'p["allowed_subjects"]==[sub]' in s
assert "FER_JM_H43_WAN03_APPROVED" in s and "propietario crea su proyecto unico" not in s
prior=ast.parse(block(s,"PYPRIOR"))
e=next(n for n in prior.body if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="expected")
# Literal sanitized report only; no other code from operator script executed.
assert isinstance(e.value,ast.Call) and isinstance(e.value.func,ast.Attribute) and isinstance(e.value.func.value,ast.Constant)
raw=e.value.func.value.value.encode("ascii")
assert len(raw)==1753 and len(raw.splitlines())==45 and b"H43_WAN_HOST=PASS ATTENDED_INT=1\n" in raw
print("H43_PRIOR_REPORT_SHA256="+hashlib.sha256(raw).hexdigest())
# Minimal in-memory schema with the columns queried by the exact new guard.
# Not a product/storage test; no files outside scratch or actual account identities.
t=ast.parse(newbackup)
funcs=[n for n in t.body if isinstance(n,ast.FunctionDef) and n.name in ("counts","quiet","logical","preserved_scope","continuation_guard")]
assert len(funcs)==5
with tempfile.TemporaryDirectory() as tmp:
    d=Path(tmp)
    for name in ("media","work","artifacts"):(d/name).mkdir()
    ns={"hashlib":hashlib,"d":d}
    exec(compile(ast.Module(body=funcs,type_ignores=[]),"<new-guard-functions>","exec"),ns)
    c=sqlite3.connect(":memory:")
    c.execute("PRAGMA user_version=12")
    schema={"accounts":"id TEXT","projects":"id TEXT,owner_id TEXT,name TEXT","oidc_identities":"issuer TEXT,subject TEXT,account_id TEXT",
            "channel_devices":"revoked INTEGER","channel_credentials":"revoked INTEGER","companion_grants":"revoked INTEGER",
            "jobs":"state TEXT","attempts":"state TEXT","companion_deliveries":"receipt TEXT","remote_invitations":"confirmed INTEGER"}
    scopefunc=next(n for n in funcs if n.name=="preserved_scope")
    tablelist=next(n.iter for n in ast.walk(scopefunc) if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=="table")
    for table in ast.literal_eval(tablelist):schema.setdefault(table,"id INTEGER")
    for name,cols in schema.items():c.execute("CREATE TABLE "+name+" ("+cols+")")
    owner,project=str(uuid4()),str(uuid4())
    c.execute("INSERT INTO accounts VALUES(?)",(owner,))
    c.execute("INSERT INTO projects VALUES(?,?,?)",(project,owner,"H4.3 Stage ensayo físico"))
    c.execute("INSERT INTO oidc_identities VALUES(?,?,?)",("https://accounts.google.com","synthetic-sub",owner))
    digest=ns["logical"](c);ns["continuation_guard"](c,digest,0)
    assert ns["preserved_scope"](c)[:2]==(project,owner)
    def denied(sql,args=(),recompute=False):
        c.execute("SAVEPOINT negative")
        try:
            c.execute(sql,args)
            try:ns["continuation_guard"](c,ns["logical"](c) if recompute else digest,0)
            except AssertionError:pass
            else:raise RuntimeError("guard admitted change")
        finally:c.execute("ROLLBACK TO negative");c.execute("RELEASE negative")
    denied("UPDATE projects SET id=?",(str(uuid4()),))
    denied("UPDATE oidc_identities SET subject='other'")
    denied("INSERT INTO remote_invitations VALUES(1)",recompute=True)
    denied("INSERT INTO channel_credentials VALUES(1)",recompute=True)
    denied("INSERT INTO jobs VALUES('succeeded')",recompute=True)
    denied("INSERT INTO recipe_revisions VALUES(1)",recompute=True)
    denied("DELETE FROM projects",recompute=True)
    ns["continuation_guard"](c,digest,0)
print("H43_CONTINUATION_SYNTHETIC_GUARD=PASS POSITIVE=1 NEGATIVE=7")
print("H43_WINDOW03_STATIC=PASS shell="+str(counts["shell"])+" python="+str(counts["python"])+" BASE_EXACT=1 NETWORK_DELTA=2 BACKUP_BODY_EXACT=1 CLOSE_NAMESPACE_ONLY=1 ORDER=PASS")
data=p.read_bytes()
parts=data.splitlines(keepends=True)
mid=len(parts)//2
first=b"".join(parts[:mid]);second=b"".join(parts[mid:])
assert len(first)<65536 and len(second)<65536 and first+second==data
print("H43_WINDOW03="+json.dumps({"bytes":len(data),"blob":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest(),"sha256":hashlib.sha256(data).hexdigest(),"split_after_lines":mid,"parts":[len(first),len(second)]},sort_keys=True))
print("OPERATOR_EXECUTION=0 HOST_MUTATIONS=0 WAN=0 AV=0")
