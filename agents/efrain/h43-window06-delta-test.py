"""Only window06 delta: no replay of window05 CI, host, or Core."""
import hashlib, ast, subprocess, re, json, difflib, io, contextlib, tempfile
from pathlib import Path
base=Path("agents/efrain/H43-CONTABO-WINDOW-05.sh").read_text()
p=Path("agents/efrain/H43-CONTABO-WINDOW-06.sh")
raw=p.read_bytes()
source=raw.decode("utf-8")
def heredoc(s,tag):
    start=s.index("\n",s.index("<<'"+tag+"'"))+1
    return s[start:s.index("\n"+tag+"\n",start)]+"\n"
assert hashlib.sha256(base.encode()).hexdigest()=="7c261e7cddb7e93c973fb54c1853a54c68f907ba84aca1dec86af9ae52b67a39"
# Whole-file allowlist of the reviewed delta. Anything else fails.
expected=base
for a,z in [
 ("window 05, terminal after-recovery04 baseline.","window 06, terminal after-05 baseline."),
 ("FER_JM_H43_WAN05_ORDINARY_APPROVED","FER_JM_H43_WAN06_ORDINARY_APPROVED"),
 ("h43-window-05","h43-window-06"),("h43-cutoff-05","h43-cutoff-06"),
 ("h43-contabo-result-05.txt","h43-contabo-result-06.txt"),
 ("h43-contabo-ready-05.txt","h43-contabo-ready-06.txt"),
 ("h43-contabo-cutoff-05.txt","h43-contabo-cutoff-06.txt"),
 ("h43-contabo-web-ready-05.txt","h43-contabo-web-ready-06.txt"),
 ("attempt=05 ordinary_format6=1","attempt=06 ordinary_format6=1"),
 ("<guard-05-exact>","<guard-06-exact>"),("h43_src_05","h43_src_06"),
 ('TAG="montara-h43-05"','TAG="montara-h43-06"'),
 ("before-05","before-06"),("after-05","after-06"),("$mode-05","$mode-06"),
 ("90-h43-05.conf","90-h43-06.conf"),
 ("# BRAIN #94: ordinary format6 WAN window 06, terminal after-06 baseline.","# BRAIN #94: ordinary format6 WAN window 06, terminal after-05 baseline."),
 ("# Closed 04 report proves withdrawal/backup, not terminality; terminal recovery is separately sealed.\n# Preserve original report; never treat STOP 04 as a successful AV run.","# Closed 05 report proves withdrawal/backup/history/quiescence before admission.\n# Preserve original report; never treat STOP 05 as a successful handoff or AV run."),
 ("montara-h43-cutoff-04.timer montara-h43-cutoff-04.service; do","montara-h43-cutoff-04.timer montara-h43-cutoff-04.service montara-h43-cutoff-05.timer montara-h43-cutoff-05.service; do"),
 ('"$C/relay/h43-window-04.conf" "$C/core/.h43-window-04" "$C/core/.h43-window-06"','"$C/relay/h43-window-04.conf" "$C/relay/h43-window-05.conf" "$C/core/.h43-window-04" "$C/core/.h43-window-05" "$C/core/.h43-window-06"'),
 ('len(raw)==1871 and hashlib.sha256(raw).hexdigest()=="f705f8d11ece045491f372e536d795c5f3c1d36bca9630b2ecb5ef1c142a33c2"','len(raw)==1660 and hashlib.sha256(raw).hexdigest()=="4577798142201ba4a011cefd8b070244257bf187de7b15e1844b1e4cb6363f05"'),
 ("prior closed attempt04 report not unique","prior closed attempt05 report not unique"),
 ('(TAG,"montara-h43-01","montara-h43-02","montara-h43-03","montara-h43-04",','(TAG,"montara-h43-01","montara-h43-02","montara-h43-03","montara-h43-04","montara-h43-05",'),
 ("state differs from sealed H43 after-recovery04","state differs from sealed H43 after-05"),
 ("# Terminal baseline is the accepted, root-sealed after-recovery04; no earlier","# Terminal baseline is the accepted, root-sealed after-05; no earlier"),
 ('snapshot(b,"after-recovery04","after",pin,identity,True)','snapshot(b,"after-05","after",pin,identity,True)'),
 ('b/"after-recovery04/authority/authority.json"','b/"after-05/authority/authority.json"'),
 ("H43_AFTER_RECOVERY04_STATE_EXACT=PASS","H43_AFTER05_STATE_EXACT=PASS"),
 ("H43_AFTER_RECOVERY04_DIGEST_UNCHANGED_BEFORE_ADMISSION=PASS","H43_AFTER05_DIGEST_UNCHANGED_BEFORE_ADMISSION=PASS")
]:
    assert a in expected,a
    expected=expected.replace(a,z)
assert source==expected,"unapproved delta"
assert "after-recovery04" not in source
assert heredoc(source,"PYBASE")==heredoc(base,"PYBASE")
# All terminal predicates and durable-history comparison are inherited verbatim.
old=ast.parse(heredoc(base,"PYTERMINAL"))
new=ast.parse(heredoc(source,"PYTERMINAL"))
def defs(t):return {n.name:ast.dump(n,include_attributes=False) for n in t.body if isinstance(n,ast.FunctionDef)}
assert {k:v for k,v in defs(old).items() if k!="main"}=={k:v for k,v in defs(new).items() if k!="main"}
# Exercise only main's new routing with isolated stubs; no DB, host, root or existing tests.
ns={"__name__":"testonly"}
exec(compile(heredoc(source,"PYTERMINAL"),"terminal.py","exec"),ns)
calls=[]
pin="a"*64;digest="b"*64
@contextlib.contextmanager
def snap(b,name,phase,pin_arg,identity,quiet):
    calls.append((name,phase,quiet))
    assert pin_arg==pin and identity==[7,9]
    yield name,{"logical_sha256":digest}
def read(p,owner,limit):
    calls.append(("read",str(p)))
    assert limit==65536
    return b"synthetic-authority"
def validate(c):
    assert c=="after-05"
    return "synthetic-project","synthetic-owner","synthetic-sub"
ns.update(snapshot=snap,private_read=read,validate_terminal=validate,scope=lambda c:("synthetic-project","synthetic-owner","synthetic-sub"),history_preserved=lambda a,b:calls.append(("history",a,b)))
# Replace only main's dependency namespace, not Python's global OS module.
import types
ns["os"]=types.SimpleNamespace(geteuid=lambda:0)
ns["pwd"]=types.SimpleNamespace(getpwnam=lambda name:types.SimpleNamespace(pw_uid=42))
with tempfile.TemporaryDirectory() as d:
    t=Path(d);b=t/"backups"
    (t/"profile.closed").write_text(json.dumps({"allowed_subjects":["synthetic-sub"],"db_identity":[7,9],"ca_sha256":pin,"close_at":0}))
    ns["sys"]=types.SimpleNamespace(argv=["terminal.py","before",str(b),pin,"7","9",str(t)],flags=types.SimpleNamespace(optimize=0))
    with contextlib.redirect_stdout(io.StringIO()) as out:ns["main"]()
    assert out.getvalue()==digest+"\n"
    assert calls[0]==("after-05","after",True) and ("read",str(b/"after-05/authority/authority.json")) in calls
    assert json.loads((t/"scope.closed").read_text())=={"project":"synthetic-project","owner":"synthetic-owner","logical_sha256":digest}
    calls.clear()
    ns["sys"].argv[1]="after"
    ns["main"]()
    assert calls[:2]==[("before-06","before",True),("after-06","after",False)]
    assert ("history","before-06","after-06") in calls
    assert ("read",str(b/"before-06/authority/authority.json")) in calls and ("read",str(b/"after-06/authority/authority.json")) in calls
# Syntax only; never execute wrapper. Complete-file comparison covers all other guards.
subprocess.run(["bash","-n",str(p)],check=True)
for tag in ("SNAPSHOT","CLOSE"):subprocess.run(["bash","-n"],input=heredoc(source,tag),text=True,check=True)
for tag in ("PYPRIOR","PYNET","PYBACKUP","PYTERMINAL","PYBASE"):compile(heredoc(source,tag),tag,"exec")
lines=source.splitlines(keepends=True)
split=sum(len(l.encode("utf-8")) for l in lines[:len(lines)//2])
print("H43_WINDOW06_DELTA=PASS EXACT_ALLOWLIST PRIOR05_PIN BASELINE_AFTER05 OUTPUT_BEFORE06_AFTER06 PREDICATES_UNCHANGED TRANSPORT_CUTOFF_UNCHANGED BASH_AST")
print("SCRIPT06="+json.dumps({"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),"split_lines":len(lines)//2,"part1":split,"part2":len(raw)-split}))
print("REAL_HOST=0 ROOT_SCRIPT_EXECUTION=0 WAN=0 AV=0 PRIOR_TESTS_REPEATED=0")
