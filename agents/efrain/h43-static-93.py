"""Static-only #93: parse scripts including nested generated heredocs; execute no operator code."""
import ast,hashlib,json,re,subprocess
from pathlib import Path
root=Path("agents/efrain")
paths=[root/f"H43-CONTABO-{p}-01.sh" for p in ("BUILD","INSTALL","WINDOW")]
def block(s,tag):
    a=s.split("<<'"+tag+"'\n")
    assert len(a)==2,tag
    return a[1].split("\n"+tag+"\n")[0]
def source(ref,path):
    return subprocess.check_output(["git","show",ref+":"+path],text=True)
old=source("01554782b501f80a86f2b8a13591c7036df49fce","agents/efrain/H312-WAN-AV-WINDOW-02.sh")
delta=json.loads(source("a0178bdf0130431166b3c949cc1875a1554d864b","agents/efrain/H43-CONTABO-DEPLOYMENT-DELTA.json"))
counts={"shell":0,"python":0}
def syntax(s):
    subprocess.run(["bash","-n"],input=s,text=True,check=True)
    counts["shell"]+=1
    # Delimited here-docs in these reviewed scripts, including shell-within-shell.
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
            ast.parse(body,filename=tag);counts["python"]+=1
        if tag in ("CLOSE","SNAPSHOT"):syntax(body)
for p in paths:syntax(p.read_text())
build,install,window=[p.read_text() for p in paths]
assert block(window,"PYBASE")==block(old,"PYBASE")==block(install,"PYBASE")
n=block(old,"PYNET")
for e in delta["network"]["exact_replacements"]:
    assert n.count(e["from"])==1
    n=n.replace(e["from"],e["to"])
assert block(window,"PYNET")==n
# Validate nested close/snapshot extraction and only H43 units are stop targets.
close=block(window,"CLOSE");snap=block(window,"SNAPSHOT")
assert 'for u in montara-h43-relay.service montara-h43-ingress.service montara-h43-core.service; do\n    timeout 20s systemctl stop "$u"' in close
assert 'snapshot "$1"' in snap and 'mode=ro' in block(window,"PYBACKUP")
assert '== (12,)' in block(window,"PYBACKUP") or '==(12,)' in block(window,"PYBACKUP")
assert "prior_state" not in block(window,"PYBACKUP") and 'state differs from sealed H43 initial' in block(window,"PYBACKUP")
assert close.index('"$T/net.py" deny')<close.index('systemctl stop "$u"')<close.index('"$T/net.py" retire_ufw')<close.index('"$T/snapshot.sh" after')
assert window.index('systemd-run --unit="$CUT" --on-active=55min')<window.index('"$T/net.py" arm')<window.index('systemctl start "$CORE"')<window.index('H43_WEB_READY_COMPANION_DENIED=PASS')<window.index('H43_OWNER_PROJECT_EXACT_READBACK=PASS')<window.index('"$T/net.py" allow')<window.index('systemctl start "$RELAY"')<window.index('"$T/net.py" open "$deadline"')
assert "systemctl start" not in install and 'nft -f' not in install and 'ufw allow' not in install
assert 'FER_JM_H43_BUILD_APPROVED' in build and 'FER_JM_H43_PRIVATE_INSTALL_APPROVED' in install and 'FER_JM_H43_WAN_APPROVED' in window
assert 'SOURCE_DATE_EPOCH=1796579379' in build and '25ce2b486a9632622324ff0bf1e69c51d9d3b191bd972546bbe922aa46691a0f' in build+install
assert '4bf80e34cb3a97283dd86ddd121e3ad6189a6e779f3de5f8c12f3834c15ee79b' in build
assert 'PrivateNetwork=yes' in install and 'PrivateNetwork=yes' in snap
assert 'H43_SETUP_NAMESPACE_OLD_STATE_DENIED=PASS' in install
assert 'close_at"]=now+3600' in install and 'profile["close_at"]=0' in install
assert 'H43_PRIVATE_INSTALL=PASS' in install and 'H43_WAN_HOST=PASS' in window
assert len(re.findall(r"^cat >\"\$T/montara-h43-(?:core|ingress|relay)\.service\" <<'UNIT_H43'$",install,re.M))==3
# Exact closed unit templates previously accepted, no new privileges.
for name,v in delta["unit_templates_review_only"].items():
    start='cat >"$T/'+name+'" <<\'UNIT_H43\'\n'
    assert start in install and install.split(start)[1].split("\nUNIT_H43\n")[0]==v.rstrip("\n")
print("H43_STATIC_DELTA=PASS shell="+str(counts["shell"])+" python="+str(counts["python"])+" BASE_EXACT=1 NETWORK_DELTA=2 ORDER=PASS")
for p in paths:
    raw=p.read_bytes()
    print("H43_SCRIPT="+json.dumps({"name":p.name,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()},sort_keys=True))
print("OPERATOR_EXECUTION=0 BUILD=0 HOST=0 WAN=0 AV=0")
