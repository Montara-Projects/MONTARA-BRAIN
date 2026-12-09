"""Only approved selector delta; previous CI/security matrices not repeated."""
import ast,hashlib,subprocess
from pathlib import Path
BASE="146e6f2fa625aa68a026b8ada1816ab79e5b8411"
P=Path("agents/efrain/observer-ro-v1")
def prior(name):
    return subprocess.check_output(["git","show",BASE+":"+str(P/name)])
def read(name):return (P/name).read_bytes()
def sha(v):return hashlib.sha256(v).hexdigest()
old=prior("reader.py");new=read("reader.py")
a=old.index(b"def latest_pair(");z=old.index(b"def root_report(",a)
a2=new.index(b"def latest_pair(");z2=new.index(b"def root_report(",a2)
assert old[:a]==new[:a2] and old[z:]==new[z2:],"other reader behavior changed"
for name in ("dispatch.py","sshd.conf","test-observer.py","schema-qa.py"):
    assert prior(name)==read(name),name
for name in ("inspect-state","inspect-closed"):
    assert read(name)==prior(name).replace(sha(old).encode(),sha(new).encode())
expected=prior("sudoers")
for name in ("inspect-state","inspect-closed"):
    expected=expected.replace(sha(prior(name)).encode(),sha(read(name)).encode())
assert read("sudoers")==expected
ns={"__name__":"testonly"}
exec(compile(new,"reader.py","exec"),ns)
select=ns["latest_pair"]
ordinary=["before-06","after-06","before-07","after-07"]
assert select(ordinary)=="07"
assert select(["after-recovery04",*ordinary])=="07"
assert select([*reversed(ordinary),"after-recovery04"])=="07"
assert select(["after-recovery04",*ordinary,"before-08","after-08"])=="08"
assert select(["after-recovery04","before-07","after-07","after-06"])=="07"
# No fallback, no wildcard recovery exception, no ambiguous pair.
bad=[
 ["before-07","after-06"],["after-07"],["before-07","after-07","before-08"],
 ["before-07","after-07","after-../etc"],[],
 ["after-recovery04"],["after-recovery04",*ordinary,"before-08"],
 ["after-recovery04",*ordinary,"after-08"],
 [*ordinary,"after-recovery05"],[*ordinary,"before-recovery04"],
 [*ordinary,"after-recovery04.tmp"],[*ordinary,"after-recovery04/other"],
 [*ordinary,"before-07"],[*ordinary,"after-07"],
 ["after-recovery04","before-00","after-00"],
]
for names in bad:
    try:select(names)
    except ns["Guard"]:continue
    raise AssertionError("incorrectly admitted "+repr(names))
print("OBSERVER_SELECTOR_DELTA=PASS EXACT_RECOVERY04_IGNORED LATEST_07 LATEST_ADVANCES NEGATIVE15 NO_FALLBACK NO_OTHER_READER_CHANGE WRAPPERS_PIN_ONLY SUDOERS_DIGEST_ONLY DISPATCH_SSH_UNCHANGED")
for name in ("reader.py","inspect-state","inspect-closed","sudoers","dispatch.py","sshd.conf"):
    data=read(name)
    print("PIN",name,len(data),sha(data),hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest())
print("REAL_HOST=0 PERMISSIONS_APPLIED=0 REAL_SSH_AUTH=0 REAL_SUDO_EXECUTION=0 R2_PHYSICAL=0 BACKUPS_CHANGED=0 PRIOR_TESTS_REPEATED=0 BUILD=0 WAN=0")
