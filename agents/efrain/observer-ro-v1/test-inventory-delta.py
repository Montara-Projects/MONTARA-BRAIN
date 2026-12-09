"""Focal physical inventory compatibility only; no live host or prior matrix."""
import hashlib,subprocess
from pathlib import Path
BASE="b7e92c76480acc162f93ecc8f34f1631a7f3e681"
P=Path("agents/efrain/observer-ro-v1")
def prior(name):return subprocess.check_output(["git","show",BASE+":"+str(P/name)])
def read(name):return (P/name).read_bytes()
def sha(v):return hashlib.sha256(v).hexdigest()
old=prior("reader.py");new=read("reader.py")
marker=b'        if n=="after-recovery04":continue\n'
added=b'        if n=="before-recovery04":\n            # The physical inventory confirms the complete recovery04 pair.\n            # Preserve the old rejection of an unpaired before-recovery04.\n            need("after-recovery04" in names);continue\n'
assert old.count(marker)==1 and new==old.replace(marker,marker+added)
for name in ("dispatch.py","sshd.conf","test-observer.py","test-selector-delta.py","schema-qa.py"):assert prior(name)==read(name)
for name in ("inspect-state","inspect-closed"):assert read(name)==prior(name).replace(sha(old).encode(),sha(new).encode())
expected=prior("sudoers")
for name in ("inspect-state","inspect-closed"):expected=expected.replace(sha(prior(name)).encode(),sha(read(name)).encode())
assert read("sudoers")==expected
ns={"__name__":"testonly"};exec(compile(new,"reader.py","exec"),ns);select=ns["latest_pair"]
ordinary=["before-06","after-06","before-07","after-07"]
inventory=["initial","before-recovery04","after-recovery04",*[f"{phase}-{i:02d}" for i in range(1,8) for phase in ("before","after")]]
assert len(inventory)==17 and select(inventory)=="07" and select(list(reversed(inventory)))=="07"
assert select([*inventory,"before-08","after-08"])=="08"
assert select(ordinary)=="07" and select(["after-recovery04",*ordinary])=="07"
bad=[["before-07","after-06"],["after-07"],["before-07","after-07","before-08"],["before-07","after-07","after-../etc"],[],["after-recovery04"],["after-recovery04",*ordinary,"before-08"],["after-recovery04",*ordinary,"after-08"],[*ordinary,"after-recovery05"],[*ordinary,"before-recovery04"],[*ordinary,"after-recovery04.tmp"],[*ordinary,"after-recovery04/other"],[*ordinary,"before-07"],[*ordinary,"after-07"],["after-recovery04","before-00","after-00"],[*inventory,"before-08"],[*inventory,"before-recovery05"],[*inventory,"after-recovery05"],[*inventory,"before-recovery04.tmp"],[*inventory,"after-08"]]
for names in bad:
    try:select(names)
    except ns["Guard"]:continue
    raise AssertionError("incorrectly admitted "+repr(names))
print("OBSERVER_INVENTORY_DELTA=PASS INVENTORY17_LATEST07 ORDER_INDEPENDENT EXACT_RECOVERY04_PAIR NEGATIVE20 NO_FALLBACK NO_OTHER_READER_CHANGE WRAPPERS_PIN_ONLY SUDOERS_DIGEST_ONLY DISPATCH_SSH_UNCHANGED")
for name in ("reader.py","inspect-state","inspect-closed","sudoers","dispatch.py","sshd.conf"):
    data=read(name);print("PIN",name,len(data),sha(data),hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest())
print("REAL_HOST=0 PERMISSIONS_APPLIED=0 REAL_SSH_AUTH=0 REAL_SUDO_EXECUTION=0 BACKUPS_CHANGED=0 R2_PHYSICAL_REPEATED=0 ACTIVATION=DEFERRED WAN=0")
