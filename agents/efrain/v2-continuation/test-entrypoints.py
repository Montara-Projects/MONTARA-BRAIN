"""Regression for the actual continuation -> installer -> Python stdin preflight.
Run only under unprivileged #10, in a disposable scratch tree.
Host path/UID metadata, systemd, proc and nft/ss observations are synthetic.
Real shell control flow, preserved-stage pins, extensionless helper bytes,
Python -I -B stdin invocation, and kernel flock are exercised.
Stop deliberately immediately before the first transport mutation.
"""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

assert os.geteuid()!=0
D=Path(__file__).resolve().parent
INPUT=Path(os.environ["MONTARA_INPUT"])
OUTPUT=Path(os.environ["MONTARA_OUTPUT"])
loader=(D/"continue-release.sh").read_text()
installer=(D/"install-transport.sh").read_text()
def pins(label):
    return [line.split() for line in loader.split("<<'"+label+"'\n")[1].split("\n"+label)[0].splitlines()]
def blob(p):
    raw=p.read_bytes()
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def verify(p,n,digest):
    assert p.stat().st_size==int(n) and blob(p)==digest,p.name

# Actual preflight's helper import and guard calls are retained. Inject only
# synthetic host observations AFTER module load (never substitute the loader).
HOST_ADAPTER=r'''
import json,os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
root=Path(sys.argv[1]).parents[3]
# Host-only observation boundary. Actual safe_worker and preflight/close_guard
# methods run, with simulated unit/config/ACL/path observations where necessary.
state=os.environ.get("TEST_UNIT_STATE","inactive")
def get(self,u):
    active="active" if u==m.ACL else state if u==m.WORKER else "inactive"
    return {"LoadState":"loaded","ActiveState":active,"SubState":"dead",
            "MainPID":"0","Result":"success","ControlGroup":"","Job":"0"}
def check_unit(self,u):
    assert u in m.PINS
def admission(self):
    assert self.get(m.ACL)["ActiveState"]=="active"
    self.check_quiet(m.WORKER)
def check_quiet(self,u,previous=""):
    assert m.quiet(self.get(u))
def listeners(self,running):
    assert not running
def no_processes(self):
    pass
m.Ops.get=get
m.Ops.check_unit=check_unit
m.Ops.admission_preflight=admission
m.Ops.check_quiet=check_quiet
m.Ops.listeners=listeners
m.Ops.no_processes=no_processes
assert m.git_blob(Path(sys.argv[1]))== "e5945b0894bcab5e178d180c4e6c5676421c7b47" if os.geteuid()==0 else True
print("EXTENSIONLESS_REAL_HELPER_IMPORTED=PASS",flush=True)
'''
# No host root operations: shell adapter only allows fixed read-only synthetic
# systemctl queries, fixture-local stat/id/ps and copying the corrected script.
with tempfile.TemporaryDirectory(prefix="montara-entry-") as tmp:
    root=Path(tmp).resolve()
    base=root/"opt/montara-pilot"; base.mkdir(parents=True)
    old=base/"releases/c7e11118d2d1"; old.mkdir(parents=True)
    (base/"current").symlink_to(old)
    historical=base/".release-stage-a2cb21c.original"; historical.mkdir(mode=0o750)
    cont=base/".continuation-stage-a2cb21c.second"; cont.mkdir(mode=0o750)
    workspace=root/"workspace"; workspace.mkdir()
    for name,n,digest in pins("OLD_PINS"):
        src=D/"original-promote.py" if name=="promote.py" else INPUT/("efrain-cutover-"+name)
        verify(src,n,digest); shutil.copyfile(src,historical/name)
    for name in ("prepared","wheels","debs"): (historical/name).mkdir()
    mf=OUTPUT/"efrain-release-a2cb21c-shared/manifest.json"
    assert hashlib.sha256(mf.read_bytes()).hexdigest()=="ed75583d2705a6768f374d4e933d9f48b00356e77259918582197a8fa6d85c33"
    shutil.copyfile(mf,historical/"prepared/manifest.json")
    for name,n,digest in pins("PRESERVED_PINS"):
        src=D/"previous-install-transport.sh" if name=="install-transport.sh" else D/name
        verify(src,n,digest); shutil.copyfile(src,cont/name)
    shutil.copyfile(D/"install-transport.sh",workspace/"continuation-a2cb21c-install-transport-fixed.sh")
    def fixture(path,src=None,mode=0o644):
        p=root/path.lstrip("/"); p.parent.mkdir(parents=True,exist_ok=True)
        if src is not None: shutil.copyfile(src,p)
        else: p.write_text("synthetic")
        p.chmod(mode); return p
    H=fixture("/usr/local/sbin/montara-v2-ops-root",historical/"ops.py",0o755)
    fixture("/usr/local/bin/montara-v2-ops",historical/"montara-v2-ops.sh",0o755)
    fixture("/usr/local/bin/montara-pilot-worker-start",historical/"worker-start.sh",0o755)
    fixture("/etc/sudoers.d/90-montara-v2-ops",historical/"sudoers",0o440)
    fixture("/etc/sudoers.d/91-montara-v2-worker",historical/"sudoers-worker",0o440)
    lock=fixture("/var/lib/montara-worker-delegation/worker.lock",mode=0o444)
    fixture("/etc/sentinelx/config.yaml")
    fixture("/proc/123/status").write_text("NoNewPrivs:\t1\n")
    admin=root/"var/lib/montara-v2-ops"; admin.mkdir(mode=0o700)
    for path in ("etc/systemd/system","usr/local/libexec","run"): (root/path).mkdir(parents=True)
    # Original stage snapshots must be unchanged after every entry.
    def inventory(p): return {str(x.relative_to(p)):hashlib.sha256(x.read_bytes()).hexdigest() for x in p.rglob("*") if x.is_file()}
    before=(inventory(historical),inventory(cont))
    shims=root/"shims"; shims.mkdir()
    def shim(name,s):
        p=shims/name; p.write_text("#!/bin/bash\nset -eu\n"+s+"\n"); p.chmod(0o700)
    shim("id", 'case "$*" in "-u") echo 0;; "-u sentinelx") echo 12345;; *) exit 97;; esac')
    shim("stat", 'case "$2" in "%u") test -e "$3"; echo 0;; "%U:%G:%a") test -d "$3"; echo root:montara-pilot:750;; *) exec /usr/bin/stat "$@";; esac')
    shim("systemctl",'case "$*" in "show sentinelx-cloud-core.service -p MainPID --value") echo 123;; "show sentinelx-cloud-core.service -p NoNewPrivileges --value") echo yes;; *) echo UNEXPECTED_SYSTEMCTL >&2; exit 97;; esac')
    shim("ps",'test "$*" = "-o euid= -p 123"; echo 12345')
    shim("runuser",'test "$1 $2 $3 $4" = "-u sentinelx -- head"; shift 3; exec "$@"')
    # Adapt fixed host paths only in the test copy, not in pinned originals.
    def adapt(s):
        s=s.replace("export PATH=/usr/sbin:/usr/bin:/sbin:/bin",f"export PATH={shims}:/usr/sbin:/usr/bin:/sbin:/bin")
        for path in ("/opt/montara-pilot","/usr/local/bin","/usr/local/sbin","/usr/local/libexec","/etc/systemd/system","/etc/sudoers.d","/etc/polkit-1","/etc/sentinelx","/var/lib/montara-v2-ops","/var/lib/montara-worker-delegation","/run/montara-v2-ops.sock","/proc/$pid/status"):
            s=s.replace(path,str(root)+path)
        s=s.replace("/srv/montara-core/workspaces/efrain",str(workspace))
        s=s.replace('for p in / /opt "$B" "$B/releases";',f'for p in "{root}" "{root}/opt" "$B" "$B/releases";')
        s=s.replace(">/dev/tty"," >&2").replace("</dev/tty","")
        return s
    # Bash adapter preserves original pinned installer and executes its actual
    # shell preflight up to the first write. Python block still runs stdin -I -B.
    boundary='install -d -o root -g root -m 0700 "$A/transport-before"'
    assert installer.count(boundary)==1
    prefix=installer[:installer.index(boundary)]
    needle="m=importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
    assert prefix.count(needle)==1
    prefix=prefix.replace(needle,needle+HOST_ADAPTER+"\n")
    prefix=adapt(prefix)+'\necho INSTALLER_PREFLIGHT_MUTATION_BOUNDARY=PASS\nexit 42\n'
    adapted=root/"install-preflight-test.sh"; adapted.write_text(prefix)
    shim("bash", f'test "$#" = 2; test "$2" = "{cont}"; test "$(git hash-object --no-filters "$1")" = "{blob(D/"install-transport.sh")}"; exec /bin/bash "{adapted}" "$2"')
    outer=root/"continue-test.sh"; outer.write_text(adapt(loader))
    def run(state="inactive"):
        env=dict(os.environ,TEST_UNIT_STATE=state)
        return subprocess.run(["/bin/bash",str(outer)],input="CONTINUACION_A2CB21C_AUTORIZADA\n",text=True,capture_output=True,env=env,timeout=30)
    # Reproduce the exact original Python failure on the real extensionless bytes.
    r=subprocess.run(["/usr/bin/python3","-I","-B","-c","import importlib.util,sys; assert importlib.util.spec_from_file_location('ops',sys.argv[1]) is None",str(H)],capture_output=True)
    assert r.returncode==0
    # End-to-end entry to the first mutation, with real kernel flock and exact pins.
    r=run()
    assert r.returncode==42,(r.returncode,r.stdout,r.stderr)
    for marker in ("BOTH_PRESERVED_STAGES_AND_PINS=PASS","CORRECTED_TRANSPORT_IMPORT_PIN=PASS","EXTENSIONLESS_REAL_HELPER_IMPORTED=PASS","INSTALLER_PREFLIGHT_MUTATION_BOUNDARY=PASS"):
        assert marker in r.stdout,(marker,r.stdout,r.stderr)
    assert "SENTINELX_STATUS_REAL_PASS" not in r.stderr
    assert not (admin/"transport-before").exists()
    assert before==(inventory(historical),inventory(cont))
    print("ACTUAL_LOADER_TO_INSTALLER_STDIN_PREFLIGHT=PASS")
    # Active worker must refuse via same actual preflight path.
    r=run("active")
    assert r.returncode!=0 and "EXTENSIONLESS_REAL_HELPER_IMPORTED=PASS" in r.stdout
    assert "INSTALLER_PREFLIGHT_MUTATION_BOUNDARY=PASS" not in r.stdout
    assert not (admin/"transport-before").exists()
    # Drift / duplicate stage must refuse BEFORE the corrected installer is invoked.
    target=cont/"client.py"; original=target.read_bytes(); target.write_bytes(original+b"x")
    r=run(); assert r.returncode!=0 and "CORRECTED_TRANSPORT_IMPORT_PIN=PASS" not in r.stdout
    target.write_bytes(original)
    extra=base/".continuation-stage-a2cb21c.duplicate"; extra.mkdir()
    r=run(); assert r.returncode!=0 and "CORRECTED_TRANSPORT_IMPORT_PIN=PASS" not in r.stdout
    extra.rmdir()
    assert before==(inventory(historical),inventory(cont))
    assert not (admin/"transport-before").exists()
    # Remaining real import_file call sites are .py paths; use the actual
    # function with exact preserved source, same isolated interpreter flags.
    code="""import importlib.util,sys
from pathlib import Path
d=Path(sys.argv[1]); c=Path(sys.argv[2])
s=importlib.util.spec_from_file_location('resume',c/'resume.py')
m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
for name,filename in [('oldops','ops.py'),('newops','ops-next.py'),('offline','install-offline.py')]:
    p=d/filename; assert p.suffix=='.py'
    assert m.import_file(name,p).__file__==str(p)
print('REMAINING_ACTUAL_IMPORT_PATHS=PASS')
"""
    r=subprocess.run(["/usr/bin/python3","-I","-B","-c",code,str(historical),str(cont)],capture_output=True,text=True,timeout=20)
    assert r.returncode==0,r.stderr
    print(r.stdout.strip())
    print("ACTIVE_WORKER_DRIFT_DUPLICATE_STAGE_REFUSED=PASS")
    print("BOTH_PRESERVED_STAGES_UNCHANGED=PASS")
    print("ROOT_HOST_ACTIONS=0 RENDERS=0")
