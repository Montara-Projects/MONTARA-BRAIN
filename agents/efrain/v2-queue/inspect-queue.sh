#!/bin/bash
# One-off operator-authorized RO diagnosis; not a new delegated operation.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset BASH_ENV ENV PYTHONPATH PYTHONHOME
test "$(id -u)" = 0
test "$#" = 0
B=/opt/montara-pilot
W=/srv/montara-core/workspaces/efrain
for d in / /opt "$B" /usr /usr/local /usr/local/sbin; do
    test -d "$d" && test ! -L "$d" && test "$(stat -c %u "$d")" = 0
    (( (8#$(stat -c %a "$d") & 022) == 0 ))
done
D=$(mktemp -d "$B/.queue-inspection-a2cb21c.XXXXXXXX")
trap 'rm -f -- "$D/queue-report.py"; rmdir -- "$D"' EXIT
chown root:montara-pilot "$D"; chmod 0750 "$D"
runuser -u sentinelx -- head -c 5404 "$W/queue-a2cb21c-report.py" > "$D/queue-report.py"
test "$(wc -c < "$D/queue-report.py")" = 5403
test "$(git hash-object --no-filters "$D/queue-report.py")" = 6906d5602cbc30510094abbcf86b53323ebe84a8
chown root:montara-pilot "$D/queue-report.py"; chmod 0440 "$D/queue-report.py"
python3 -I -B - "$D/queue-report.py" <<'PY'
import hashlib,importlib.machinery,importlib.util,os,stat,subprocess,sys
from pathlib import Path
try:
    h=Path("/usr/local/sbin/montara-v2-ops-root")
    s=h.lstat()
    assert h.resolve()==h and stat.S_ISREG(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o755 and s.st_nlink==1
    b=h.read_bytes()
    assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()=="e5945b0894bcab5e178d180c4e6c5676421c7b47"
    loader=importlib.machinery.SourceFileLoader("ops",str(h))
    spec=importlib.util.spec_from_file_location("ops",h,loader=loader)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    with m.exclusive():
        o=m.Ops(); o.preflight()
        assert m.safe_worker(o.get(m.WORKER))
        for u in (m.HTTP,m.INGRESS,m.WORKER):
            o.check_quiet(u); assert o.get(u)["ActiveState"]=="inactive"
        o.listeners(False); o.no_processes()
        p=m.SLOT/"pilot-runtime/venv/bin/python"
        r=subprocess.run(["/usr/sbin/runuser","-u","montara-pilot","--","/usr/bin/env","-i",
            "PATH=/usr/bin:/bin","HOME=/var/lib/montara-pilot/runtime-home","LC_ALL=C.UTF-8",
            str(p),"-I","-B",sys.argv[1]],cwd="/",stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90)
        assert r.returncode==0 and len(r.stdout)<=32768
        import json
        out=json.loads(r.stdout)
        assert out["schema"]==5 and out["ordinals"]=="report_only_not_job_ids"
        o.no_processes()
        print("QUEUE_INSPECTION_CLOSED_READ_ONLY=PASS")
        print(json.dumps(out,sort_keys=True))
except Exception:
    print("QUEUE_INSPECTION_REFUSED_EDGE_INERT")
    sys.exit(1)
PY
