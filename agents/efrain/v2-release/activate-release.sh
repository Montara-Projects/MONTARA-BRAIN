#!/bin/bash
# Candidate for one FER-authorized maintenance window. Never invoke via agent.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset BASH_ENV ENV PYTHONPATH PYTHONHOME
test "$(id -u)" = 0
test "$#" = 0
W=/srv/montara-core/workspaces/efrain
B=/opt/montara-pilot
test "$(realpath "$B")" = "$B"
for p in / /opt "$B" "$B/releases"; do
    test -d "$p" && test ! -L "$p" && test "$(stat -c %u "$p")" = 0
    (( (8#$(stat -c %a "$p") & 022) == 0 ))
done
test -L "$B/current" && test "$(realpath "$B/current")" = "$B/releases/c7e11118d2d1"
test ! -e "$B/releases/66dd2e627d47" && test ! -L "$B/releases/66dd2e627d47"
test ! -e /var/lib/montara-v2-ops
test "$(df -PB1 "$B" | awk 'NR==2{print $4}')" -ge 21474836480
# External edge must have been made inert by Alfred before this confirmation.
printf '%s\n' 'Tras confirmar con Alfred acceso exterior inerte, sin usuarios ni trabajos pendientes, escribe RELEASE_A2CB21C_AUTORIZADO:' >/dev/tty
read -r answer </dev/tty
test "$answer" = RELEASE_A2CB21C_AUTORIZADO
unset answer
D=$(mktemp -d "$B/.release-stage-a2cb21c.XXXXXXXX")
chown root:montara-pilot "$D"
chmod 0750 "$D"
finish() {
    local rc=$?
    trap - EXIT
    if test "$rc" = 0; then rm -rf -- "$D"
    else echo ROOT_STAGE_PRESERVED_REVIEW_REQUIRED_EDGE_INERT
    fi
    exit "$rc"
}
trap finish EXIT
while read -r name bytes digest; do
    runuser -u sentinelx -- head -c "$((bytes+1))" "$W/release-a2cb21c-$name" > "$D/$name"
    test "$(wc -c < "$D/$name")" = "$bytes"
    test "$(git hash-object --no-filters "$D/$name")" = "$digest"
    chown root:montara-pilot "$D/$name"
    chmod 0640 "$D/$name"
done <<'PINS'
activate.sh 14862 7a0699cffdd07737ee4cc08f8b4d4fef4aa74995
ops.py 21640 e5945b0894bcab5e178d180c4e6c5676421c7b47
worker-start.sh 229 c8e86b41d39c46625f0f32f0cd4372300b0235a8
montara-v2-ops.sh 280 2456351767d7a3356f18b30789fe691bf93d43de
sudoers 322 bc53e09a71130451fa2c93bf98be051b084f1609
sudoers-worker 162 744595213440852dbdbd40d5f07aa9c0a0396078
install-offline.py 8823 716ebd8df407bd4d5303bed4e797494cd58bce3e
ops-next.py 21758 0fa88567f8f9dfb95205be367470f897fdd9155e
check-state.py 2257 38ff3b3743a34d028e7f56fa36c57c34fe03eadc
promote.py 10041 93a1aebe21b00ceaf78e9aed87d657110d29e749
python-lock.json 7608 81731b789adba706f2971e3260e56345f2b0381c
ffmpeg-lock.json 54163 f425eed4a28ef2c5bb60a042c0ffbfe9d11b59e6
PINS
# Read public artifacts as authorized agent UID, never root from mutable workspace.
# Root only writes its own stage; no extraction or execution as root of archives.
python3 -I -B - "$W" "$D" <<'PY'
import hashlib,json,os,grp,re,subprocess,sys
from pathlib import Path
w,d=map(Path,sys.argv[1:])
gid=grp.getgrnam("montara-pilot").gr_gid
def copy(src,dst,size,digest):
    assert type(size)==int and 0<size<=1024**3 and re.fullmatch("[a-f0-9]{64}",digest)
    with dst.open("xb") as f:
        r=subprocess.run(["/usr/sbin/runuser","-u","sentinelx","--","/usr/bin/head","-c",str(size+1),str(src)],
            stdout=f,stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL,timeout=120)
    assert r.returncode==0 and dst.stat().st_size==size
    with dst.open("rb") as f: assert hashlib.file_digest(f,"sha256").hexdigest()==digest
    os.chown(dst,0,gid); dst.chmod(0o440)
def directory(n):
    p=d/n; p.mkdir(mode=0o750); os.chown(p,0,gid); p.chmod(0o750); return p
p=directory("prepared")
copy(w/"release-a2cb21c-artifacts/manifest.json",p/"manifest.json",6498,"ed75583d2705a6768f374d4e933d9f48b00356e77259918582197a8fa6d85c33")
m=json.loads((p/"manifest.json").read_text())
assert set(m["artifacts"])=={"montara_core-0.1.0-py3-none-any.whl","python.tar","sources.tar"}
for n,x in m["artifacts"].items():
    copy(w/"release-a2cb21c-artifacts"/n,p/n,x["size"],x["sha256"])
for kind,src,lock,key,count in [("wheels","scratch-h2-10-drift-wheels-full","python-lock.json","wheel_files",22),("debs","scratch-h2-10-drift-cache","ffmpeg-lock.json","debs",148)]:
    out=directory(kind)
    entries=json.loads((d/lock).read_text())[key]
    assert len(entries)==count==len({x["filename"] for x in entries})
    for x in entries:
        n=x["filename"]; assert Path(n).name==n and n not in (".","..")
        copy(w/src/n,out/n,x["size"],x["sha256"])
print("ROOT_STAGED_PINNED_INPUTS=PASS")
PY
# Existing QA-approved bootstrap on the historical slot. It does not start a job.
# It removes direct Polkit before granting the fenced worker and proves negatives.
bash "$D/activate.sh" install
# The next stage holds that same fence for closure, backup, clean offline install,
# state/receipt/bank gates, switch, health, and one explicitly idle worker cycle.
python3 -I -B "$D/promote.py" "$D"
echo RELEASE_BUNDLE_COMPLETE_EXTERNAL_GATE_REQUIRED
