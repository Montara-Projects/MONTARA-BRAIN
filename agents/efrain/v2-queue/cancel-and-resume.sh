#!/bin/bash
# One authorized cancellation and post-D2 continuation; no transport/bootstrap.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset BASH_ENV ENV PYTHONPATH PYTHONHOME
test "$(id -u)" = 0
test "$#" = 0
B=/opt/montara-pilot
rootdir() { test -d "$1" && test ! -L "$1" && test "$(stat -c %u "$1")" = 0 && (( (8#$(stat -c %a "$1") & 022) == 0 )); }
rootfile() { test -f "$1" && test ! -L "$1" && test "$(stat -c %u "$1")" = 0 && (( (8#$(stat -c %a "$1") & 022) == 0 )); }
for p in / /opt "$B" "$B/releases"; do rootdir "$p"; done
test -L "$B/current" && test "$(realpath "$B/current")" = "$B/releases/c7e11118d2d1"
test ! -e "$B/releases/66dd2e627d47" && test ! -L "$B/releases/66dd2e627d47"
shopt -s nullglob
stages=("$B"/.release-stage-a2cb21c.*)
test "${#stages[@]}" = 1
OLD_STAGE="${stages[0]}"
rootdir "$OLD_STAGE"
test "$(stat -c %U:%G:%a "$OLD_STAGE")" = root:montara-pilot:750
while read -r name size digest; do
    f="$OLD_STAGE/$name"
    rootfile "$f"
    test "$(wc -c < "$f")" = "$size"
    test "$(git hash-object --no-filters "$f")" = "$digest"
done <<'OLD_PINS'
activate.sh 14862 7a0699cffdd07737ee4cc08f8b4d4fef4aa74995
ops.py 21640 e5945b0894bcab5e178d180c4e6c5676421c7b47
worker-start.sh 229 c8e86b41d39c46625f0f32f0cd4372300b0235a8
montara-v2-ops.sh 280 2456351767d7a3356f18b30789fe691bf93d43de
sudoers 322 bc53e09a71130451fa2c93bf98be051b084f1609
sudoers-worker 162 744595213440852dbdbd40d5f07aa9c0a0396078
install-offline.py 8823 716ebd8df407bd4d5303bed4e797494cd58bce3e
ops-next.py 21758 0fa88567f8f9dfb95205be367470f897fdd9155e
check-state.py 2257 38ff3b3743a34d028e7f56fa36c57c34fe03eadc
promote.py 10351 b95d9735bbdc9348f097914c320c85f1db49e43f
python-lock.json 7608 81731b789adba706f2971e3260e56345f2b0381c
ffmpeg-lock.json 54163 f425eed4a28ef2c5bb60a042c0ffbfe9d11b59e6
OLD_PINS
for p in prepared wheels debs; do rootdir "$OLD_STAGE/$p"; done
rootfile "$OLD_STAGE/prepared/manifest.json"
test "$(wc -c < "$OLD_STAGE/prepared/manifest.json")" = 6498
echo "ed75583d2705a6768f374d4e933d9f48b00356e77259918582197a8fa6d85c33  $OLD_STAGE/prepared/manifest.json" | sha256sum -c --status
continuations=("$B"/.continuation-stage-a2cb21c.*)
test "${#continuations[@]}" = 1
D="${continuations[0]}"
rootdir "$D"
test "$(stat -c %U:%G:%a "$D")" = root:montara-pilot:750
while read -r name size digest; do
    f="$D/$name"
    rootfile "$f"
    test "$(wc -c < "$f")" = "$size"
    test "$(git hash-object --no-filters "$f")" = "$digest"
done <<'PRESERVED_PINS'
check-state.py 3024 cfb6f0e8ba1bb9a7d56791301c9140b3683ec82f
resume.py 12285 77b59073283c2ecde12b8b955eaf405ef44aaa67
broker.py 2401 ad63f8e5798c42be3e0cfee2315b5f0859a8f3f9
client.py 1334 918ad4499c990d8279e1b5a957b39abd25a643b7
montara-v2-ops.socket 255 daab2078da286bd97e858462fa6ca03a2df98c7d
montara-v2-ops@.service 305 04113921aaa47dda1bf5d4ef66e05c78719bc1f5
ops-client.sh 227 2a7d4ee284cf0adec71cd998dbf265f5616f847b
worker-client.sh 161 36086c75f76e0622b8525604b12041856703cb00
install-transport.sh 5288 bea58b12f5c55598efe8c07a91469e437acc3fcc
PRESERVED_PINS
echo BOTH_PRESERVED_STAGES_AND_PINS=PASS
# D2 is already installed. Verify exact effective transport inputs; never install.
fixes=("$B"/.continuation-import-fix-a2cb21c.*)
test "${#fixes[@]}" = 1
rootfile "${fixes[0]}"
test "$(wc -c < "${fixes[0]}")" = 5514
test "$(git hash-object --no-filters "${fixes[0]}")" = 818e25fadb95c8975057a40a24b658dac6e52fc2
while read -r p digest; do
    rootfile "$p"
    test "$(git hash-object --no-filters "$p")" = "$digest"
done <<'TRANSPORT_PINS'
/usr/local/sbin/montara-v2-ops-root e5945b0894bcab5e178d180c4e6c5676421c7b47
/usr/local/sbin/montara-v2-ops-broker.py ad63f8e5798c42be3e0cfee2315b5f0859a8f3f9
/usr/local/libexec/montara-v2-ops-client.py 918ad4499c990d8279e1b5a957b39abd25a643b7
/etc/systemd/system/montara-v2-ops.socket daab2078da286bd97e858462fa6ca03a2df98c7d
/etc/systemd/system/montara-v2-ops@.service 04113921aaa47dda1bf5d4ef66e05c78719bc1f5
/usr/local/bin/montara-v2-ops 2a7d4ee284cf0adec71cd998dbf265f5616f847b
/usr/local/bin/montara-pilot-worker-start 36086c75f76e0622b8525604b12041856703cb00
TRANSPORT_PINS
for p in /etc/sudoers.d/90-montara-v2-ops /etc/sudoers.d/91-montara-v2-worker /etc/polkit-1/rules.d/49-montara-pilot-worker.rules; do
    test ! -e "$p" && test ! -L "$p"
done
systemctl is-active --quiet montara-v2-ops.socket
test -S /run/montara-v2-ops.sock
test "$(stat -c %U:%G:%a /run/montara-v2-ops.sock)" = root:sentinelx:660
test "$(systemctl show sentinelx-cloud-core.service -p NoNewPrivileges --value)" = yes
echo PRESERVED_D2_TRANSPORT_PINS=PASS
printf '%s\n' 'Sólo con GO del delta y confirmación Alfred edge inerte, status real RC0 cerrado y operador único, escribe CANCELAR_UNICO_ENSAYO_Y_CONTINUAR:' >/dev/tty
read -r answer </dev/tty
test "$answer" = CANCELAR_UNICO_ENSAYO_Y_CONTINUAR
unset answer
# Separate scratch; never modify preserved stages or transport.
W=/srv/montara-core/workspaces/efrain
C=$(mktemp -d "$B/.queue-cancel-a2cb21c.XXXXXXXX")
trap 'rc=$?; echo QUEUE_RESOLUTION_STAGE_PRESERVED; exit "$rc"' EXIT
chown root:montara-pilot "$C"; chmod 0750 "$C"
runuser -u sentinelx -- head -c 8207 "$W/queue-a2cb21c-cancel-authorized.py" > "$C/cancel-authorized.py"
test "$(wc -c < "$C/cancel-authorized.py")" = 8206
test "$(git hash-object --no-filters "$C/cancel-authorized.py")" = e0984e107c994928fb300d9859edf52157b16d95
chown root:montara-pilot "$C/cancel-authorized.py"; chmod 0440 "$C/cancel-authorized.py"
python3 -I -B - "$C/cancel-authorized.py" "$OLD_STAGE" "$D" <<'PY'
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
    old=Path(sys.argv[2]); d=Path(sys.argv[3])
    spec=importlib.util.spec_from_file_location("resume",d/"resume.py")
    rsm=importlib.util.module_from_spec(spec); spec.loader.exec_module(rsm)
    with m.exclusive():
        o=m.Ops()
        rsm.closed(o,m)
        # Validate preserved controls and candidate before the domain mutation.
        m.root_dir(rsm.CONTROL,private=True)
        assert {p.name for p in rsm.CONTROL.iterdir()}=={rsm.CFG.name,rsm.GITCFG.name,rsm.HELPER.name}
        for p in (rsm.CFG,rsm.GITCFG,rsm.HELPER):
            saved=rsm.CONTROL/p.name
            m.root_file(p); m.root_file(saved)
            assert p.read_bytes()==saved.read_bytes() and rsm.control_metadata(p)==rsm.control_metadata(saved)
        assert rsm.CURRENT.is_symlink() and rsm.CURRENT.resolve()==rsm.OLD
        assert not rsm.NEW.exists() and not rsm.NEW.is_symlink()
        assert not any(m.BACKUPS.iterdir())
        candidate=old/"candidate.toml"
        m.root_file(candidate)
        assert candidate.read_bytes()==rsm.new_config(rsm.CFG.read_text())
        assert rsm.control_metadata(candidate)==(0,rsm.CFG.stat().st_gid,0o640)
        p=m.SLOT/"pilot-runtime/venv/bin/python"
        r=subprocess.run(["/usr/sbin/runuser","-u","montara-pilot","--","/usr/bin/env","-i",
            "PATH=/usr/bin:/bin","HOME=/var/lib/montara-pilot/runtime-home","LC_ALL=C.UTF-8",
            str(p),"-I","-B",sys.argv[1]],cwd="/",stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
        good=["AUTHORIZED_SINGLE_FIXTURE_DOMAIN_CANCEL=PASS","ONLY_JOB_AND_TASK_STATE_CHANGED_QUEUE_DRAINED=PASS","COMPLETED_RECEIPT_AND_BYTES_PRESERVED=PASS"]
        lines=r.stdout.decode(errors="replace").splitlines()
        if r.returncode!=0 or lines!=good:
            phases={"CONFIG","EXACT_QUEUE","OWNER_AND_SNAPSHOT","COMPLETED_AUTHORITY","CORE_REOPEN","EXACT_DOMAIN_IDENTITY","RECEIPT_BEFORE","DOMAIN_CANCEL","VERIFY_TERMINAL_AND_ALL_ROWS","RECEIPT_AFTER"}
            for x in lines:
                if x.startswith("QUEUE_RESOLUTION_REFUSED_PHASE=") and x.split("=",1)[1] in phases: print(x,flush=True)
            raise RuntimeError("resolution")
        rsm.closed(o,m)
        for x in good: print(x,flush=True)
except Exception:
    print("QUEUE_RESOLUTION_NOT_ACCEPTED_EDGE_INERT_NO_RETRY",flush=True)
    sys.exit(1)
PY
# Reacquire the same fence in the unchanged resume entry; no other operator,
# HTTP and edge closed, queue independently rechecked before backup.
python3 -I -B "$D/resume.py" "$OLD_STAGE" "$D/check-state.py"
echo CONTINUATION_LOCAL_READY_EXTERNAL_GATE_REQUIRED
