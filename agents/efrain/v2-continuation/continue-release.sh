#!/bin/bash
# One conditional continuation, NOT a retry of activate-release.sh.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset BASH_ENV ENV PYTHONPATH PYTHONHOME
test "$(id -u)" = 0
test "$#" = 0
B=/opt/montara-pilot
W=/srv/montara-core/workspaces/efrain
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
printf '%s\n' 'Sólo tras aceptación del delta de importación y confirmación Alfred edge inerte/operador único, escribe CONTINUACION_A2CB21C_AUTORIZADA:' >/dev/tty
read -r answer </dev/tty
test "$answer" = CONTINUACION_A2CB21C_AUTORIZADA
unset answer
# Only stage the corrected installer; neither preserved stage is modified.
F=$(mktemp "$B/.continuation-import-fix-a2cb21c.XXXXXXXX")
trap 'rc=$?; echo CONTINUATION_STAGES_AND_FIX_PRESERVED; exit "$rc"' EXIT
runuser -u sentinelx -- head -c 5515 "$W/continuation-a2cb21c-install-transport-fixed.sh" > "$F"
test "$(wc -c < "$F")" = 5514
test "$(git hash-object --no-filters "$F")" = 818e25fadb95c8975057a40a24b658dac6e52fc2
rootfile "$F"
echo CORRECTED_TRANSPORT_IMPORT_PIN=PASS
# Use the already verified payloads from the second window.
bash "$F" "$D"
# Actual service context, not merely runuser/setpriv, is the final D2 gate.
# Alfred/Efrain invoke only the existing status command from SentinelX.
printf '%s\n' 'Mantén esta misma ventana y el edge inerte. Alfred/Efrain verifican status real por SentinelX. Sólo si RC0 y estado esperado, escribe SENTINELX_STATUS_REAL_PASS:' >/dev/tty
read -r answer </dev/tty
test "$answer" = SENTINELX_STATUS_REAL_PASS
unset answer
# No bootstrap. If the state gate still refuses, stop before backup/install.
python3 -I -B "$D/resume.py" "$OLD_STAGE" "$D/check-state.py"
echo CONTINUATION_LOCAL_READY_EXTERNAL_GATE_REQUIRED
