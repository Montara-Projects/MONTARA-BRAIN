#!/bin/bash
# Root operator only, after exact candidate authorization. No pilot start or worker.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset BASH_ENV ENV PYTHONPATH PYTHONHOME
test "$(id -u)" = 0
test "$#" = 1
D=$1
A=/var/lib/montara-v2-ops
S=/etc/systemd/system
U=/usr/local/bin/montara-v2-ops
W=/usr/local/bin/montara-pilot-worker-start
H=/usr/local/sbin/montara-v2-ops-root
P=/etc/sudoers.d/90-montara-v2-ops
Q=/etc/sudoers.d/91-montara-v2-worker
L=/var/lib/montara-worker-delegation/worker.lock
agent=sentinelx-cloud-core.service
rootfile() { test -f "$1" && test ! -L "$1" && test "$(stat -c %u "$1")" = 0 && (( (8#$(stat -c %a "$1") & 022) == 0 )); }
rootdir() { test -d "$1" && test ! -L "$1" && test "$(stat -c %u "$1")" = 0 && (( (8#$(stat -c %a "$1") & 022) == 0 )); }
pin() { rootfile "$1"; test "$(git hash-object --no-filters "$1")" = "$2"; }
for d in /usr/local/bin /usr/local/sbin "$S" "$A" "$D" "$(dirname "$L")"; do rootdir "$d"; done
pin "$H" e5945b0894bcab5e178d180c4e6c5676421c7b47
pin "$U" 2456351767d7a3356f18b30789fe691bf93d43de
pin "$W" c8e86b41d39c46625f0f32f0cd4372300b0235a8
pin "$P" bc53e09a71130451fa2c93bf98be051b084f1609
pin "$Q" 744595213440852dbdbd40d5f07aa9c0a0396078
rootfile "$L"; test "$(stat -c %a:%h "$L")" = 444:1
test ! -e /etc/polkit-1/rules.d/49-montara-pilot-worker.rules
pid=$(systemctl show "$agent" -p MainPID --value)
test "$pid" -gt 1
test "$(systemctl show "$agent" -p NoNewPrivileges --value)" = yes
test "$(awk '/^NoNewPrivs:/{print $2}' "/proc/$pid/status")" = 1
test "$(ps -o euid= -p "$pid" | tr -d ' ')" = "$(id -u sentinelx)"
# Do not restart the agent, change its NNP, or edit its allowlist.
before=$(sha256sum /etc/sentinelx/config.yaml | cut -d' ' -f1)
test "$(stat -c %a "$A")" = 700
for p in "$A/transport-before" "$S/montara-v2-ops.socket" "$S/montara-v2-ops@.service" /usr/local/sbin/montara-v2-ops-broker.py /usr/local/libexec/montara-v2-ops-client.py /run/montara-v2-ops.sock; do
    test ! -e "$p" && test ! -L "$p"
done
if test -e /usr/local/libexec; then rootdir /usr/local/libexec; else install -d -o root -g root -m 0755 /usr/local/libexec; fi
exec 9<"$L"
flock -n 9
# Reconcile closure before enabling any new transport.
python3 -I -B - "$H" <<'PY'
import importlib.machinery,importlib.util,sys
# H is an executable Python source without a .py suffix; pin/owner already checked.
loader=importlib.machinery.SourceFileLoader("ops",sys.argv[1])
s=importlib.util.spec_from_file_location("ops",sys.argv[1],loader=loader)
assert s is not None and s.loader is not None
m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
o=m.Ops(); o.preflight()
assert m.safe_worker(o.get(m.WORKER))
for u in (m.HTTP,m.INGRESS,m.WORKER):
    o.check_quiet(u); assert o.get(u)["ActiveState"]=="inactive"
o.listeners(False); o.no_processes()
PY
install -d -o root -g root -m 0700 "$A/transport-before"
cp -a "$P" "$Q" "$U" "$W" "$A/transport-before/"
armed=1
fail() {
    rc=$?
    if test "$rc" != 0 && test "$armed" = 1; then
        # No automatic restoration of sudo grants, no worker starts, no edge change.
        systemctl disable --now montara-v2-ops.socket >/dev/null 2>&1 || true
        echo TRANSPORT_REVIEW_REQUIRED_EDGE_INERT
    fi
}
trap fail EXIT
install -o root -g root -m 0644 "$D/broker.py" /usr/local/sbin/montara-v2-ops-broker.py
install -o root -g root -m 0644 "$D/client.py" /usr/local/libexec/montara-v2-ops-client.py
install -o root -g root -m 0644 "$D/montara-v2-ops.socket" "$S/montara-v2-ops.socket"
install -o root -g root -m 0644 "$D/montara-v2-ops@.service" "$S/montara-v2-ops@.service"
systemd-analyze verify "$S/montara-v2-ops.socket" "$S/montara-v2-ops@.service" >/dev/null 2>&1
systemctl daemon-reload
systemctl start montara-v2-ops.socket
test -S /run/montara-v2-ops.sock
test "$(stat -c %U:%G:%a /run/montara-v2-ops.sock)" = root:sentinelx:660
# Real NNP process, same UID and groups, bounded socket call under existing lock.
nnp() {
    setpriv --reuid=sentinelx --regid="$(id -g sentinelx)" --init-groups --no-new-privs \
      /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/python3 -I -B /usr/local/libexec/montara-v2-ops-client.py "$1"
}
for a in status worker; do
    rc=0; out=$(nnp "$a") || rc=$?
    test "$rc" = 1
    printf '%s\n' "$out" | grep -Fq '"result": "WORKER_OR_MAINTENANCE_BUSY"'
done
echo NNP_TRANSPORT_EFFECTIVE_LOCK_REFUSAL=PASS
# Remove only the two exact prior grants. Retain private audit copies.
rm -- "$P" "$Q"
visudo -c >/dev/null 2>&1
for a in status start stop restart backup worker; do
    rc=0; sudo -n -l -U sentinelx -- "$H" "$a" >/dev/null 2>&1 || rc=$?
    test "$rc" = 1
done
echo OBSOLETE_SUDO_GRANTS_REVOKED=PASS
replace() {
    local t
    t=$(mktemp /usr/local/bin/.montara-transport.XXXXXXXX)
    install -o root -g root -m 0755 "$1" "$t"
    mv -T "$t" "$2"
}
replace "$D/ops-client.sh" "$U"
replace "$D/worker-client.sh" "$W"
flock -u 9
# Positive NNP test with only status. Actual SentinelX status is separate.
out=$(nnp status)
printf '%s\n' "$out" | /usr/bin/python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d["action"]=="status" and isinstance(d["result"],dict)'
test "$(sha256sum /etc/sentinelx/config.yaml | cut -d' ' -f1)" = "$before"
test "$(awk '/^NoNewPrivs:/{print $2}' "/proc/$pid/status")" = 1
test "$(systemctl show "$agent" -p MainPID --value)" = "$pid"
systemctl enable montara-v2-ops.socket >/dev/null 2>&1
armed=0
echo NNP_TRANSPORT_STATUS=PASS
echo SENTINELX_NNP_AND_ALLOWLIST_UNCHANGED=PASS
