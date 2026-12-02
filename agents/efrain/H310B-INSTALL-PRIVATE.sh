#!/bin/bash
# BRAIN #70 / FER mandate 7362376707. Private installation only, no WAN.
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset BASH_ENV ENV PYTHONPATH PYTHONHOME LD_PRELOAD LD_LIBRARY_PATH
test "$(id -u)" = 0
test "$#" = 0
PIN=fb3300667e01f54742ccc1f0d41cbcfa9fbc1ec4
TREE=b0647da1db7ce0e4c4f1f0d28ec3ca9f224b0908
B=/opt/montara-wan
C=/etc/montara-wan
D=/var/lib/montara-wan
BK=/var/lib/montara-wan-backups
W=/srv/montara-core/workspaces/efrain
CORE=montara-wan-core
RELAY=montara-wan-relay
INGRESS=montara-wan-ingress
SLOT="$B/releases/$PIN"
TABLE=montara_wan_h310b
TEMP_CORE=montara-wan-core-check.service
TEMP_RELAY=montara-wan-relay-check.service
T=$(mktemp -d /root/montara-h310b-private.XXXXXXXX)
LOG="$T/private.log"
REPORT="$T/report.txt"
phase=GUARDS
temp_core=0
temp_relay=0
guard_installed=0
mark(){ printf '%s\n' "$*" | tee -a "$REPORT"; }
logged(){ "$@" >>"$LOG" 2>&1; }
as_core(){ runuser -u "$CORE" -- env -i PATH="$PATH" LC_ALL=C.UTF-8 HOME="$B/stage" PYTHONDONTWRITEBYTECODE=1 PIP_CONFIG_FILE=/dev/null PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1 "$@"; }
finish(){
    local rc=$? clean=1
    trap - EXIT
    set +e
    if (( temp_relay )); then systemctl stop "$TEMP_RELAY" >>"$LOG" 2>&1 || clean=0; fi
    if (( temp_core )); then systemctl stop "$TEMP_CORE" >>"$LOG" 2>&1 || clean=0; fi
    for u in "$TEMP_RELAY" "$TEMP_CORE"; do
        if { [[ "$u" = "$TEMP_RELAY" ]] && (( temp_relay )); } || { [[ "$u" = "$TEMP_CORE" ]] && (( temp_core )); }; then
            if systemctl is-active --quiet "$u"; then clean=0; fi
        fi
    done
    if (( clean )); then
        if (( temp_relay )); then rm -f -- "/run/systemd/system/$TEMP_RELAY" || clean=0; fi
        if (( temp_core )); then rm -f -- "/run/systemd/system/$TEMP_CORE" || clean=0; fi
        if (( temp_relay || temp_core )); then systemctl daemon-reload >>"$LOG" 2>&1 || clean=0; fi
    fi
    if (( ! clean )); then rc=1; mark "TEMPORARY_GATE_CLEANUP=REVIEW"; fi
    if (( rc )); then
        mark "H310B_PRIVATE=STOP phase=$phase rc=$rc"
        mark "PRESERVE_PARTIAL_NO_RETRY=YES PUBLIC_OPEN=0"
        if (( guard_installed )); then mark "PRIVATE_GUARD_RETAINED=YES"; fi
    fi
    # Export ONLY fixed, sanitized markers; root never writes mutable agent workspace.
    local result="$W/h310b-private-result-01.txt"
    if ! runuser -u sentinelx -- /bin/bash -c 'umask 077; set -o noclobber; cat > "$1"' _ "$result" < "$REPORT"; then
        mark "RESULT_EXPORT=FAIL_SEND_TERMINAL_MARKERS"
        rc=1
    fi
    exit "$rc"
}
trap finish EXIT
mark "H310B_PRIVATE_BEGIN"
# Short start guards for changed state; not a repeated inventory.
. /etc/os-release
test "$ID" = ubuntu && test "$VERSION_ID" = 24.04 && test "$(uname -m)" = x86_64
test -f /sys/fs/cgroup/cgroup.controllers
test -L /opt/montara-pilot/current
test "$(realpath /opt/montara-pilot/current)" = /opt/montara-pilot/releases/66dd2e627d47
for u in montara-pilot-acl montara-pilot-http montara-pilot-ingress; do systemctl is-active --quiet "$u.service"; done
test "$(systemctl show montara-pilot-worker.service -p ActiveState --value)" = inactive
test "$(df -PB1 /opt | awk 'NR==2{print $4}')" -ge 25769803776
test "$(df -Pi /var/lib | awk 'NR==2{print $4}')" -ge 50000
test "$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)" -ge 1572864
for p in "$B" "$C" "$D" "$BK" "/run/$RELAY" /run/montara-wan-authorized "$W/h310b-private-result-01.txt"; do test ! -e "$p" && test ! -L "$p"; done
for a in "$CORE" "$RELAY" "$INGRESS"; do
    ! getent passwd "$a" >/dev/null
    ! getent group "$a" >/dev/null
done
for u in "$CORE.service" "$RELAY.service" "$INGRESS.service" "$TEMP_CORE" "$TEMP_RELAY"; do
    test "$(systemctl show "$u" -p LoadState --value)" = not-found
    for p in /etc/systemd/system /run/systemd/system; do test ! -e "$p/$u" && test ! -L "$p/$u"; done
done
ufw status verbose >"$T/ufw.before"
grep -qx 'Status: active' "$T/ufw.before"
grep -q 'Default: deny (incoming), allow (outgoing)' "$T/ufw.before"
nft -s -j -n list ruleset >"$T/nft.before"
python3 -I -B - "$T/nft.before" "$TABLE" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]))["nftables"]
assert not any("table" in o and o["table"].get("name")==sys.argv[2] for o in x)
PY
# Select A, fallback B as an intact triplet, checking current socket collisions.
ports=$(python3 -I -B - <<'PY'
import subprocess,re
s=subprocess.check_output(["ss","-H","-tan"],text=True)
used={int(m.group(1)) for line in s.splitlines() if len(line.split())>=5 for m in [re.search(r":(\d+)$",line.split()[3])] if m}
sockets=subprocess.check_output(["systemctl","list-sockets","--all","--no-pager","--no-legend"],text=True)
for p in ((28080,28443,28444),(38080,38443,38444)):
    if not any(n in used or re.search(r":"+str(n)+r"(?:\s|$)",sockets) for n in p):
        print(*p);break
else:raise SystemExit(1)
PY
)
read -r WEB_PORT CORE_PORT RELAY_PORT <<<"$ports"
[[ "$ports" = "28080 28443 28444" || "$ports" = "38080 38443 38444" ]]
mark "H2_BASELINE_AND_PRIVATE_GUARDS=PASS"
mark "PORT_SET=$([[ "$WEB_PORT" = 28080 ]] && echo A || echo B)"
phase=ACCOUNTS_AND_CUSTODY
for a in "$CORE" "$RELAY" "$INGRESS"; do
    logged groupadd --system "$a"
    logged useradd --system --gid "$a" --no-user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$a"
    test "$(id -Gn "$a")" = "$a"
    test "$(id -u "$a")" != 0
done
CU=$(id -u "$CORE"); RU=$(id -u "$RELAY"); IU=$(id -u "$INGRESS")
test "$CU" != "$RU" && test "$CU" != "$IU" && test "$RU" != "$IU"
install -d -o root -g root -m 0755 "$B" "$C"
install -d -o root -g "$CORE" -m 0750 "$B/inputs"
install -d -o "$CORE" -g "$CORE" -m 0700 "$B/stage" "$B/releases" "$C/core" "$D" "$BK"
install -d -o root -g "$RELAY" -m 0750 "$C/relay"
install -d -o root -g root -m 0755 "$B/nginx" "$B/nginx/bin" "$B/nginx/modules"
for p in media work artifacts db; do install -d -o "$CORE" -g "$CORE" -m 0700 "$D/$p"; done
# Exclusive root-owned copies read under the authorized agent UID.
copy_pin(){
    local src=$1 dest=$2 size=$3 hash=$4
    test ! -e "$dest" && test ! -L "$dest"
    runuser -u sentinelx -- /usr/bin/head -c "$((size+1))" "$src" >"$dest"
    test "$(wc -c <"$dest")" = "$size"
    printf '%s  %s\n' "$hash" "$dest" | sha256sum -c --status
    chown root:"$CORE" "$dest"; chmod 0440 "$dest"
}
copy_pin "$W/release-a2cb21c-artifacts/python.tar" "$B/inputs/python.tar" 102451200 0fc397877213e4016a1505d6b9069cb36fc2d83074eb3f96996b291bafd351d9
copy_pin "$W/h310b-prepared-01.tar" "$B/inputs/prepared.tar" 5847040 60a42a5f7a9ab7cd6e305bf737d3f0cf027d790eccf31ced988527e1075c097e
mark "PRIVATE_INPUT_COPY_PINS=PASS"
phase=INSTALL_CORE_OFFLINE
# Use exact authenticated archives; extraction as dedicated nonroot UID only.
as_core /usr/bin/python3 -I -B - "$B" <<'PY'
from pathlib import Path,PurePosixPath
import sys,tarfile,hashlib
b=Path(sys.argv[1]); stage=b/"stage"
for name,roots,links in (("python.tar",{"python"},True),("prepared.tar",{"bundle","recipe","packages"},False)):
    with tarfile.open(b/"inputs"/name,"r:") as t:
        for m in t:
            p=PurePosixPath(m.name)
            assert p.parts and p.parts[0] in roots and not p.is_absolute() and ".." not in p.parts
            assert m.isfile() or m.isdir() or (links and (m.issym() or m.islnk()))
            t.extract(m,stage,filter="data")
assert hashlib.sha256((stage/"bundle/manifest.json").read_bytes()).hexdigest()=="4345f35034d5550bfe86e361417a2e15f04666565af18e28438044ebb94712b7"
PY
test ! -e "$B/python"
mv -- "$B/stage/python" "$B/python"
# Seal only newly created trusted release trees. Never follow symlinks.
seal_core(){
    local p=$1
    chown -hR root:"$CORE" "$p"
    find "$p" -type d -exec chmod 0750 {} +
    find "$p" -type f -perm /111 -exec chmod 0750 {} +
    find "$p" -type f ! -perm /111 -exec chmod 0640 {} +
}
seal_core "$B/python"
shopt -s nullglob
pys=("$B"/python/*/bin/python3.12)
test "${#pys[@]}" = 1
PYEXE="${pys[0]}"
test "$(as_core "$PYEXE" -I -B -c 'import sys; print(sys.version.split()[0])')" = 3.12.12
test "$(git hash-object --no-filters "$B/stage/recipe/install.sh")" = 8b823d0cd4e14ad5d761172d758bbed080928096
logged as_core /bin/bash "$B/stage/recipe/install.sh" "$B/stage/bundle" 4345f35034d5550bfe86e361417a2e15f04666565af18e28438044ebb94712b7 "$PIN" "$TREE" "$PYEXE" "$SLOT"
# Seal venv in final location (no relocation). Symlinks may point only to slot/private Python.
python3 -I -B - "$B/python" "$SLOT" <<'PY'
from pathlib import Path
import sys
roots=[Path(x) for x in sys.argv[1:]]
for root in roots:
    for p in root.rglob("*"):
        if p.is_symlink():
            q=p.resolve(strict=True)
            assert any(q==r or q.is_relative_to(r) for r in roots)
        else: assert p.is_dir() or p.is_file()
PY
seal_core "$B/releases"
logged as_core "$SLOT/venv/bin/python" -I -B -m pip check
logged as_core "$SLOT/venv/bin/python" -I -B -c 'import montara_core,jwt,cryptography'
test ! -e "$C/core/core.toml" && test ! -e "$C/core/pilot.json"
mark "CORE_SLOT_INSTALLED_SEALED_OFFLINE=PASS"
phase=INSTALL_NGINX_PRIVATE
# Confirm exact versions and SHA of the two Ubuntu packages prepared nonroot.
python3 -I -B - "$B/stage/packages" <<'PY'
import hashlib,sys,subprocess
from pathlib import Path
p=Path(sys.argv[1])
pins={"nginx":(525094,"c125a2ad6bfd25b6fdf92e3534a3facbf35180e05a054dcb84f68b63fc38227e"),"libnginx-mod-stream":(87682,"3349e8d471e888f625ac797032b807e4463a3f283d01988e3e6d4636f9f09d3e")}
for n,(size,digest) in pins.items():
    f=p/(n+".deb")
    assert f.stat().st_size==size and hashlib.sha256(f.read_bytes()).hexdigest()==digest
    assert subprocess.check_output(["dpkg-deb","-f",str(f),"Version"],text=True).strip()=="1.24.0-2ubuntu7.21"
PY
as_core mkdir "$B/stage/nginx-extract"
logged as_core dpkg-deb -x "$B/stage/packages/nginx.deb" "$B/stage/nginx-extract"
logged as_core dpkg-deb -x "$B/stage/packages/libnginx-mod-stream.deb" "$B/stage/nginx-extract"
for p in "$B/stage/nginx-extract/usr/sbin/nginx" "$B/stage/nginx-extract/usr/lib/nginx/modules/ngx_stream_module.so"; do test -f "$p" && test ! -L "$p"; done
install -o root -g root -m 0755 "$B/stage/nginx-extract/usr/sbin/nginx" "$B/nginx/bin/nginx"
install -o root -g root -m 0644 "$B/stage/nginx-extract/usr/lib/nginx/modules/ngx_stream_module.so" "$B/nginx/modules/ngx_stream_module.so"
for p in "$B/nginx/bin/nginx" "$B/nginx/modules/ngx_stream_module.so"; do
    runuser -u "$RELAY" -- /usr/bin/ldd "$p" >"$T/ldd.txt" 2>&1
    ! grep -q 'not found' "$T/ldd.txt"
done
test "$(git hash-object --no-filters "$B/stage/recipe/nginx.conf.in")" = 462b56d4af14c00e276ebe4722b16535b67d0e91
test "$(git hash-object --no-filters "$B/stage/recipe/relay.service.in")" = d9ecc9e2f87770416fb4e127e3f7e1723f62d5c2
mark "NGINX_PRIVATE_EXTRACTED=PASS version=1.24.0-2ubuntu7.21"
phase=LOCAL_GUARD
# Only new table and only new destinations/relay UID. No UFW mutation.
cat >"$T/guard.nft" <<NFT
table inet $TABLE {
 chain local_input {
  type filter hook input priority -10; policy accept;
  iifname != "lo" tcp dport { $WEB_PORT, $CORE_PORT, $RELAY_PORT } counter drop
 }
 chain local_output {
  type filter hook output priority -10; policy accept;
  oifname "lo" tcp dport $WEB_PORT meta skuid != { 0, $IU } counter reject
  oifname "lo" tcp dport $CORE_PORT meta skuid != { 0, $RU } counter reject
  oifname "lo" tcp dport $RELAY_PORT meta skuid != 0 counter reject
  meta skuid $RU oifname "lo" ip daddr 127.0.0.1 tcp dport $CORE_PORT ct state { new, established } ct direction original counter accept
  meta skuid $RU oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport $RELAY_PORT ct state established ct direction reply counter accept
  meta skuid $RU counter reject
 }
}
NFT
# Check and add exact exclusive table. No flush, replace, UFW or persistent rules.
logged nft -c -f "$T/guard.nft"
logged nft -f "$T/guard.nft"
guard_installed=1
nft -j -n list table inet "$TABLE" >"$T/guard.before"
mark "H3_LOCAL_DENY_GUARD=PASS"
phase=UNITS_AND_LOCAL_CONFIG
# Keep final identity/config absent: do not invent OAuth, CA or DB.
python3 -I -B - "$B" "$C" "$D" "$BK" "$SLOT" "$CORE" "$RELAY" "$RELAY_PORT" "$CORE_PORT" <<'PY'
from pathlib import Path
import sys
b,c,d,bk,slot=map(Path,sys.argv[1:6]);core,relay,rport,cport=sys.argv[6:]
template=(b/"stage/recipe/nginx.conf.in").read_text()
for k,v in {"MODULE":str(b/"nginx/modules/ngx_stream_module.so"),"RUN_DIR":"/run/"+relay,"LISTEN_IP":"127.0.0.1","LISTEN_PORT":rport,"CORE_PORT":cport}.items():template=template.replace("@"+k+"@",v)
assert "@" not in template
(c/"relay/nginx.conf").write_text(template)
unit=(b/"stage/recipe/relay.service.in").read_text()
private=["/opt/montara-pilot","/etc/montara-pilot","/var/lib/montara-pilot","/var/lib/montara-v2-backups",str(d),str(bk),str(c/"core"),str(b/"python"),str(b/"releases"),str(b/"inputs"),str(b/"stage")]
assert all(Path(p).is_dir() for p in private)
for k,v in {"CORE_UNIT":core+".service","CONFIG_PATH":str(c/"relay/nginx.conf"),"PRIVATE_PATHS":" ".join(private)}.items():unit=unit.replace("@"+k+"@",v)
unit=unit.replace("/usr/sbin/nginx",str(b/"nginx/bin/nginx"))
unit=unit.replace("[Unit]\n","[Unit]\nConditionPathExists=/run/montara-wan-authorized\n",1)
assert "@" not in unit
Path("/etc/systemd/system/"+relay+".service").write_text(unit)
PY
chown root:"$RELAY" "$C/relay/nginx.conf"; chmod 0440 "$C/relay/nginx.conf"
cat >"/etc/systemd/system/$CORE.service" <<UNIT
[Unit]
Description=Montara H3 private Core (attended, no automatic initialization)
After=network.target
ConditionPathExists=/run/montara-wan-authorized
ConditionPathExists=$C/core/core.toml
ConditionPathExists=$C/core/pilot.json
[Service]
Type=simple
User=$CORE
Group=$CORE
WorkingDirectory=$D
ExecStart=$SLOT/venv/bin/python -I -B $SLOT/experiments/remote_h39_pilot/core_start.py --config $C/core/core.toml --profile $C/core/pilot.json serve
RuntimeMaxSec=90min
Restart=no
KillMode=control-group
TimeoutStopSec=10s
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
InaccessiblePaths=/opt/montara-pilot /etc/montara-pilot /var/lib/montara-pilot /var/lib/montara-v2-backups $C/relay $B/stage $B/inputs
ReadWritePaths=$D
TasksMax=64
MemoryMax=768M
CPUQuota=100%
UNIT
chmod 0644 "/etc/systemd/system/$CORE.service" "/etc/systemd/system/$RELAY.service"
# Freeze the retained build inputs after their last use; never run mutable staging as root later.
seal_core "$B/stage"
# Private marker only (not DB, CA or secret); known existing targets for negative open.
install -o "$CORE" -g "$CORE" -m 0600 /dev/null "$D/infra-probe"
test -f /etc/montara-pilot/core.toml
cat >"$B/nginx/check.py" <<'PY'
import os,socket,sys
from pathlib import Path
s={x.split(":",1)[0]:x.split(":",1)[1].split() for x in Path("/proc/self/status").read_text().splitlines() if ":" in x}
assert os.geteuid()!=0 and s["NoNewPrivs"]==["1"]
assert all(int(s[k][0],16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
for p in ("/etc/montara-pilot/core.toml","/var/lib/montara-wan/infra-probe"):
    for flag in (os.O_RDONLY,os.O_WRONLY):
        try:fd=os.open(p,flag)
        except (PermissionError,FileNotFoundError):pass
        else:os.close(fd);raise RuntimeError("private open allowed")
for port in (8080,int(sys.argv[1])):
    try:
        with socket.create_connection(("127.0.0.1",port),timeout=.5):pass
    except OSError:pass
    else:raise RuntimeError("forbidden local listener reached")
print("RELAY_SANDBOX_NEGATIVES=PASS")
PY
chmod 0444 "$B/nginx/check.py"
# Temporary unit files only for the real host infrastructure check.
# Core uses same sandbox with --help, NOT initialize/serve. Relay same sandbox/config
# but temporarily omits Core dependency because final identity/config are not present.
temp_core=1
temp_relay=1
python3 -I -B - "$B" "$C" "$SLOT" "$CORE" "$RELAY" "$WEB_PORT" <<'PY'
from pathlib import Path
import sys
b,c,slot=map(Path,sys.argv[1:4]);core,relay,web=sys.argv[4:]
a=Path("/etc/systemd/system/"+core+".service").read_text().splitlines()
a=[l for l in a if not l.startswith(("ConditionPathExists=","RuntimeMaxSec="))]
a.insert(a.index("[Service]")+1,"TimeoutStartSec=30s")
a=["Type=oneshot" if l=="Type=simple" else ("ExecStart="+str(slot/"venv/bin/python")+" -I -B "+str(slot/"experiments/remote_h39_pilot/core_start.py")+" --help") if l.startswith("ExecStart=") else l for l in a]
Path("/run/systemd/system/montara-wan-core-check.service").write_text("\n".join(a)+"\n")
r=Path("/etc/systemd/system/"+relay+".service").read_text().splitlines()
r=[l for l in r if not l.startswith(("Requisite=","StopPropagatedFrom=","ConditionPathExists="))]
r=["RuntimeMaxSec=30s" if l.startswith("RuntimeMaxSec=") else l for l in r]
r=["After=network.target" if l.startswith("After=") else l for l in r]
i=r.index("[Service]")+1
r[i:i]=["TimeoutStartSec=10s","ExecStartPre=/usr/bin/python3 -I -B "+str(b/"nginx/check.py")+" "+web,
        "ExecStartPre="+str(b/"nginx/bin/nginx")+" -e stderr -p /run/"+relay+" -c "+str(c/"relay/nginx.conf")+" -t"]
Path("/run/systemd/system/montara-wan-relay-check.service").write_text("\n".join(r)+"\n")
PY
chmod 0644 "/run/systemd/system/$TEMP_CORE" "/run/systemd/system/$TEMP_RELAY"
logged systemd-analyze verify "/etc/systemd/system/$CORE.service" "/etc/systemd/system/$RELAY.service" "/run/systemd/system/$TEMP_CORE" "/run/systemd/system/$TEMP_RELAY"
logged systemctl daemon-reload
phase=REAL_PRIVATE_GATE
logged systemctl start "$TEMP_CORE"
test "$(systemctl show "$TEMP_CORE" -p Result --value)" = success
test "$(systemctl show "$TEMP_CORE" -p ExecMainStatus --value)" = 0
mark "CORE_SYSTEMD_SANDBOX_HELP=PASS SERVE=NOT_RUN"
logged systemctl start "$TEMP_RELAY"
# Wait bounded for actual listener; inspect /proc and real bind, never dial public.
python3 -I -B - "$TEMP_RELAY" "$RU" "$RELAY_PORT" "$WEB_PORT" "$CORE_PORT" <<'PY'
import sys,subprocess,time,socket
from pathlib import Path
u,uid,port,web,core=sys.argv[1:]
def run(*a):return subprocess.check_output(a,text=True).strip()
end=time.monotonic()+5
while time.monotonic()<end:
    p=int(run("systemctl","show",u,"-p","MainPID","--value"))
    out=run("ss","-H","-ltn")
    local=[line.split()[3] for line in out.splitlines() if len(line.split())>=5]
    if p>0 and "127.0.0.1:"+port in local:break
    time.sleep(.1)
else:raise RuntimeError("private relay not ready")
assert [x for x in local if x.rsplit(":",1)[-1]==port]==["127.0.0.1:"+port]
assert not any(x.rsplit(":",1)[-1] in (web,core) for x in local)
s={x.split(":",1)[0]:x.split(":",1)[1].split() for x in Path(f"/proc/{p}/status").read_text().splitlines() if ":" in x}
assert s["Uid"]==[uid]*4 and s["NoNewPrivs"]==["1"]
assert all(int(s[k][0],16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
PY
nft -j -n list table inet "$TABLE" >"$T/guard.after"
python3 -I -B - "$T/guard.before" "$T/guard.after" <<'PY'
import json,sys
def counters(path):
    rules=[x["rule"] for x in json.load(open(path))["nftables"] if "rule" in x and x["rule"]["chain"]=="local_output"]
    return [next(e["counter"]["packets"] for e in r["expr"] if "counter" in e) for r in rules]
a,b=map(counters,sys.argv[1:])
# Browser guard and last relay-specific reject must each have denied the real UID probe.
assert len(a)==len(b)==6 and b[0]>a[0] and b[-1]>a[-1]
PY
mark "NGINX_SYSTEMD_PRIVATE_BIND_UID_NNP_CAP0=PASS"
mark "RELAY_PRIVATE_FILE_AND_LOCAL_EGRESS_DENIED=PASS"
phase=STOP_AND_PRESERVE
logged systemctl stop "$TEMP_RELAY"
logged systemctl stop "$TEMP_CORE"
! systemctl is-active --quiet "$TEMP_RELAY"
! systemctl is-active --quiet "$TEMP_CORE"
rm -f -- "/run/systemd/system/$TEMP_RELAY" "/run/systemd/system/$TEMP_CORE"
temp_relay=0
temp_core=0
logged systemctl daemon-reload
for u in "$CORE.service" "$RELAY.service"; do
    test "$(systemctl show "$u" -p LoadState --value)" = loaded
    test "$(systemctl show "$u" -p ActiveState --value)" = inactive
    test "$(systemctl show "$u" -p UnitFileState --value)" = static
done
# No listener remains on selected H3 triplet. H2 policy and service state unchanged.
python3 -I -B - "$WEB_PORT" "$CORE_PORT" "$RELAY_PORT" <<'PY'
import subprocess,sys
ports=set(sys.argv[1:])
out=subprocess.check_output(["ss","-H","-ltn"],text=True)
assert not any(line.split()[3].rsplit(":",1)[-1] in ports for line in out.splitlines() if len(line.split())>=5)
PY
test ! -e "$C/core/core.toml" && test ! -e "$C/core/pilot.json"
test ! -e /run/montara-wan-authorized
test -z "$(find "$D/db" -mindepth 1 -print -quit)"
for u in montara-pilot-acl montara-pilot-http montara-pilot-ingress; do systemctl is-active --quiet "$u.service"; done
test "$(realpath /opt/montara-pilot/current)" = /opt/montara-pilot/releases/66dd2e627d47
ufw status verbose >"$T/ufw.after"
cmp -s "$T/ufw.before" "$T/ufw.after"
nft -s -j -n list ruleset >"$T/nft.after"
python3 -I -B - "$T/nft.before" "$T/nft.after" "$TABLE" <<'PY'
import json,sys
def norm(path):
    arr=json.load(open(path))["nftables"]; out=[]
    for o in arr:
        if "metainfo" in o:continue
        k,v=next(iter(o.items()))
        if v.get("table")==sys.argv[3] or (k=="table" and v.get("name")==sys.argv[3]):continue
        out.append(o)
    return out
assert norm(sys.argv[1])==norm(sys.argv[2])
PY
mark "H2_SERVICES_SLOT_UFW_EXISTING_NFT=PASS"
mark "H3_UNITS_STATIC_INACTIVE_LISTENERS_0=PASS"
mark "H3_LOCAL_GUARD_RETAINED=YES"
mark "OAUTH_CA_DB_FINAL=NOT_RUN PUBLIC_OPEN=0 AV=0"
mark "H310B_PRIVATE=PASS"
