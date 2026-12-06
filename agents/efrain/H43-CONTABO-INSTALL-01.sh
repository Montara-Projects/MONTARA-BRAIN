#!/bin/bash
# BRAIN #93 H4.3: preparation only; requires separate explicit authorization.
set +x
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset BASH_ENV ENV PYTHONPATH PYTHONHOME LD_PRELOAD LD_LIBRARY_PATH
test "$(id -u)" = 0
test "$#" = 1
test "$1" = FER_JM_H43_PRIVATE_INSTALL_APPROVED
B=/opt/montara-h43
C=/etc/montara-h43
D=/var/lib/montara-h43
BK=/var/lib/montara-h43-backups
H=/opt/montara-wan
HC=/etc/montara-wan
W=/srv/montara-core/workspaces/efrain
CORE=montara-wan-core
RELAY=montara-wan-relay
INGRESS=montara-wan-ingress
PIN=5895e883e21d3cb3e59f154c832cb8e6016428a1
TREE=94c8678e72a21401975fdcf080f8e67a0df61945
MH=25ce2b486a9632622324ff0bf1e69c51d9d3b191bd972546bbe922aa46691a0f
SLOT="$B/releases/$PIN"
T=$(mktemp -d /root/montara-h43-install.XXXXXXXX)
REPORT="$T/report.txt"; LOG="$T/private.log"
phase=GUARDS
mark(){ printf '%s\n' "$*" | tee -a "$REPORT"; }
logged(){ "$@" >>"$LOG" 2>&1; }
export_agent(){ runuser -u sentinelx -- /bin/bash -c 'umask 077; set -o noclobber; cat > "$1"' _ "$2" < "$1"; }
finish(){
    local rc=$?
    trap - EXIT INT TERM HUP ERR
    set +e
    if (( rc )); then mark "H43_PRIVATE_INSTALL=STOP phase=$phase rc=$rc PRESERVE_PARTIAL=1 NO_RETRY=1"; fi
    if ! export_agent "$REPORT" "$W/h43-contabo-install-result-01.txt"; then mark RESULT_EXPORT=FAIL;rc=1;fi
    exit "$rc"
}
trap finish EXIT
trap 'mark "ERROR_LOCATION phase=$phase shell_line=$LINENO rc=$?"' ERR
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
exec 9>/run/lock/montara-wan-web.lock
flock -n 9
test "$(realpath /opt/montara-pilot/current)" = /opt/montara-pilot/releases/66dd2e627d47
for u in montara-pilot-acl montara-pilot-http montara-pilot-ingress; do systemctl is-active --quiet "$u.service"; done
test "$(systemctl show montara-pilot-worker.service -p ActiveState --value)" = inactive
for u in montara-wan-core montara-wan-ingress montara-wan-relay; do
    test "$(systemctl show "$u.service" -p MainPID --value)" = 0
    test "$(systemctl show "$u.service" -p ActiveState --value)" = inactive
    test "$(systemctl show "$u.service" -p UnitFileState --value)" = static
    test -z "$(systemctl show "$u.service" -p DropInPaths --value)"
done
for u in montara-h43-core montara-h43-ingress montara-h43-relay; do
    test "$(systemctl show "$u.service" -p LoadState --value)" = not-found
    for p in /etc/systemd/system /run/systemd/system; do test ! -e "$p/$u.service" && test ! -L "$p/$u.service"; done
done
for p in "$B" "$C" "$D" "$BK" /run/montara-wan-authorized /run/montara-wan-mtls-authorized /run/montara-h43-authorized /run/montara-h43-mtls-authorized "$W/h43-contabo-install-result-01.txt" "$W/h43-client-ca-public-01.pem" "$W/h43-server-ca-public-01.pem"; do test ! -e "$p" && test ! -L "$p"; done
for u in montara-wan73-cutoff-01 montara-wan73-cutoff-02 montara-wan77-cutoff-01 montara-wan77-cutoff-02 montara-wan-web-cutoff-01; do
    for suffix in timer service; do test "$(systemctl show "$u.$suffix" -p LoadState --value)" = not-found;done
done
for p in /etc/montara-wan/relay/wan73-window-01.conf /etc/montara-wan/relay/wan73-window-02.conf /etc/montara-wan/relay/wan77-window-01.conf /etc/montara-wan/relay/wan77-window-02.conf /run/systemd/system/montara-wan-relay.service.d; do test ! -e "$p" && test ! -L "$p";done
test "$(timedatectl show -p NTPSynchronized --value)" = yes
test "$(df -Pm /opt | awk 'NR==2{print $4}')" -ge 24576
test "$(df -Pm /var/lib | awk 'NR==2{print $4}')" -ge 24576
test "$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)" -ge 1572864
test "$(uname -m)" = x86_64
CU=$(id -u "$CORE"); IU=$(id -u "$INGRESS"); RU=$(id -u "$RELAY")
test "$CU" != 0 && test "$IU" != 0 && test "$RU" != 0
test "$CU" != "$IU" && test "$CU" != "$RU" && test "$IU" != "$RU"
for a in "$CORE" "$INGRESS" "$RELAY"; do test "$(id -Gn "$a")" = "$a"; done
ufw status verbose >"$T/ufw.before"
grep -qx 'Status: active' "$T/ufw.before"
grep -q 'Default: deny (incoming), allow (outgoing)' "$T/ufw.before"
ufw show added >"$T/ufw-added.before"
! grep -Eq 'montara-wan73-(01|02)|montara-wan77-(01|02)|montara-h43-01' "$T/ufw-added.before"
nft -s -j -n list ruleset >"$T/nft.before"
nft -j -n list table inet montara_wan_h310b >"$T/guard.json"
cat >"$T/base.py" <<'PYBASE'
import json,sys,subprocess
a=json.load(open(guard_path))["nftables"];iu,ru=guard_uids
assert len([x for x in a if "table" in x])==1
assert [(x["table"]["family"],x["table"]["name"]) for x in a if "table" in x]==[("inet","montara_wan_h310b")]
chains=[x["chain"] for x in a if "chain" in x]
assert {(c["name"],c["hook"],c["prio"],c["policy"]) for c in chains}=={("local_input","input",-10,"accept"),("local_output","output",-10,"accept")}
assert all(set(x)=={"metainfo"} or set(x)=={"table"} or set(x)=={"chain"} or set(x)=={"rule"} for x in a)
rules=[x["rule"] for x in a if "rule" in x];i=[r for r in rules if r["chain"]=="local_input"];o=[r for r in rules if r["chain"]=="local_output"]
assert len(rules)==9 and len(i)==2 and len(o)==7
assert len(chains)==2
assert all(c["type"]=="filter" and c["family"]=="inet" and c["table"]=="montara_wan_h310b" for c in chains)
assert all(r["family"]=="inet" and r["table"]=="montara_wan_h310b" for r in rules)
def m(left,right,op="=="):return {"left":left,"right":right,"op":op}
def meta(k):return {"meta":{"key":k}}
def payload(p,k):return {"payload":{"protocol":p,"field":k}}
def ct(k):return {"ct":{"key":k}}
def normal(v):
    if isinstance(v,dict) and set(v)=={"set"}:return {"set":sorted(v["set"],key=str)}
    return v
def check(r,expected,verdict):
    es=r["expr"];assert len(es)>=3 and set(es[-1])=={verdict}
    assert set(es[-2])=={"counter"} and all(set(e)=={"match"} for e in es[:-2])
    label=("INPUT_" if r["chain"]=="local_input" else "OUTPUT_")+str((i if r["chain"]=="local_input" else o).index(r)+1)
    changes=set()
    assert all(len(e)==1 and next(iter(e)) in ("match","counter",verdict) for e in es)
    got=[]
    for e in es:
        if "match" not in e:continue
        v=e["match"].copy();v["right"]=normal(v["right"])
        # Exact alternate encodings only. No added/removed state, UID, port or verdict.
        # Observed in both actual host snapshots. Ubuntu noble nft(8), ct_state/ct_dir.
        # Only the exact representations observed; preserve the match operator.
        if v["left"]==ct("state") and v["op"]=="==" and v["right"]=={"set":[2,8]} and all(type(n) is int for n in v["right"]["set"]):
            v["right"]=normal({"set":["established","new"]});changes.add("CT_STATE_SET_2_8")
        if v["left"]==ct("state") and v["op"]=="in" and type(v["right"]) is int and v["right"]==2:
            v["right"]="established";changes.add("CT_STATE_ESTABLISHED_2")
        if v["left"]==ct("direction") and v["op"]=="==" and type(v["right"]) is int and v["right"] in (0,1):
            v["right"]={0:"original",1:"reply"}[v["right"]];changes.add("CT_DIRECTION_NUMERIC")
        if v["left"]==ct("state") and v["op"]=="in" and isinstance(v["right"],list):
            assert all(type(x) is str for x in v["right"])
            assert len(v["right"])==len(set(v["right"]))
            v["right"]=normal({"set":v["right"]});changes.add("CT_STATE_LIST")
        if v["left"]==meta("l4proto") and v["op"]=="==" and type(v["right"]) is int and v["right"]==6:
            v["right"]="tcp";changes.add("TCP_NUMERIC_6")
        if v["left"]==meta("nfproto") and v["op"]=="==" and type(v["right"]) is int and v["right"]==2:
            v["right"]="ipv4";changes.add("IPV4_NUMERIC_2")
        # ct state membership may be represented as "in" (bitmask) or equality.
        if v["left"]==ct("state") and v["op"]=="in":v["op"]="=="
        if isinstance(v["right"],dict) and set(v["right"])=={"set"} and v["op"]=="in":v["op"]="=="
        if v["left"]==ct("state") and v["right"]=={"set":["established"]}:v["right"]="established"
        # Some nft builds explicitly serialize the implicit TCP protocol constraint.
        if v==m(meta("l4proto"),"tcp") and any(x["left"].get("payload",{}).get("protocol")=="tcp" for x in expected):continue
        if v==m(meta("nfproto"),"ipv4") and any(x["left"].get("payload",{}).get("protocol")=="ip" for x in expected):continue
        got.append(v)
    exp=[dict(x,right=normal(x["right"])) for x in expected]
    assert sorted(map(lambda v:json.dumps(v,sort_keys=True),got))==sorted(map(lambda v:json.dumps(v,sort_keys=True),exp))
    assert sum("counter" in e for e in es)==1
    normalization[label]=sorted(changes)
# Exact two deny rules for all non-loopback sources, IPv4/IPv6, no accept path.
check(i[0],[m(meta("iifname"),"lo","!="),m(payload("tcp","dport"),{"set":[28080,28443,28444]})],"drop")
check(i[1],[m(meta("iifname"),"lo","!="),m(payload("tcp","dport"),28445)],"drop")
for r,p,u in zip(o[:3],(28080,28443,28444),(iu,ru,0)):
    check(r,[m(meta("oifname"),"lo"),m(payload("tcp","dport"),p),m(meta("skuid"),{"set":[0,u]} if u else 0,"!=")],"reject")
check(o[3],[m(meta("skuid"),ru),m(meta("oifname"),"lo"),m(payload("ip","daddr"),"127.0.0.1"),m(payload("tcp","dport"),28443),m(ct("state"),{"set":["new","established"]}),m(ct("direction"),"original")],"accept")
check(o[4],[m(meta("skuid"),ru),m(meta("oifname"),"lo"),m(payload("ip","saddr"),"127.0.0.1"),m(payload("ip","daddr"),"127.0.0.1"),m(payload("tcp","sport"),28444),m(ct("state"),"established"),m(ct("direction"),"reply")],"accept")
check(o[5],[m(meta("skuid"),ru)],"reject")
check(o[6],[m(meta("oifname"),"lo"),m(payload("tcp","dport"),28445),m(meta("skuid"),0,"!=")],"reject")
PYBASE
python3 -I -B - "$T" "$IU" "$RU" >>"$LOG" 2>&1 <<'PY'
import sys,subprocess,re
from pathlib import Path
t=Path(sys.argv[1])
ctx={"guard_path":str(t/"guard.json"),"guard_uids":tuple(map(int,sys.argv[2:])),"normalization":{}}
exec(compile((t/"base.py").read_text(),"<guard-03-exact>","exec"),ctx)
ports={"28080","28443","28444","28445"}
for row in subprocess.check_output(["ss","-H","-tan"],text=True).splitlines():
    a=row.split()
    assert len(a)<5 or a[0] in ("TIME-WAIT","CLOSE") or not any(x.rsplit(":",1)[-1] in ports for x in a[3:5])
s=subprocess.check_output(["systemctl","list-sockets","--all","--no-pager","--no-legend"],text=True)
assert not any(re.search(r":"+p+r"(?:\s|$)",s) for p in ports)
PY
# Reuse exact private interpreter and binaries. No upgrade.
shopt -s nullglob
pys=("$H"/python/*/bin/python3.12)
test "${#pys[@]}" = 1
PYEXE="${pys[0]}"
test -x "$PYEXE"
test "$(stat -c %u "$PYEXE")" = 0
test "$(stat -c %u "$H/nginx/bin/nginx")" = 0
test "$(stat -c %u "$H/nginx/modules/ngx_stream_module.so")" = 0
printf '%s  %s\n' 56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf "$H/ingress/cloudflared" | sha256sum -c --status
# Root verifies previous sealed interpreter and nginx by root metadata, not a new binary inventory.
test "$(stat -c '%u:%a' "$H/python")" = 0:750
test "$(stat -c '%u:%a' "$H/nginx/bin/nginx")" = 0:755
test "$(stat -c '%u:%a' "$H/nginx/modules/ngx_stream_module.so")" = 0:644
mark H43_BASELINE_CLOSED_AND_GUARD=PASS
phase=INPUT_CUSTODY
# The staged tar is untrusted until exact manifest/member and install recipe verification.
runuser -u sentinelx -- /usr/bin/head -c 8388609 "$W/h43-protected-input-01.tar" >"$T/input.tar"
test "$(wc -c <"$T/input.tar")" -le 8388608
python3 -I -B - "$T" "$MH" <<'PY' >>"$LOG" 2>&1
import hashlib,json,os,tarfile,sys,stat
from pathlib import Path,PurePosixPath
t=Path(sys.argv[1]); mh=sys.argv[2]
with tarfile.open(t/"input.tar","r:") as a:
    members=a.getmembers()
    assert len(members)==17 and len({m.name for m in members})==17
    assert all(m.isfile() and 0<m.size<=8388608 and not PurePosixPath(m.name).is_absolute() and ".." not in PurePosixPath(m.name).parts for m in members)
    raw={m.name:a.extractfile(m).read() for m in members}
mraw=raw["bundle/manifest.json"]
assert hashlib.sha256(mraw).hexdigest()==mh
m=json.loads(mraw);assert len(m["files"])==15
assert set(raw)=={"install.sh","bundle/manifest.json"}|{"bundle/"+n for n in m["files"]}
for n,p in m["files"].items():
    b=raw["bundle/"+n];assert len(b)==p["size"] and hashlib.sha256(b).hexdigest()==p["sha256"]
b=raw["install.sh"];assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()=="bf5584cfb23ca243e58c1733f7238c5757190fec"
for n,b in raw.items():
    p=t/"verified"/n;p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("xb") as f:f.write(b)
PY
# Validate existing H3 configuration and token before any new directory is made.
# One opaque subject from Alfred's verified private mapping; never select by email/index.
python3 -I -B - "$T" "$CU" "$IU" <<'PY' >>"$LOG" 2>&1
import base64,getpass,hashlib,json,os,re,stat,sys,tomllib
from pathlib import Path
t=Path(sys.argv[1]);cu,iu=map(int,sys.argv[2:])
h=Path("/etc/montara-wan")
def read(p,uid):
    assert p.resolve()==p
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno());assert stat.S_ISREG(s.st_mode) and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=65536
        b=f.read(65537);assert len(b)==s.st_size;return b
def sha(x):return hashlib.sha256(x.encode("ascii")).hexdigest()
old=tomllib.loads(read(h/"core/core.toml",cu).decode())
p=json.loads(read(h/"core/pilot.json",cu));cf=json.loads(read(h/"pins/cloudflare.json",0))
assert p["environment"]=="montara-wan-h310b" and p["close_at"]==0 and len(p["allowed_subjects"])==2 and len(set(p["allowed_subjects"]))==2
assert cf=={"origin_sha256":"c4aaf141b44828aa17fd431f5b2472129787ce92b70b8be4bce49bbbffa5a612","account_sha256":"3371812105662bfaeda95032f975ea1d14fc6c0d1efa8fbe21d107a54e0c4c09","tunnel_sha256":"ff75ac4fc0aadc7e988754a641e3a9e6b58365f79abb578bc766d9054fed824a","access_aud_sha256":"60339132646e65cb7d7c02e7cd85c89764df382f6779a3c5de762b69021b72e9"}
o=old["oidc"]
assert o["issuer"]=="https://accounts.google.com" and o["authorization_endpoint"]=="https://accounts.google.com/o/oauth2/v2/auth" and o["token_endpoint"]=="https://oauth2.googleapis.com/token" and o["jwks_uri"]=="https://www.googleapis.com/oauth2/v3/certs"
assert sha(o["public_origin"])==cf["origin_sha256"] and o["client_secret_file"]==str(h/"core/client-secret")
secret=read(h/"core/client-secret",cu)
assert re.fullmatch(rb"[\x21-\x7e]{1,4096}\n",secret)
token=read(h/"ingress/token",iu).decode("ascii").strip()
assert re.fullmatch(r"[A-Za-z0-9_+/\-=]{20,8192}",token)
v=json.loads(base64.b64decode(token+"="*((-len(token))%4),altchars=b"-_",validate=True))
assert set(v)=={"a","t","s"} and sha(v["a"])==cf["account_sha256"] and sha(v["t"])==cf["tunnel_sha256"] and v["s"]
# Operator supplies ONLY the verified opaque sub via TTY. If unavailable, STOP before new roots.
with open("/dev/tty","w") as tty:
    assert tty.isatty()
    sub=getpass.getpass("Subject opaco FER previamente verificado por Alfred (oculto): ",stream=tty)
assert sub in p["allowed_subjects"] and re.fullmatch(r"[\x21-\x7e]{1,255}",sub)
# Persist a root-private validated input; no token/secret output.
(t/"private-input.json").write_text(json.dumps({"oidc":o,"subject":sub,"cf":cf},sort_keys=True)+"\n")
(t/"client-secret").write_bytes(secret)
PY
mark H43_EXISTING_AUTHORITY_INPUTS_VERIFIED=PASS
phase=NEW_SLOT
install -d -o root -g root -m 0755 "$B" "$C"
install -d -o root -g "$CORE" -m 0750 "$B/inputs" "$B/stage"
install -d -o "$CORE" -g "$CORE" -m 0700 "$B/releases" "$C/core" "$D" "$BK"
install -d -o root -g root -m 0700 "$C/pins"
install -d -o root -g "$RELAY" -m 0750 "$C/relay"
for p in media work artifacts db; do install -d -o "$CORE" -g "$CORE" -m 0700 "$D/$p"; done
cp -R -- "$T/verified/." "$B/inputs/"
chown -hR root:"$CORE" "$B/inputs"
find "$B/inputs" -type d -exec chmod 0750 {} +
find "$B/inputs" -type f -exec chmod 0440 {} +
# Exact transient sandbox for setup. No root shell, network, or H3 state access.
as_core(){
    systemd-run --quiet --wait --collect --pipe -p User="$CORE" -p Group="$CORE" -p UMask=0077 \
      -p NoNewPrivileges=yes -p CapabilityBoundingSet= -p AmbientCapabilities= -p ProtectSystem=strict \
      -p ProtectHome=yes -p PrivateTmp=yes -p PrivateDevices=yes -p PrivateNetwork=yes \
      -p RestrictSUIDSGID=yes -p RuntimeMaxSec=180s -p MemoryMax=768M -p TasksMax=64 \
      -p "InaccessiblePaths=/opt/montara-pilot /etc/montara-pilot /var/lib/montara-pilot /var/lib/montara-v2-backups /etc/montara-wan /var/lib/montara-wan /var/lib/montara-wan-backups /opt/montara-wan/releases /opt/montara-wan/inputs /opt/montara-wan/stage $C/pins $C/relay" \
      -p "ReadWritePaths=$B/releases $C/core $D $BK" \
      /usr/bin/env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 PIP_CONFIG_FILE=/dev/null PIP_NO_INDEX=1 "$@"
}
test "$(as_core "$PYEXE" -I -B -c 'import sys;print(sys.version.split()[0])')" = 3.12.12
# New boundary only: same UID H3/H43, setup namespace must hide the old state.
as_core "$PYEXE" -I -B - >>"$LOG" 2>&1 <<'PY'
import os,socket
from pathlib import Path
assert os.geteuid()!=0 and {name for _,name in socket.if_nameindex()}=={"lo"}
status={x.split(":",1)[0]:x.split(":",1)[1].split() for x in Path("/proc/self/status").read_text().splitlines() if ":" in x}
assert status["NoNewPrivs"]==["1"] and all(int(status[k][0],16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
for p in ("/etc/montara-wan/core/core.toml","/var/lib/montara-wan/db/core.sqlite","/etc/montara-pilot/core.toml"):
    try:fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    except (PermissionError,FileNotFoundError,NotADirectoryError):pass
    else:os.close(fd);raise AssertionError("prior state accessible")
PY
mark H43_SETUP_NAMESPACE_OLD_STATE_DENIED=PASS
logged as_core /bin/bash "$B/inputs/install.sh" "$B/inputs/bundle" "$MH" "$PIN" "$TREE" "$PYEXE" "$SLOT"
python3 -I -B - "$H/python" "$SLOT" <<'PY'
from pathlib import Path
import sys
a,b=map(Path,sys.argv[1:])
for p in b.rglob("*"):
    if p.is_symlink():
        q=p.resolve(strict=True);assert q.is_relative_to(a) or q.is_relative_to(b)
    else:assert p.is_dir() or p.is_file()
PY
chown -hR root:"$CORE" "$SLOT"
find "$SLOT" -type d -exec chmod 0750 {} +
find "$SLOT" -type f -perm /111 -exec chmod 0750 {} +
find "$SLOT" -type f ! -perm /111 -exec chmod 0640 {} +
chown root:"$CORE" "$B/releases";chmod 0750 "$B/releases"
PYEXE="$SLOT/venv/bin/python"
mark H43_SLOT_INSTALLED_SEALED_OFFLINE=PASS
phase=CONFIG_NEW_AUTHORITY
python3 -I -B - "$T" "$C" "$D" "$CU" <<'PY'
import os,json,sys,pwd,tomllib
from pathlib import Path
t,c,d=map(Path,sys.argv[1:4]);uid=int(sys.argv[4]);gid=pwd.getpwuid(uid).pw_gid
v=json.loads((t/"private-input.json").read_text());o=dict(v["oidc"],client_secret_file=str(c/"core/client-secret"))
def put(p,b,owner,group):
    fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:os.fchown(f.fileno(),owner,group);f.write(b);f.flush();os.fsync(f.fileno())
sections={"http":{"port":28080},"storage":{"sqlite_path":str(d/"db/core.sqlite"),"media_root":str(d/"media"),"workspace_root":str(d/"work"),"artifact_root":str(d/"artifacts")},"oidc":o}
toml="\n".join("["+k+"]\n"+"\n".join(n+" = "+json.dumps(x,ensure_ascii=True) for n,x in a.items())+"\n" for k,a in sections.items())
assert tomllib.loads(toml)==sections
put(c/"core/core.toml",toml.encode("ascii"),uid,gid)
put(c/"core/client-secret",(t/"client-secret").read_bytes(),uid,gid)
p={"environment":"h43-physical","allowed_subjects":[v["subject"]],"authority_dir":str(d/"authority"),"ca_sha256":"","client_ca":str(c/"core/client-ca.pem"),"server_cert":str(c/"core/server-leaf.pem"),"server_key":str(c/"core/server-leaf.key"),"service_name":"montara-wan-pilot.invalid","service_port":28444,"remote_port":28443,"db_identity":None,"close_at":0}
put(c/"core/pending-profile.json",(json.dumps(p,sort_keys=True)+"\n").encode(),uid,gid)
put(c/"pins/cloudflare.json",(json.dumps(v["cf"],sort_keys=True)+"\n").encode(),0,0)
PY
# Generate the two distinct authorities only as the dedicated nonroot Core UID.
as_core "$PYEXE" -I -B - "$SLOT" "$C/core" "$D" >>"$LOG" 2>&1 <<'PY'
import sys,json,time,os
from pathlib import Path
from datetime import datetime,timezone,timedelta
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
slot,c,d=map(Path,sys.argv[1:])
sys.path[:0]=[str(slot/"experiments/remote_h39_pilot"),str(slot/"experiments/remote_h39_credentials")]
from persistent_issuer import PersistentIssuer
os.umask(0o077)
def put(p,raw):
    fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
def keybytes(k):return k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
def pem(cert):return cert.public_bytes(serialization.Encoding.PEM)
def name(v):return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,v)])
p=c/"pending-profile.json";profile=json.loads(p.read_text())
assert profile["ca_sha256"]=="" and profile["db_identity"] is None and profile["close_at"]==0
now=int(time.time())
issuer=PersistentIssuer.initialize(d/"authority",now=now)
put(c/"client-ca.pem",issuer.ca_pem.encode("ascii"))
# Server-only trust root, distinct key from client issuer. No public CA purchase or DNS.
dt=datetime.fromtimestamp(now,timezone.utc);ca_key=ec.generate_private_key(ec.SECP256R1())
ca_name=name("Montara H4.3 server CA")
ca=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
    .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
    .not_valid_before(dt-timedelta(minutes=1)).not_valid_after(dt+timedelta(days=7))
    .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
    .add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),critical=True)
    .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False)
    .sign(ca_key,hashes.SHA256()))
leaf_key=ec.generate_private_key(ec.SECP256R1());service=profile["service_name"]
leaf=(x509.CertificateBuilder().subject_name(name(service)).issuer_name(ca.subject)
      .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
      .not_valid_before(dt-timedelta(minutes=1)).not_valid_after(dt+timedelta(days=6))
      .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
      .add_extension(x509.KeyUsage(True,False,False,False,False,False,False,False,False),critical=True)
      .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
      .add_extension(x509.SubjectAlternativeName([x509.DNSName(service)]),critical=False)
      .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
      .sign(ca_key,hashes.SHA256()))
ca.public_key().verify(leaf.signature,leaf.tbs_certificate_bytes,ec.ECDSA(hashes.SHA256()))
assert ca.fingerprint(hashes.SHA256()).hex()!=issuer.ca_sha256
put(c/"server-ca.pem",pem(ca));put(c/"server-ca-transient.key",keybytes(ca_key))
put(c/"server-leaf.pem",pem(leaf));put(c/"server-leaf.key",keybytes(leaf_key))
profile["ca_sha256"]=issuer.ca_sha256
# This temporary deadline permits initialize/compose only. The activation marker is absent.
profile["close_at"]=now+3600
put(c/"pilot.json",(json.dumps(profile,sort_keys=True)+"\n").encode("ascii"))
p.unlink()
PY
# Move only newly created server CA key to root-only custody; never export private key.
python3 -I -B - "$C" "$CU" >>"$LOG" 2>&1 <<'PY'
import sys,os,stat
from pathlib import Path
c=Path(sys.argv[1]);p=c/"core/server-ca-transient.key";q=c/"pins/server-ca.key";s=p.lstat()
assert stat.S_ISREG(s.st_mode) and s.st_uid==int(sys.argv[2]) and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1
assert not os.path.lexists(q)
os.rename(p,q);os.chown(q,0,0);os.chmod(q,0o600)
PY
# Record independent authority pin BEFORE initializing DB, outside service ownership.
python3 -I -B - "$C" >>"$LOG" 2>&1 <<'PY'
import os,sys,json,hashlib,ssl
from pathlib import Path
c=Path(sys.argv[1]);p=json.loads((c/"core/pilot.json").read_text())
def sha(f):return hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read_text("ascii"))).hexdigest()
client=sha(c/"core/client-ca.pem");server=sha(c/"core/server-ca.pem")
assert client==p["ca_sha256"] and client!=server and p["db_identity"] is None
a={"client_ca_sha256":client,"server_ca_sha256":server,"server_leaf_sha256":sha(c/"core/server-leaf.pem")}
fd=os.open(c/"pins/authority-ca.json",os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f:f.write((json.dumps(a,sort_keys=True)+"\n").encode("ascii"));f.flush();os.fsync(f.fileno())
PY
mark "TWO_SEPARATE_AUTHORITIES_CREATED_AND_PINNED=PASS"
phase=EXCLUSIVE_DB_INIT
# Exact installed CLI. No implicit init, no listeners.
as_core "$PYEXE" -I -B "$SLOT/experiments/remote_h39_pilot/core_start_h43.py" --config "$C/core/core.toml" --profile "$C/core/pilot.json" initialize >"$T/init.json" 2>>"$LOG"
python3 -I -B - "$C" "$D" "$T/init.json" "$CU" >>"$LOG" 2>&1 <<'PY'
import sys,json,os,stat,hashlib,ssl
from pathlib import Path
c,d,i=map(Path,sys.argv[1:4]);uid=int(sys.argv[4])
p=c/"core/pilot.json";profile=json.loads(p.read_text());db=d/"db/core.sqlite";s=db.lstat()
r=json.loads(i.read_text())
assert set(r)=={"db_identity"} and r["db_identity"]==[s.st_dev,s.st_ino]
assert stat.S_ISREG(s.st_mode) and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1
assert profile["db_identity"] is None
def der_sha(p):return hashlib.sha256(ssl.PEM_cert_to_DER_cert(p.read_text("ascii"))).hexdigest()
client=der_sha(c/"core/client-ca.pem");server=der_sha(c/"core/server-ca.pem")
assert client==profile["ca_sha256"] and client!=server
root_ca=json.loads((c/"pins/authority-ca.json").read_text())
assert root_ca=={"client_ca_sha256":client,"server_ca_sha256":server,"server_leaf_sha256":der_sha(c/"core/server-leaf.pem")}
profile["db_identity"]=r["db_identity"]
q=c/"core/.profile-init";g=p.stat().st_gid
fd=os.open(q,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f:
    os.fchown(f.fileno(),uid,g);f.write((json.dumps(profile,sort_keys=True)+"\n").encode("ascii"));f.flush();os.fsync(f.fileno())
os.replace(q,p)
pin={"format":1,"environment":profile["environment"],"db_identity":r["db_identity"],"client_ca_sha256":client,"server_ca_sha256":server,"server_leaf_sha256":der_sha(c/"core/server-leaf.pem"),"service_name":profile["service_name"],"service_port":profile["service_port"],"remote_port":profile["remote_port"]}
fd=os.open(c/"pins/authority-db.json",os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f:f.write((json.dumps(pin,sort_keys=True)+"\n").encode("ascii"));f.flush();os.fsync(f.fileno())
PY
mark "DB_EXCLUSIVE_INITIALIZE_AND_EXTERNAL_PINS=PASS"
phase=LOCAL_REOPEN_AND_INITIAL_BACKUP
as_core "$PYEXE" -I -B - "$SLOT" "$C/core" "$D" "$BK" >>"$LOG" 2>&1 <<'PY'
import sys,os,sqlite3,json,time,ssl
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
slot,c,d,bk=map(Path,sys.argv[1:])
sys.path[:0]=[str(slot/"experiments/remote_h39_pilot"),str(slot/"experiments/remote_h39_credentials")]
from core_start_h43 import settings,compose
from persistent_issuer import PersistentIssuer,copy_authority
from montara_core.bootstrap.remote_channel import _server_context,service_authorities
os.umask(0o077)
cfg,profile=settings(c/"core.toml",c/"pilot.json")
before=cfg.sqlite_path.stat()
assert [before.st_dev,before.st_ino]==profile["db_identity"]
# Validate actual installed Core composition, credentials and TLS context WITHOUT creating a server.
core,auth,cert,key,ca=compose(cfg,profile)
service_authorities(profile["service_name"],profile["service_port"])
ctx=_server_context(cert,key,ca,profile["service_name"])
assert ctx.verify_mode==ssl.CERT_REQUIRED
issuer=PersistentIssuer.load(d/"authority",expected_ca_sha256=profile["ca_sha256"],now=int(time.time()))
sroot=x509.load_pem_x509_certificate((c/"server-ca.pem").read_bytes())
sleaf=x509.load_pem_x509_certificate(cert.read_bytes())
sroot.public_key().verify(sleaf.signature,sleaf.tbs_certificate_bytes,ec.ECDSA(hashes.SHA256()))
assert sroot.fingerprint(hashes.SHA256()).hex()!=issuer.ca_sha256
# New, quiescent initial checkpoint. Never use an older copy to re-pin live state.
initial=bk/"initial";initial.mkdir(mode=0o700)
copy_authority(d/"authority",initial/"authority",expected_ca_sha256=profile["ca_sha256"],now=int(time.time()))
db=cfg.sqlite_path
with sqlite3.connect(db.as_uri()+"?mode=ro",uri=True) as src:
    assert src.execute("PRAGMA user_version").fetchone()==(12,)
    assert src.execute("PRAGMA quick_check").fetchall()==[("ok",)]
    assert src.execute("PRAGMA foreign_key_check").fetchall()==[]
    with sqlite3.connect(initial/"core.sqlite") as dst:
        src.backup(dst)
        assert dst.execute("PRAGMA user_version").fetchone()==(12,)
        assert dst.execute("PRAGMA quick_check").fetchall()==[("ok",)]
        assert dst.execute("PRAGMA foreign_key_check").fetchall()==[]
after=db.stat();assert [after.st_dev,after.st_ino]==profile["db_identity"]
assert all(not any((d/n).iterdir()) for n in ("media","work","artifacts"))
# Record exact initial state digest, without exporting any IDs.
import hashlib
with sqlite3.connect(db.as_uri()+"?mode=ro",uri=True) as src:
    names=("accounts","projects","jobs","attempts","channel_devices","channel_credentials","companion_grants","remote_issued_keys","remote_invitations","companion_deliveries","mix_revisions","mix_tasks")
    counts={n:src.execute("SELECT count(*) FROM "+n).fetchone()[0] for n in names}
    assert all(v==0 for v in counts.values())
    h=hashlib.sha256()
    for line in src.iterdump():h.update(line.encode("utf-8")+b"\n")
    with sqlite3.connect((initial/"core.sqlite").as_uri()+"?mode=ro",uri=True) as dst:
        h2=hashlib.sha256()
        for line in dst.iterdump():h2.update(line.encode("utf-8")+b"\n")
        assert h2.digest()==h.digest()
    with (initial/"snapshot.json").open("x") as f:
        json.dump({"format":1,"schema":12,"source_identity":profile["db_identity"],"ca_sha256":profile["ca_sha256"],"logical_sha256":h.hexdigest(),"counts":counts},f,sort_keys=True)
        f.write("\n");f.flush();os.fsync(f.fileno())
# Expire the profile now. Future attended window requires explicit root revalidation of external pins.
profile["close_at"]=0
p=c/"pilot.json";q=c/".profile-closed"
fd=os.open(q,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f:f.write((json.dumps(profile,sort_keys=True)+"\n").encode("ascii"));f.flush();os.fsync(f.fileno())
os.replace(q,p)
PY
# Seal initial backup from service writes. Only new backup directory, no H2 access.
chown -hR root:root "$BK/initial"
find "$BK/initial" -type d -exec chmod 0700 {} +
find "$BK/initial" -type f -exec chmod 0600 {} +
chown root:root "$BK"; chmod 0700 "$BK"
mark "INSTALLED_CORE_PRIVATE_COMPOSE_SCHEMA12_TLS_CONTEXT=PASS SERVE=NOT_RUN"
mark "INITIAL_CA_DB_BACKUP_AND_CLOSED_PROFILE=PASS"

phase=STATIC_UNITS_CLOSED
cat >"$T/montara-h43-core.service" <<'UNIT_H43'
[Unit]
Description=Montara H4.3 private Core (attended, no automatic initialization)
After=network.target
ConditionPathExists=/run/montara-h43-authorized
ConditionPathExists=/etc/montara-h43/core/core.toml
ConditionPathExists=/etc/montara-h43/core/pilot.json
[Service]
Type=simple
User=montara-wan-core
Group=montara-wan-core
WorkingDirectory=/var/lib/montara-h43
ExecStart=/opt/montara-h43/releases/5895e883e21d3cb3e59f154c832cb8e6016428a1/venv/bin/python -I -B /opt/montara-h43/releases/5895e883e21d3cb3e59f154c832cb8e6016428a1/experiments/remote_h39_pilot/core_start_h43.py --config /etc/montara-h43/core/core.toml --profile /etc/montara-h43/core/pilot.json serve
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
InaccessiblePaths=/opt/montara-pilot /etc/montara-pilot /var/lib/montara-pilot /var/lib/montara-v2-backups /etc/montara-wan /var/lib/montara-wan /var/lib/montara-wan-backups /opt/montara-wan/releases /opt/montara-wan/inputs /opt/montara-wan/stage /var/lib/montara-h43-backups /etc/montara-h43/pins /etc/montara-h43/relay /opt/montara-h43/stage /opt/montara-h43/inputs
ReadWritePaths=/var/lib/montara-h43
TasksMax=64
MemoryMax=768M
CPUQuota=100%
UNIT_H43
install -o root -g root -m 0644 "$T/montara-h43-core.service" "/etc/systemd/system/montara-h43-core.service"
cat >"$T/montara-h43-ingress.service" <<'UNIT_H43'
[Unit]
Description=Montara H4.3 independent private HTTPS outbound connector (attended)
After=network-online.target montara-h43-core.service
Requisite=montara-h43-core.service
StopPropagatedFrom=montara-h43-core.service
ConditionPathExists=/run/montara-h43-authorized
ConditionPathExists=/etc/montara-wan/ingress/token
[Service]
Type=exec
User=montara-wan-ingress
Group=montara-wan-ingress
Environment=HOME=/nonexistent
ExecStart=/opt/montara-wan/ingress/cloudflared tunnel --no-autoupdate --protocol quic --metrics 127.0.0.1:28445 --loglevel error run --token-file /etc/montara-wan/ingress/token
RuntimeMaxSec=90min
Restart=no
KillMode=control-group
SendSIGKILL=yes
TimeoutStopSec=10s
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
InaccessiblePaths=/opt/montara-pilot /etc/montara-pilot /var/lib/montara-pilot /var/lib/montara-v2-backups /etc/montara-pilot-ingress /var/lib/montara-wan /var/lib/montara-wan-backups /etc/montara-wan/core /etc/montara-wan/pins /etc/montara-wan/relay /opt/montara-wan/python /opt/montara-wan/releases /opt/montara-wan/inputs /opt/montara-wan/stage
InaccessiblePaths=/var/lib/montara-h43 /var/lib/montara-h43-backups /etc/montara-h43 /opt/montara-h43
MemoryMax=512M
CPUQuota=50%
TasksMax=128
StandardOutput=null
StandardError=null
UNIT_H43
install -o root -g root -m 0644 "$T/montara-h43-ingress.service" "/etc/systemd/system/montara-h43-ingress.service"
cat >"$T/montara-h43-relay.service" <<'UNIT_H43'
# Plantilla de unidad: no instalar/activar sin ventana aprobada y QA.
[Unit]
ConditionPathExists=/run/montara-h43-authorized
ConditionPathExists=/run/montara-h43-mtls-authorized
Description=Montara H4.3 WAN pilot TCP opaque relay (attended)
After=network.target montara-h43-core.service
Requisite=montara-h43-core.service
StopPropagatedFrom=montara-h43-core.service

[Service]
Type=simple
User=montara-wan-relay
Group=montara-wan-relay
ExecStart=/opt/montara-wan/nginx/bin/nginx -e stderr -p /run/montara-h43-relay -c /etc/montara-h43/relay/closed.conf
RuntimeDirectory=montara-h43-relay
RuntimeDirectoryMode=0700
RuntimeMaxSec=90min
Restart=no
KillMode=control-group
TimeoutStopSec=5s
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
RestrictAddressFamilies=AF_INET AF_UNIX
InaccessiblePaths=/opt/montara-pilot /etc/montara-pilot /var/lib/montara-pilot /var/lib/montara-v2-backups /etc/montara-wan /var/lib/montara-wan /var/lib/montara-wan-backups /opt/montara-wan/python /opt/montara-wan/releases /opt/montara-wan/inputs /opt/montara-wan/stage /var/lib/montara-h43 /var/lib/montara-h43-backups /etc/montara-h43/core /etc/montara-h43/pins /opt/montara-h43
ReadWritePaths=/run/montara-h43-relay
TasksMax=8
MemoryMax=64M
CPUQuota=25%
UNIT_H43
install -o root -g root -m 0644 "$T/montara-h43-relay.service" "/etc/systemd/system/montara-h43-relay.service"
cat >"$T/closed.conf" <<'NGINX_H43'
# Plantilla de revisión: no contiene destino real ni inicia servicios.
load_module /opt/montara-wan/nginx/modules/ngx_stream_module.so;
daemon off;
master_process off;
worker_processes 1;
pid /run/montara-h43-relay/relay.pid;
error_log stderr crit;
events { worker_connections 64; }
stream {
    log_format unused '$status';
    access_log off;
    limit_conn_zone $server_port zone=pilot_global:64k;
    server {
        listen 127.0.0.1:28444 backlog=16;
        limit_conn pilot_global 8;
        proxy_pass 127.0.0.1:28443;
        proxy_connect_timeout 1s;
        proxy_timeout 12s;
        proxy_next_upstream off;
        proxy_half_close off;
        proxy_buffer_size 16k;
    }
}
NGINX_H43
install -o root -g "$RELAY" -m 0440 "$T/closed.conf" "$C/relay/closed.conf"
logged systemd-analyze verify /etc/systemd/system/montara-h43-core.service /etc/systemd/system/montara-h43-ingress.service /etc/systemd/system/montara-h43-relay.service
sha256sum /etc/systemd/system/montara-h43-{core,ingress,relay}.service "$C/relay/closed.conf" >"$C/pins/unit-files.sha256"
chmod 0600 "$C/pins/unit-files.sha256"
logged systemctl daemon-reload
for u in montara-h43-core montara-h43-ingress montara-h43-relay montara-wan-core montara-wan-ingress montara-wan-relay; do
    test "$(systemctl show "$u.service" -p UnitFileState --value)" = static
    test "$(systemctl show "$u.service" -p ActiveState --value)" = inactive
    test "$(systemctl show "$u.service" -p MainPID --value)" = 0
    test -z "$(systemctl show "$u.service" -p DropInPaths --value)"
done
test ! -e /run/montara-h43-authorized && test ! -e /run/montara-h43-mtls-authorized
test ! -e /run/montara-wan-authorized && test ! -e /run/montara-wan-mtls-authorized
python3 -I -B - "$C" <<'PY'
import json,sys,subprocess
from pathlib import Path
c=Path(sys.argv[1]);assert json.loads((c/"core/pilot.json").read_text())["close_at"]==0
ports={"28080","28443","28444","28445"}
assert not any(x.split()[3].rsplit(":",1)[-1] in ports for x in subprocess.check_output(["ss","-H","-ltn"],text=True).splitlines() if len(x.split())>=5)
PY
ufw status verbose >"$T/ufw.after";cmp -s "$T/ufw.before" "$T/ufw.after"
ufw show added >"$T/ufw-added.after";cmp -s "$T/ufw-added.before" "$T/ufw-added.after"
nft -s -j -n list ruleset >"$T/nft.after";cmp -s "$T/nft.before" "$T/nft.after"
test "$(realpath /opt/montara-pilot/current)" = /opt/montara-pilot/releases/66dd2e627d47
for u in montara-pilot-acl montara-pilot-http montara-pilot-ingress; do systemctl is-active --quiet "$u.service";done
# Only public trust anchors are exported. No private identity, state or secrets.
export_agent "$C/core/client-ca.pem" "$W/h43-client-ca-public-01.pem"
export_agent "$C/core/server-ca.pem" "$W/h43-server-ca-public-01.pem"
rm -- "$T/client-secret" "$T/private-input.json"
mark H43_PRIVATE_INSTALL=PASS
mark H43_SERVICES_CLOSED_SCHEMA12_INITIAL_BACKUP=PASS
mark H2_H3_UNCHANGED_WAN=0
