#!/bin/bash
# BRAIN #71 — attended HTTPS only; no external Companion access.
set +x
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset BASH_ENV ENV PYTHONPATH PYTHONHOME LD_PRELOAD LD_LIBRARY_PATH
test "$(id -u)" = 0 && test "$#" = 0
test -t 1 || test -c /dev/tty
C=/etc/montara-wan
D=/var/lib/montara-wan
B=/opt/montara-wan
W=/srv/montara-core/workspaces/efrain
CORE=montara-wan-core.service
ING=montara-wan-ingress.service
RELAY=montara-wan-relay.service
MARK=/run/montara-wan-authorized
DROP=/run/systemd/system/montara-wan-relay.service.d
CUT=montara-wan-web-cutoff-01
TABLE=montara_wan_h310b
RESULT="$W/h310b-web-result-01.txt"
READY="$W/h310b-web-ready-01.txt"
CUTRESULT="$W/h310b-web-cutoff-01.txt"
T=$(mktemp -d /root/montara-h310b-web.XXXXXXXX)
REPORT="$T/report.txt"; LOG="$T/private.log"
phase=GUARDS
armed=0
timer=0
drop=0
ready=0
mark(){ printf '%s\n' "$*" | tee -a "$REPORT"; }
logged(){ "$@" >>"$LOG" 2>&1; }
export_agent(){ runuser -u sentinelx -- /bin/bash -c 'umask 077; set -o noclobber; cat > "$1"' _ "$2" < "$1"; }
closed_unit(){ test "$(systemctl show "$1" -p MainPID --value)" = 0 && test "$(systemctl show "$1" -p ActiveState --value)" = inactive; }
# One operator, no retry over an old result. A timer surviving the terminal is independent.
exec 9>/run/lock/montara-wan-web.lock
flock -n 9
finish(){
    local rc=$? clean=1 failure_phase=$phase
    trap - EXIT INT TERM HUP
    set +e
    if (( armed )); then
        /bin/bash "$T/close.sh" manual >>"$LOG" 2>&1 || clean=0
        # Cancel timer only when closure is confirmed. Leave it armed on failure.
        if (( clean && timer )); then
            systemctl stop "$CUT.timer" >>"$LOG" 2>&1 || clean=0
        fi
        if (( clean && drop )); then
            if cmp -s "$DROP/90-web-only.conf" "$T/relay-dropin"; then
                rm -- "$DROP/90-web-only.conf" && rmdir "$DROP" && systemctl daemon-reload >>"$LOG" 2>&1 || clean=0
            else clean=0
            fi
        fi
        if (( clean )); then
            mark "H3_WINDOW_CLOSED_SERVICES_0_PROFILE_0=PASS"
            mark "CUTOFF_TIMER_AND_RELAY_INTERLOCK_RETIRED=PASS"
        else
            mark "H3_CLOSURE=REVIEW_KEEP_EDGE_DISABLED"
            rc=1
        fi
    elif (( drop )); then
        # No starts possible yet; only remove our own transient condition.
        if cmp -s "$DROP/90-web-only.conf" "$T/relay-dropin"; then
            rm -- "$DROP/90-web-only.conf" && rmdir "$DROP" && systemctl daemon-reload >>"$LOG" 2>&1 || rc=1
        else rc=1
        fi
    fi
    if (( armed )); then
        if test "$(realpath /opt/montara-pilot/current)" = /opt/montara-pilot/releases/66dd2e627d47 \
            && systemctl is-active --quiet montara-pilot-acl.service \
            && systemctl is-active --quiet montara-pilot-http.service \
            && systemctl is-active --quiet montara-pilot-ingress.service \
            && ufw status verbose >"$T/ufw.after" \
            && cmp -s "$T/ufw.before" "$T/ufw.after" \
            && nft -s -j -n list ruleset >"$T/nft.after" \
            && python3 -I -B - "$T/nft.before" "$T/nft.after" >>"$LOG" 2>&1 <<'PY'
import json,sys
def norm(p):
    return [x for x in json.load(open(p))["nftables"] if "metainfo" not in x]
assert norm(sys.argv[1])==norm(sys.argv[2])
PY
        then mark "H2_SLOT_SERVICES_UFW_NFT_UNCHANGED=PASS"
        else mark "H2_OR_FIREWALL_POSTCHECK=REVIEW"; rc=1; failure_phase=POST_CLOSE
        fi
    fi
    if (( rc==0 && ready && clean )); then
        mark "H310B_WEB_HOST=PASS"
    else
        mark "H310B_WEB_HOST=STOP phase=$failure_phase rc=$rc"
        rc=1
    fi
    mark "HUMAN_OAUTH_AND_EDGE_CLOSURE=SEPARATE_EVIDENCE COMPANION_WAN=0 AV=0"
    if ! export_agent "$REPORT" "$RESULT"; then
        mark "RESULT_EXPORT=FAIL_SEND_TERMINAL_MARKERS";rc=1
    fi
    exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
mark "H310B_WEB_BEGIN"
# Only guards that can have changed since configuration PASS; no reinstalls/re-enrolment.
for p in "$MARK" /run/montara-wan-mtls-authorized "$DROP" "$READY" "$RESULT" "$CUTRESULT"; do
    test ! -e "$p" && test ! -L "$p"
done
test "$(systemctl show "$CUT.timer" -p LoadState --value)" = not-found
test "$(systemctl show "$CUT.service" -p LoadState --value)" = not-found
test "$(realpath /opt/montara-pilot/current)" = /opt/montara-pilot/releases/66dd2e627d47
for u in montara-pilot-acl montara-pilot-http montara-pilot-ingress; do systemctl is-active --quiet "$u.service"; done
for u in "$CORE" "$ING" "$RELAY"; do
    closed_unit "$u"
    test "$(systemctl show "$u" -p LoadState --value)" = loaded
    test "$(systemctl show "$u" -p UnitFileState --value)" = static
    test "$(systemctl show "$u" -p FragmentPath --value)" = "/etc/systemd/system/$u"
    test -z "$(systemctl show "$u" -p DropInPaths --value)"
done
test "$(timedatectl show -p NTPSynchronized --value)" = yes
ufw status verbose >"$T/ufw.before"
grep -qx 'Status: active' "$T/ufw.before"
grep -q 'Default: deny (incoming), allow (outgoing)' "$T/ufw.before"
nft -s -j -n list ruleset >"$T/nft.before"
nft -j -n list table inet "$TABLE" >"$T/guard.json"
CU=$(id -u montara-wan-core); IU=$(id -u montara-wan-ingress); RU=$(id -u montara-wan-relay)
test "$CU" != 0 && test "$IU" != 0 && test "$RU" != 0 && test "$CU" != "$IU" && test "$CU" != "$RU" && test "$IU" != "$RU"
python3 -I -B - "$T/guard.json" "$IU" "$RU" >>"$LOG" 2>&1 <<'PY'
import json,sys,subprocess
a=json.load(open(sys.argv[1]))["nftables"];iu,ru=map(int,sys.argv[2:])
assert len([x for x in a if "table" in x])==1
chains=[x["chain"] for x in a if "chain" in x]
assert {(c["name"],c["hook"],c["prio"],c["policy"]) for c in chains}=={("local_input","input",-10,"accept"),("local_output","output",-10,"accept")}
assert all(set(x)=={"metainfo"} or set(x)=={"table"} or set(x)=={"chain"} or set(x)=={"rule"} for x in a)
rules=[x["rule"] for x in a if "rule" in x];i=[r for r in rules if r["chain"]=="local_input"];o=[r for r in rules if r["chain"]=="local_output"]
assert len(rules)==9 and len(i)==2 and len(o)==7
def m(left,right,op="=="):return {"left":left,"right":right,"op":op}
def meta(k):return {"meta":{"key":k}}
def payload(p,k):return {"payload":{"protocol":p,"field":k}}
def ct(k):return {"ct":{"key":k}}
def normal(v):
    if isinstance(v,dict) and set(v)=={"set"}:return {"set":sorted(v["set"],key=str)}
    return v
def check(r,expected,verdict):
    es=r["expr"];assert verdict in es[-1]
    assert all(len(e)==1 and next(iter(e)) in ("match","counter",verdict) for e in es)
    got=[]
    for e in es:
        if "match" not in e:continue
        v=e["match"].copy();v["right"]=normal(v["right"])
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
# Exact two deny rules for all non-loopback sources, IPv4/IPv6, no accept path.
check(i[0],[m(meta("iifname"),"lo","!="),m(payload("tcp","dport"),{"set":[28080,28443,28444]})],"drop")
check(i[1],[m(meta("iifname"),"lo","!="),m(payload("tcp","dport"),28445)],"drop")
for r,p,u in zip(o[:3],(28080,28443,28444),(iu,ru,0)):
    check(r,[m(meta("oifname"),"lo"),m(payload("tcp","dport"),p),m(meta("skuid"),{"set":[0,u]} if u else 0,"!=")],"reject")
check(o[3],[m(meta("skuid"),ru),m(meta("oifname"),"lo"),m(payload("ip","daddr"),"127.0.0.1"),m(payload("tcp","dport"),28443),m(ct("state"),{"set":["new","established"]}),m(ct("direction"),"original")],"accept")
check(o[4],[m(meta("skuid"),ru),m(meta("oifname"),"lo"),m(payload("ip","saddr"),"127.0.0.1"),m(payload("ip","daddr"),"127.0.0.1"),m(payload("tcp","sport"),28444),m(ct("state"),"established"),m(ct("direction"),"reply")],"accept")
check(o[5],[m(meta("skuid"),ru)],"reject")
check(o[6],[m(meta("oifname"),"lo"),m(payload("tcp","dport"),28445),m(meta("skuid"),0,"!=")],"reject")
def listeners():
    out=subprocess.check_output(["ss","-H","-ltn"],text=True)
    return [line.split()[3] for line in out.splitlines() if len(line.split())>=5]
assert not any(x.rsplit(":",1)[-1] in {"28080","28443","28444","28445"} for x in listeners())
PY
# Confirm actual unit commands, identities and known time bounds, not only file names.
for u in "$CORE" "$ING" "$RELAY"; do
    test "$(systemctl show "$u" -p Restart --value)" = no
    case "$(systemctl show "$u" -p RuntimeMaxUSec --value)" in "1h 30min"|"90min") ;; *) exit 1 ;; esac
    test "$(systemctl show "$u" -p NeedDaemonReload --value)" = no
    test "$(systemctl show "$u" -p NoNewPrivileges --value)" = yes
done
test "$(systemctl show "$CORE" -p User --value)" = montara-wan-core
test "$(systemctl show "$ING" -p User --value)" = montara-wan-ingress
test "$(systemctl show "$RELAY" -p User --value)" = montara-wan-relay
grep -Fxq 'ConditionPathExists=/run/montara-wan-authorized' "/etc/systemd/system/$CORE"
grep -Fxq 'ConditionPathExists=/run/montara-wan-authorized' "/etc/systemd/system/$ING"
grep -Fxq 'ConditionPathExists=/run/montara-wan-authorized' "/etc/systemd/system/$RELAY"
grep -Fxq 'ExecStart=/opt/montara-wan/releases/fb3300667e01f54742ccc1f0d41cbcfa9fbc1ec4/venv/bin/python -I -B /opt/montara-wan/releases/fb3300667e01f54742ccc1f0d41cbcfa9fbc1ec4/experiments/remote_h39_pilot/core_start.py --config /etc/montara-wan/core/core.toml --profile /etc/montara-wan/core/pilot.json serve' "/etc/systemd/system/$CORE"
grep -Fxq 'ExecStart=/opt/montara-wan/ingress/cloudflared tunnel --no-autoupdate --protocol quic --metrics 127.0.0.1:28445 --loglevel error run --token-file /etc/montara-wan/ingress/token' "/etc/systemd/system/$ING"
# Only public anchors, independent root pins and current inode. No secret export or reinit.
python3 -I -B - "$C" "$D" "$T" "$CU" >>"$LOG" 2>&1 <<'PY'
import json,os,stat,sys,hashlib,ssl,tomllib
from pathlib import Path
c,d,t=map(Path,sys.argv[1:4]);uid=int(sys.argv[4])
def read(p,owner):
    assert p.resolve()==p
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno());assert stat.S_ISREG(s.st_mode) and s.st_uid==owner and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=65536
        raw=f.read(65537);assert len(raw)==s.st_size;return raw
pins=c/"pins";s=pins.lstat()
assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700 and pins.resolve()==pins
a=json.loads(read(pins/"authority-ca.json",0));b=json.loads(read(pins/"authority-db.json",0));cf=json.loads(read(pins/"cloudflare.json",0))
p=json.loads(read(c/"core/pilot.json",uid));cfg=tomllib.loads(read(c/"core/core.toml",uid).decode("utf-8"))
def der(f):return hashlib.sha256(ssl.PEM_cert_to_DER_cert(read(f,uid).decode("ascii"))).hexdigest()
assert a=={k:b[k] for k in ("client_ca_sha256","server_ca_sha256","server_leaf_sha256")}
assert a["client_ca_sha256"]=="3ce96bc147b379c7189adcd6c1f32507d190530e0bcd2e3b68b2cd5440b3c14a" and a["server_ca_sha256"]=="42787d0a2d4cae0482bc06115e43a3406b53889418ddffae6fdb9a385ed6cee4"
for k,n in (("client_ca_sha256","client-ca.pem"),("server_ca_sha256","server-ca.pem"),("server_leaf_sha256","server-leaf.pem")):assert a[k]==der(c/"core"/n)
assert p["close_at"]==0 and p["ca_sha256"]==a["client_ca_sha256"] and p["environment"]==b["environment"]=="montara-wan-h310b"
assert p["service_name"]==b["service_name"]=="montara-wan-pilot.invalid" and p["service_port"]==b["service_port"]==28444 and p["remote_port"]==b["remote_port"]==28443
assert p["authority_dir"]==str(d/"authority") and p["client_ca"]==str(c/"core/client-ca.pem") and p["server_cert"]==str(c/"core/server-leaf.pem") and p["server_key"]==str(c/"core/server-leaf.key")
assert len(p["allowed_subjects"])==2 and len(set(p["allowed_subjects"]))==2
db=d/"db/core.sqlite";s=db.lstat();assert db.resolve()==db and stat.S_ISREG(s.st_mode) and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1
assert p["db_identity"]==b["db_identity"]==[s.st_dev,s.st_ino]
assert set(cfg)=={"http","storage","oidc"} and cfg["http"]=={"port":28080}
assert cfg["storage"]=={"sqlite_path":str(db),"media_root":str(d/"media"),"workspace_root":str(d/"work"),"artifact_root":str(d/"artifacts")}
o=cfg["oidc"];assert o["issuer"]=="https://accounts.google.com" and o["client_secret_file"]==str(c/"core/client-secret")
origin_hash=hashlib.sha256(o["public_origin"].encode("ascii")).hexdigest()
assert origin_hash==cf["origin_sha256"]=="c4aaf141b44828aa17fd431f5b2472129787ce92b70b8be4bce49bbbffa5a612"
assert cf["tunnel_sha256"]=="ff75ac4fc0aadc7e988754a641e3a9e6b58365f79abb578bc766d9054fed824a" and cf["access_aud_sha256"]=="60339132646e65cb7d7c02e7cd85c89764df382f6779a3c5de762b69021b72e9"
# Preserve exact closed profile only in root-private transient custody. No OAuth secrets.
(t/"profile.closed").write_text(json.dumps(p,sort_keys=True)+"\n")
PY
for p in client-ca.pem server-ca.pem; do logged openssl x509 -in "$C/core/$p" -noout -checkend 90000; done
logged openssl x509 -in "$C/core/server-leaf.pem" -noout -checkend 3900
mark "H3_IDENTITY_VALIDITY_GUARD_AND_UNITS=PASS"
mark "COMPANION_EXTERNAL_DENY=PASS"
phase=ARM_WEB_ONLY
# Temporary relay-specific condition; the common marker alone cannot start it.
cat >"$T/relay-dropin" <<'UNIT'
[Unit]
ConditionPathExists=/run/montara-wan-mtls-authorized
UNIT
mkdir -m 0755 "$DROP"
drop=1
install -m 0644 "$T/relay-dropin" "$DROP/90-web-only.conf"
logged systemctl daemon-reload
test "$(systemctl show "$RELAY" -p DropInPaths --value)" = "$DROP/90-web-only.conf"
# Profile writer: only close_at can change, compare all other keys to root-pinned snapshot.
cat >"$T/window.py" <<'PY'
import os,sys,json,stat
from pathlib import Path
p=Path("/etc/montara-wan/core/pilot.json");base=json.loads(Path(sys.argv[1]).read_text())
fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
with os.fdopen(fd,"rb") as f:
    s=os.fstat(f.fileno());assert stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1
    current=json.load(f)
assert dict(current,close_at=0)==base
target=int(sys.argv[2]);assert target==0 or current["close_at"]==0
q=p.with_name(".web-window-01")
fd=os.open(q,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f:
    os.fchown(f.fileno(),s.st_uid,s.st_gid);f.write((json.dumps(dict(base,close_at=target),sort_keys=True)+"\n").encode("ascii"));f.flush();os.fsync(f.fileno())
os.replace(q,p)
fd=os.open(p.parent,os.O_DIRECTORY);os.fsync(fd);os.close(fd)
PY
# One-shot cutoff independent of SSH. It can only close the two H3 web services,
# remove this window's marker and expire the existing profile. No privilege delegation.
cat >"$T/close.sh" <<'CLOSE'
#!/bin/bash
set +x
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
T=$(dirname -- "$(realpath "$0")")
exec 8>"$T/close.lock"
flock -w 40 8
mode=$1
[[ "$mode" = manual || "$mode" = auto ]]
rc=0
M=/run/montara-wan-authorized
if test -e "$M" || test -L "$M"; then
    if test ! -L "$M" && cmp -s "$M" "$T/marker"; then rm -- "$M" || rc=1
    else rc=1
    fi
fi
# Always stop the named H3 services even if the terminal died after removing the marker.
timeout 25s systemctl stop montara-wan-ingress.service || rc=1
timeout 25s systemctl stop montara-wan-core.service || rc=1
for u in montara-wan-ingress.service montara-wan-core.service montara-wan-relay.service; do
    test "$(systemctl show "$u" -p MainPID --value)" = 0 || rc=1
    test "$(systemctl show "$u" -p ActiveState --value)" = inactive || rc=1
done
test ! -e "$M" && test ! -L "$M" || rc=1
python3 -I -B "$T/window.py" "$T/profile.closed" 0 || rc=1
python3 -I -B - <<'PY' || rc=1
import subprocess
s=subprocess.check_output(["ss","-H","-ltn"],text=True)
assert not any(x.split()[3].rsplit(":",1)[-1] in {"28080","28443","28444","28445"} for x in s.splitlines() if len(x.split())>=5)
PY
if [[ "$mode" = auto ]]; then
    printf 'H310B_WEB_CUTOFF=%s\n' "$([[ "$rc" = 0 ]] && echo PASS || echo REVIEW)" >"$T/cutoff.report"
    runuser -u sentinelx -- /bin/bash -c 'umask 077; set -o noclobber; cat > "$1"' _ /srv/montara-core/workspaces/efrain/h310b-web-cutoff-01.txt < "$T/cutoff.report" || rc=1
fi
exit "$rc"
CLOSE
chmod 0700 "$T/close.sh"
bash -n "$T/close.sh"
# Arm independent cutoff BEFORE activating marker; 55min plus short stop margin.
# The installed Core additionally enforces an absolute 60min deadline; both units retain 90min hard caps.
printf '%s\n' "h310b-web-01-$(basename "$T")" >"$T/marker"
deadline=$(( $(date +%s) + 3600 ))
armed=1
logged systemd-run --unit="$CUT" --on-active=55min --timer-property=AccuracySec=1s /bin/bash "$T/close.sh" auto
timer=1
systemctl is-active --quiet "$CUT.timer"
logged python3 -I -B "$T/window.py" "$T/profile.closed" "$deadline"
( set -o noclobber; cat "$T/marker" >"$MARK" )
test ! -e /run/montara-wan-mtls-authorized && test ! -L /run/montara-wan-mtls-authorized
mark "WEB_ONLY_WINDOW_ARMED=PASS max_minutes=60 cutoff_minutes=55"
phase=CORE_LOCAL_READY
logged timeout 30s systemctl start "$CORE"
# No HTTP requests to public origin: direct local health, both loopback binds, correct PID/UID.
python3 -I -B - "$CORE" "$CU" >>"$LOG" 2>&1 <<'PY'
import sys,time,subprocess,http.client,json
from pathlib import Path
u,uid=sys.argv[1:]
def run(*a):return subprocess.check_output(a,text=True).strip()
end=time.monotonic()+15
while time.monotonic()<end:
    p=int(run("systemctl","show",u,"-p","MainPID","--value"))
    s=run("ss","-H","-ltn")
    local=[x.split()[3] for x in s.splitlines() if len(x.split())>=5]
    if p>0 and all("127.0.0.1:"+n in local for n in ("28080","28443")):break
    time.sleep(.2)
else:raise RuntimeError("local listeners not ready")
assert sorted(x for x in local if x.rsplit(":",1)[-1] in {"28080","28443","28444","28445"})==["127.0.0.1:28080","127.0.0.1:28443"]
s={k:v.split() for k,v in (x.split(":",1) for x in Path(f"/proc/{p}/status").read_text().splitlines() if ":" in x)}
assert s["Uid"]==[uid]*4 and s["NoNewPrivs"]==["1"] and all(int(s[k][0],16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
h=http.client.HTTPConnection("127.0.0.1",28080,timeout=3);h.request("GET","/health");r=h.getresponse()
assert r.status==200 and json.loads(r.read(1024))=={"status":"ok"};h.close()
PY
# Verify existing local browser guard under real ingress identity and unprivileged negative.
logged runuser -u montara-wan-ingress -- /usr/bin/curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:28080/health
if runuser -u nobody -- /usr/bin/curl --noproxy '*' -sS --max-time 2 http://127.0.0.1:28080/health >>"$LOG" 2>&1; then exit 1; fi
closed_unit "$RELAY"
mark "CORE_REAL_READY_LOOPBACK_AND_INGRESS_ACL=PASS"
phase=TUNNEL_READY
cmp -s "$T/marker" "$MARK"
test "$(date +%s)" -lt "$((deadline-300))"
logged timeout 30s systemctl start "$ING"
# /ready is Cloudflare's documented at-least-one-connection readiness endpoint.
python3 -I -B - "$ING" "$IU" >>"$LOG" 2>&1 <<'PY'
import sys,time,subprocess,http.client
from pathlib import Path
u,uid=sys.argv[1:]
def run(*a):return subprocess.check_output(a,text=True).strip()
end=time.monotonic()+60
while time.monotonic()<end:
    p=int(run("systemctl","show",u,"-p","MainPID","--value"))
    if p<=0:raise RuntimeError("ingress exited")
    try:
        h=http.client.HTTPConnection("127.0.0.1",28445,timeout=2);h.request("GET","/ready");r=h.getresponse();ok=r.status==200;r.read(4096);h.close()
        if ok:break
    except OSError:pass
    time.sleep(1)
else:raise RuntimeError("tunnel readiness timeout")
s={k:v.split() for k,v in (x.split(":",1) for x in Path(f"/proc/{p}/status").read_text().splitlines() if ":" in x)}
assert s["Uid"]==[uid]*4 and s["NoNewPrivs"]==["1"] and all(int(s[k][0],16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
local=[x.split()[3] for x in run("ss","-H","-ltn").splitlines() if len(x.split())>=5]
assert sorted(x for x in local if x.rsplit(":",1)[-1] in {"28080","28443","28444","28445"})==["127.0.0.1:28080","127.0.0.1:28443","127.0.0.1:28445"]
PY
closed_unit "$RELAY"
mark "CLOUDFLARED_LOCAL_READY_CONNECTION=PASS"
mark "RELAY_INACTIVE_MTLS_EXTERNAL_CLOSED=PASS"
mark "H310B_WEB_READY=PASS"
export_agent "$REPORT" "$READY"
ready=1
phase=ATTENDED_WEB
printf '\n%s\n%s\n%s\n' 'Comunica H310B_WEB_READY=PASS a Alfred. NO login Google hasta su GO de Access/telemetria.' 'Cuando Alfred confirme el cierre del edge (o si hay error), pulsa Enter AQUI para cerrar Core y el tunel.' 'Si se pierde la sesion, el corte automatico cierra el origen. No reiniciar ni reabrir.' >/dev/tty
# Wait in this single operator session, not a remote-agent background task.
# 50 minutes maximum from the start, then normal closure; independent cutoff at 55.
remaining=$(( deadline - 600 - $(date +%s) ))
if (( remaining > 0 )); then
    IFS= read -r -t "$remaining" ignored </dev/tty || true
fi
# EXIT trap closes regardless of input/timeout/error; human OAuth is separate evidence.
