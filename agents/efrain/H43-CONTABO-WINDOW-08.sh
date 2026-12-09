#!/bin/bash
# BRAIN #94: ordinary format6 WAN window 08, accepted R2 existing after-07 baseline.
# Existing H3 frontier, H43 protected isolated state; one attended synthetic session.
set +x
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset BASH_ENV ENV PYTHONPATH PYTHONHOME LD_PRELOAD LD_LIBRARY_PATH
test "$(id -u)" = 0
test "$#" = 1
test "$1" = FER_JM_H43_WAN08_EXISTING_APPROVED
test -c /dev/tty
C=/etc/montara-h43
D=/var/lib/montara-h43
B=/opt/montara-h43
W=/srv/montara-core/workspaces/efrain
CORE=montara-h43-core.service
ING=montara-h43-ingress.service
RELAY=montara-h43-relay.service
MARK=/run/montara-h43-authorized
MARK2=/run/montara-h43-mtls-authorized
DROP=/run/systemd/system/montara-h43-relay.service.d
WANCONF=$C/relay/h43-window-08.conf
CUT=montara-h43-cutoff-08
TABLE=montara_wan_h310b
RESULT="$W/h43-contabo-result-08.txt"
READY="$W/h43-contabo-ready-08.txt"
CUTRESULT="$W/h43-contabo-cutoff-08.txt"
T=$(mktemp -d /root/montara-h43-window.XXXXXXXX)
REPORT="$T/report.txt"; LOG="$T/private.log"
phase=GUARDS
armed=0
timer=0
ready=0
attended_int=0
mark(){ printf '%s\n' "$*" | tee -a "$REPORT"; }
logged(){ "$@" >>"$LOG" 2>&1; }
export_agent(){ runuser -u sentinelx -- /bin/bash -c 'umask 077; set -o noclobber; cat > "$1"' _ "$2" < "$1"; }
closed_unit(){ test "$(systemctl show "$1" -p MainPID --value)" = 0 && test "$(systemctl show "$1" -p ActiveState --value)" = inactive; }
# Same lock as web window. Never activate concurrently.
exec 9>/run/lock/montara-wan-web.lock
flock -n 9
finish(){
    local rc=$? clean=1 failure_phase=$phase
    trap - EXIT INT TERM HUP ERR
    set +e
    # Release the bounded opening lock before running independent close helper.
    if (( armed )); then
        flock -u 8 >/dev/null 2>&1 || true
        /bin/bash "$T/close.sh" manual >>"$LOG" 2>&1 || clean=0
        if (( clean && timer )); then
            systemctl stop "$CUT.timer" >>"$LOG" 2>&1 || clean=0
            if systemctl is-active --quiet "$CUT.timer"; then clean=0;fi
        fi
        if (( clean )); then
            mark "WAN_ADMISSION_CLOSED_AND_OWN_UFW_NFT_RETIRED=PASS"
            mark "H43_WINDOW_CLOSED_SERVICES_0_PROFILE_0=PASS"
            mark "H2_SLOT_SERVICES_UFW_NFT_UNCHANGED=PASS"
            if test -f "$T/backup-after.ok"; then
                mark "POST_WINDOW_DB_CA_BACKUP=PASS"
                if test "$(cat "$T/history-after.status" 2>/dev/null)" = PASS; then mark "H43_HISTORICAL_ROWS_PRESERVED=PASS"; else mark "H43_HISTORICAL_ROWS=REVIEW_PRESERVE_STATE";rc=1;fi
                case "$(cat "$T/continuity-after.status" 2>/dev/null)" in
                    NO_NEW_EXPORT) mark "H43_EXISTING_CONTINUITY=PASS NO_NEW_EXPORT NO_ACTIVE_WORK LINK_PRESERVED";;
                    EXPORT_COMMITTED_STRUCTURAL) mark "H43_EXISTING_CONTINUITY=PASS EXPORT_COMMITTED_STRUCTURAL NO_ACTIVE_WORK LINK_PRESERVED";;
                    *) mark "DB_RECONCILIATION=REVIEW_PRESERVE_STATE";rc=1;;
                esac
            else mark "POST_WINDOW_BACKUP=REVIEW_PRESERVE_STATE";rc=1;fi
        else
            mark "WAN_CLOSURE=REVIEW_KEEP_EDGE_DISABLED_NO_REOPEN"
            rc=1
        fi
    fi
    if (( rc==0 && ready && clean && attended_int )); then
        mark "H43_WAN_HOST=PASS ATTENDED_INT=1"
    else
        mark "H43_WAN_HOST=STOP phase=$failure_phase rc=$rc"
        # Export only source basenames and line numbers from private traceback; never content/values.
        python3 -I -B - "$LOG" <<'PYTRACE' | tee -a "$REPORT"
import sys,re
from pathlib import Path
p=Path(sys.argv[1])
s=p.read_text(errors="replace") if p.is_file() else ""
hits=re.findall(r'(?m)^  File "(?:[^"\n]*/)?(net\.py|window\.py|backup\.py|<stdin>|<guard-08-exact>)", line ([0-9]{1,5}), in [A-Za-z_<>]+$',s)
print("PRIVATE_TRACE_LOCATIONS="+(",".join(k+":"+n for k,n in hits[-8:]) if hits else "UNAVAILABLE"))
PYTRACE
        rc=1
    fi
    mark "AV_HUMAN_RECEIPT_EDGE_AND_DEVICE_RECONCILIATION=SEPARATE_EVIDENCE"
    if ! export_agent "$REPORT" "$RESULT"; then mark "RESULT_EXPORT=FAIL_SEND_TERMINAL_MARKERS";rc=1;fi
    exit "$rc"
}
trap finish EXIT
trap 'mark "ERROR_LOCATION phase=$phase shell_line=$LINENO rc=$?"' ERR
trap 'if [[ "$phase" = ATTENDED_WAN ]] && (( ready )); then attended_int=1; exit 0; else exit 130; fi' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
mark "H43_WAN_BEGIN attempt=08 ordinary_format6=1 existing=1"
# Only guards that can have changed since configuration PASS; no reinstalls/re-enrolment.
mark "GUARD_STEP=COLLISIONS"
for p in "$MARK" "$MARK2" "$DROP" "$WANCONF" "$READY" "$RESULT" "$CUTRESULT"; do
    test ! -e "$p"; test ! -L "$p"
done
test "$(systemctl show "$CUT.timer" -p LoadState --value)" = not-found
test "$(systemctl show "$CUT.service" -p LoadState --value)" = not-found
# Preserve accepted control02 and stopped01; historical reports are not collisions.
for p in /run/montara-wan-authorized /run/montara-wan-mtls-authorized /run/systemd/system/montara-wan-relay.service.d /etc/montara-wan/relay/wan73-window-01.conf /etc/montara-wan/relay/wan73-window-02.conf /etc/montara-wan/relay/wan77-window-01.conf /etc/montara-wan/relay/wan77-window-02.conf "$W/h43-contabo-web-ready-08.txt" /var/lib/montara-h43-backups/before-08 /var/lib/montara-h43-backups/after-08; do test ! -e "$p";test ! -L "$p";done
for u in montara-wan73-cutoff-01.timer montara-wan73-cutoff-01.service montara-wan73-cutoff-02.timer montara-wan73-cutoff-02.service montara-wan77-cutoff-01.timer montara-wan77-cutoff-01.service montara-wan77-cutoff-02.timer montara-wan77-cutoff-02.service; do test "$(systemctl show "$u" -p LoadState --value)" = not-found;done
for u in montara-wan-web-cutoff-01.timer montara-wan-web-cutoff-01.service; do test "$(systemctl show "$u" -p LoadState --value)" = not-found; done
# Closed 07 report proves withdrawal/backup/history; delta07 and focal R2 separately accepted.
# Preserve original report; never treat STOP 07 as qualified preview or export.
for u in montara-h43-cutoff-01.timer montara-h43-cutoff-01.service montara-h43-cutoff-02.timer montara-h43-cutoff-02.service montara-h43-cutoff-03.timer montara-h43-cutoff-03.service montara-h43-cutoff-04.timer montara-h43-cutoff-04.service montara-h43-cutoff-05.timer montara-h43-cutoff-05.service montara-h43-cutoff-06.timer montara-h43-cutoff-06.service montara-h43-cutoff-07.timer montara-h43-cutoff-07.service; do
    test "$(systemctl show "$u" -p LoadState --value)" = not-found
done
for p in "$C/relay/h43-window-01.conf" "$C/relay/h43-window-02.conf" "$C/relay/h43-window-03.conf" "$C/relay/h43-window-04.conf" "$C/relay/h43-window-05.conf" "$C/relay/h43-window-06.conf" "$C/relay/h43-window-07.conf" "$C/core/.h43-window-04" "$C/core/.h43-window-05" "$C/core/.h43-window-06" "$C/core/.h43-window-07" "$C/core/.h43-window-08"; do test ! -e "$p";test ! -L "$p";done
python3 -I -B - "$T" >>"$LOG" 2>&1 <<'PYPRIOR'
import os,stat,sys,hashlib
from pathlib import Path
def read_root(p):
    assert p.resolve()==p
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=8192
        data=f.read(8193);assert len(data)==s.st_size
        return data
hits=[]
for p in Path("/root").glob("montara-h43-window.*"):
    if p==Path(sys.argv[1]):continue
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or stat.S_IMODE(s.st_mode)!=0o700:continue
    q=p/"report.txt"
    if not q.is_file() or q.is_symlink():continue
    raw=read_root(q)
    if len(raw)==1929 and hashlib.sha256(raw).hexdigest()=="eaad986b7d2db08aae6d96c7d69fff60cc9cb6c393ab37703b7052fff92926cc":hits.append(p)
assert len(hits)==1,"prior closed attempt07 report not unique"
assert read_root(hits[0]/"backup-after.ok")==b"PASS\n" and read_root(hits[0]/"history-after.status")==b"PASS\n"
# REVIEW was exactly the appended R2 now validated and explicitly accepted by FER.
assert read_root(hits[0]/"continuity-after.status")==b"REVIEW\n"
PYPRIOR
mark "H43_PRIOR_CLOSED_REPORT_EXACT=PASS"
mark "GUARD_STEP=H2_SERVICES"
test "$(realpath /opt/montara-pilot/current)" = /opt/montara-pilot/releases/66dd2e627d47
for u in montara-pilot-acl montara-pilot-http montara-pilot-ingress; do systemctl is-active --quiet "$u.service"; done
mark "GUARD_STEP=H43_AND_H3_UNIT_STATE"
for u in "$CORE" "$ING" "$RELAY" montara-wan-core.service montara-wan-ingress.service montara-wan-relay.service; do
    mark "GUARD_UNIT=$u"
    closed_unit "$u"
    test "$(systemctl show "$u" -p LoadState --value)" = loaded
    test "$(systemctl show "$u" -p UnitFileState --value)" = static
    test "$(systemctl show "$u" -p FragmentPath --value)" = "/etc/systemd/system/$u"
    test -z "$(systemctl show "$u" -p DropInPaths --value)"
done
mark "GUARD_STEP=CLOCK_UFW_NFT"
test "$(timedatectl show -p NTPSynchronized --value)" = yes
ufw status verbose >"$T/ufw.before"
grep -qx 'Status: active' "$T/ufw.before"
grep -q 'Default: deny (incoming), allow (outgoing)' "$T/ufw.before"
nft -s -j -n list ruleset >"$T/nft.before"
nft -j -n list table inet "$TABLE" >"$T/guard.json"
CU=$(id -u montara-wan-core); IU=$(id -u montara-wan-ingress); RU=$(id -u montara-wan-relay)
test "$CU" != 0; test "$IU" != 0; test "$RU" != 0; test "$CU" != "$IU"; test "$CU" != "$RU"; test "$IU" != "$RU"
mark "GUARD_STEP=NFT_EXACT_CURRENT"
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
import sys
from pathlib import Path
t=Path(sys.argv[1])
ctx={"guard_path":str(t/"guard.json"),"guard_uids":tuple(map(int,sys.argv[2:])),"normalization":{}}
exec(compile((t/"base.py").read_text(),"<guard-08-exact>","exec"),ctx)
PY
# No replay of previous incidents; retain live listener collision check.
python3 -I -B - <<'PY'
import subprocess
s=subprocess.check_output(["ss","-H","-ltn"],text=True)
assert not any(x.split()[3].rsplit(":",1)[-1] in {"28080","28443","28444","28445"} for x in s.splitlines() if len(x.split())>=5)
PY
mark "CURRENT_NFT_9_RULES_EXACT=PASS"
# Confirm actual unit commands, identities and known time bounds, not only file names.
mark "GUARD_STEP=H43_EFFECTIVE_UNIT_PROPERTIES"
test "$(stat -c '%u:%a' "$C/pins/unit-files.sha256")" = 0:600
test ! -L "$C/pins/unit-files.sha256"
sha256sum -c --status "$C/pins/unit-files.sha256"
for u in "$CORE" "$ING" "$RELAY"; do
    mark "GUARD_UNIT=$u"
    test "$(systemctl show "$u" -p Restart --value)" = no
    case "$(systemctl show "$u" -p RuntimeMaxUSec --value)" in "1h 30min"|"90min") ;; *) mark "GUARD_RUNTIME_LIMIT=REVIEW"; exit 1 ;; esac
    test "$(systemctl show "$u" -p NeedDaemonReload --value)" = no
    test "$(systemctl show "$u" -p NoNewPrivileges --value)" = yes
done
test "$(systemctl show "$CORE" -p User --value)" = montara-wan-core
test "$(systemctl show "$ING" -p User --value)" = montara-wan-ingress
test "$(systemctl show "$RELAY" -p User --value)" = montara-wan-relay
grep -Fxq 'ConditionPathExists=/run/montara-h43-authorized' "/etc/systemd/system/$CORE"
grep -Fxq 'ConditionPathExists=/run/montara-h43-authorized' "/etc/systemd/system/$ING"
grep -Fxq 'ConditionPathExists=/run/montara-h43-authorized' "/etc/systemd/system/$RELAY"
grep -Fxq 'ExecStart=/opt/montara-h43/releases/5895e883e21d3cb3e59f154c832cb8e6016428a1/venv/bin/python -I -B /opt/montara-h43/releases/5895e883e21d3cb3e59f154c832cb8e6016428a1/experiments/remote_h39_pilot/core_start_h43.py --config /etc/montara-h43/core/core.toml --profile /etc/montara-h43/core/pilot.json serve' "/etc/systemd/system/$CORE"
grep -Fxq 'ExecStart=/opt/montara-wan/ingress/cloudflared tunnel --no-autoupdate --protocol quic --metrics 127.0.0.1:28445 --loglevel error run --token-file /etc/montara-wan/ingress/token' "/etc/systemd/system/$ING"
# Only public anchors, independent root pins and current inode. No secret export or reinit.
mark "GUARD_STEP=ROOT_PINS_AND_PROFILE"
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
assert a["client_ca_sha256"]!=a["server_ca_sha256"]
legacy=json.loads(read(Path("/etc/montara-wan/pins/authority-ca.json"),0))
assert not {a["client_ca_sha256"],a["server_ca_sha256"]}&{legacy["client_ca_sha256"],legacy["server_ca_sha256"]}
for k,n in (("client_ca_sha256","client-ca.pem"),("server_ca_sha256","server-ca.pem"),("server_leaf_sha256","server-leaf.pem")):assert a[k]==der(c/"core"/n)
assert p["close_at"]==0 and p["ca_sha256"]==a["client_ca_sha256"] and p["environment"]==b["environment"]=="h43-physical"
assert p["service_name"]==b["service_name"]=="montara-wan-pilot.invalid" and p["service_port"]==b["service_port"]==28444 and p["remote_port"]==b["remote_port"]==28443
assert p["authority_dir"]==str(d/"authority") and p["client_ca"]==str(c/"core/client-ca.pem") and p["server_cert"]==str(c/"core/server-leaf.pem") and p["server_key"]==str(c/"core/server-leaf.key")
assert len(p["allowed_subjects"])==1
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
mark "GUARD_STEP=CERT_VALIDITY"
for p in client-ca.pem server-ca.pem; do logged openssl x509 -in "$C/core/$p" -noout -checkend 90000; done
logged openssl x509 -in "$C/core/server-leaf.pem" -noout -checkend 3900
mark "H43_IDENTITY_VALIDITY_GUARD_AND_UNITS=PASS"
mark "COMPANION_EXTERNAL_DENY=PASS"
cat >"$T/net.py" <<'PYNET'
"""Private H3-only delta. No commands run at import. Fail closed on unfamiliar representations."""
import sys,os,json,re,ipaddress,shlex,subprocess,stat,time,termios
from pathlib import Path
T=Path(__file__).parent
TABLE="montara_wan_h310b"; SET="h43_src_08"; TAG="montara-h43-08"; PORT=28444
ITAG=TAG+"-in"; OTAG=TAG+"-out"
def run(*a,timeout=20):
    return subprocess.check_output(a,text=True,stderr=subprocess.STDOUT,timeout=timeout)
def save(p,x):p.write_text(json.dumps(x,sort_keys=True)+"\n")
def load(p):return json.loads(p.read_text())
def ip4(v):
    x=ipaddress.IPv4Address(v)
    assert str(x)==v and x.is_global and not x.is_multicast and not x.is_reserved and not x.is_loopback
    return x
def private_read(p,limit):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        v=os.fstat(f.fileno())
        assert stat.S_ISREG(v.st_mode) and v.st_uid==0 and stat.S_IMODE(v.st_mode)==0o600 and v.st_nlink==1 and 0<v.st_size<=limit
        raw=f.read(limit+1);assert len(raw)==v.st_size
        return raw
def historical_destination(root=Path("/root")):
    # Use only the exact accepted private control report; never infer public IP from SSH.
    expected=("H310B_WAN_BEGIN attempt=02\nGUARD_STEP=COLLISIONS\nGUARD_STEP=H2_SERVICES\nGUARD_STEP=H3_UNIT_STATE\nGUARD_UNIT=montara-wan-core.service\nGUARD_UNIT=montara-wan-ingress.service\nGUARD_UNIT=montara-wan-relay.service\nGUARD_STEP=CLOCK_UFW_NFT\nGUARD_STEP=NFT_EXACT_CURRENT\nCURRENT_NFT_9_RULES_EXACT=PASS\nGUARD_STEP=H3_EFFECTIVE_UNIT_PROPERTIES\nGUARD_UNIT=montara-wan-core.service\nGUARD_UNIT=montara-wan-ingress.service\nGUARD_UNIT=montara-wan-relay.service\nGUARD_STEP=ROOT_PINS_AND_PROFILE\nGUARD_STEP=CERT_VALIDITY\nH3_IDENTITY_VALIDITY_GUARD_AND_UNITS=PASS\nCOMPANION_EXTERNAL_DENY=PASS\nGUARD_STEP=PRIVATE_NETWORK_INPUT\nNETWORK_AND_UFW_NEW_FLOW_PRECONDITIONS=PASS\nCUTOFF_ARMED_EMPTY_ADMISSION=PASS max_minutes=60 cutoff_minutes=55\nCORE_REAL_READY_LOOPBACK_AND_INGRESS_ACL=PASS\nCLOUDFLARED_LOCAL_READY_CONNECTION=PASS\nUFW_EXACT_RULE_AND_EMPTY_BARRIER=PASS RELAY_NOT_STARTED=1\nRELAY_REAL_IPV4_BIND_UID_NNP_CAP0=PASS ADMISSION_CLOSED=1\nWAN_IPV4_SINGLE_SOURCE_TIMEOUT=PASS\nWAN_CONTROL_CLOSE_AT_EPOCH=1796345026\nCORE_CLOSE_AT_EPOCH=1796345626\nH310B_WAN_READY=PASS\nWAN_ADMISSION_CLOSED_AND_OWN_UFW_NFT_RETIRED=PASS\nH3_WINDOW_CLOSED_SERVICES_0_PROFILE_0=PASS\nH2_SLOT_SERVICES_UFW_NFT_UNCHANGED=PASS\nH310B_WAN_HOST=PASS ATTENDED_INT=1\nCONTROL_HUMAN_EDGE_CLOSURE_AND_DEVICE_RECONCILIATION=SEPARATE_EVIDENCE AV=0\n").encode('ascii')
    matches=[]
    for p in root.glob("montara-h310b-wan73.*"):
        st=p.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o700:continue
        q=p/"report.txt"
        if not q.is_file() or q.is_symlink():continue
        if private_read(q,8192)==expected:matches.append(p)
    assert len(matches)==1,"accepted WAN02 report not unique"
    data=json.loads(private_read(matches[0]/"net.json",4096))
    assert set(data)=={"src","dst","iface","iu","ru"}
    ip4(data["dst"]);assert re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",data["iface"]) and data["iface"]!="lo"
    return data["dst"],data["iface"]
def input_network():
    # Prior provider condition: no firewall assigned, no new spend. Alfred reconfirms
    # authority/cost before the later single FER/JM GO. Only current PC IPv4 is input.
    d,previous_iface=historical_destination()
    fd=os.open("/dev/tty",os.O_RDWR|os.O_NOCTTY)
    old=termios.tcgetattr(fd)
    new=list(old);new[3]&=~(termios.ECHO|termios.ECHONL)
    try:
        assert os.isatty(fd)
        termios.tcsetattr(fd,termios.TCSAFLUSH,new)
        with os.fdopen(os.dup(fd),"rb",buffering=0) as tty:
            for attempt in range(3):
                os.write(fd,b"IPv4 publica ACTUAL del PC (una sola direccion, oculta): ")
                line=tty.readline(128)
                assert len(line)<128 and line.endswith(b"\n")
                raw=line.decode("ascii").strip()
                try:
                    valid=len(raw.split())==1 and ip4(raw)!=ip4(d)
                except (AssertionError,ValueError):valid=False
                if valid:break
                os.write(fd,b"\nFormato incorrecto: una IPv4 publica actual, sin otros campos.\n")
            else:raise ValueError("one IPv4 required")
    finally:
        termios.tcsetattr(fd,termios.TCSADRAIN,old);os.write(fd,b"\n");os.close(fd)
    s=raw
    a=json.loads(run("ip","-j","-4","addr","show","scope","global"))
    hits=[v["ifname"] for v in a for q in v.get("addr_info",[]) if q.get("local")==d and q.get("scope")=="global"]
    assert hits==[previous_iface]
    iface=hits[0]
    route=json.loads(run("ip","-j","-4","route","get",s,"from",d))
    assert len(route)==1 and route[0].get("dev")==iface and route[0].get("type","unicast")=="unicast"
    save(T/"net.json",{"src":s,"dst":d,"iface":iface,"iu":int(sys.argv[2]),"ru":int(sys.argv[3])})
def params():return load(T/"net.json")
def spec(n):return ["allow","in","on",n["iface"],"proto","tcp","from",n["src"]+"/32","to",n["dst"],"port",str(PORT),"comment",TAG]
def ufw_added():
    return [shlex.split(x) for x in run("ufw","show","added").splitlines() if x.startswith("ufw ")]
def exact_added(a,n):
    if a[:2]!=["ufw","allow"]:return False
    # UFW may omit the default "in"; "out" and "route" remain invalid.
    a=a[2:]
    if a[:1]==["in"]:a=a[1:]
    if a[:2]!=["on",n["iface"]]:return False
    a=a[2:];fields={}
    while a:
        if len(a)<2 or a[0] not in ("proto","from","to","port","comment") or a[0] in fields:return False
        k,v,*a=a;fields[k]=v
    try:
        return set(fields)=={"proto","from","to","port","comment"} and fields["proto"]=="tcp" and ipaddress.IPv4Network(fields["from"])==ipaddress.IPv4Network(n["src"]+"/32") and ipaddress.IPv4Network(fields["to"])==ipaddress.IPv4Network(n["dst"]+"/32") and fields["port"]==str(PORT) and fields["comment"]==TAG
    except ValueError:return False
def ipt_save(v=4):
    # No counter/timestamp comparisons; preserve order and all rules.
    cmd="iptables-save" if v==4 else "ip6tables-save"
    return [re.sub(r"\[\d+:\d+\]$","[0:0]",x) for x in run(cmd).splitlines() if x and not x.startswith("#")]
def filter_table(lines):
    assert lines.count("*filter")==1
    x=lines[lines.index("*filter")+1:];x=x[:x.index("COMMIT")]
    chains={};pol={}
    for l in x:
        if l.startswith(":"):
            k,p,_=l[1:].split();chains[k]=[];pol[k]=p
        elif l.startswith("-A "):
            a=shlex.split(l);assert a[1] in chains;chains[a[1]].append(a[2:])
        else:raise AssertionError("unrecognized filter entry")
    return chains,pol
def port_in(v):
    for x in v.split(","):
        a,sep,b=x.partition(":")
        if sep:
            if int(a or 0)<=PORT<=int(b or 65535):return True
        elif int(a)==PORT:return True
    return False
def match_new(a,n):
    """Conservative NEW TCP SYN path. Unknown potentially matching terminal => review."""
    assert "-j" in a and "-g" not in a
    j=a.index("-j");target=a[j+1];tail=a[j+2:];terms=a[:j]
    known=[];unknown=False;neg=False
    while terms:
        k,*terms=terms
        if k=="!":
            assert not neg;neg=True;continue
        if k in ("-s","-d","-i","-p","--dport","--dports","--ctstate","--state","--dst-type","--comment","-m","--sport","--sports","--icmp-type","--limit","--limit-burst"):
            assert terms;v,*terms=terms
            if k in ("-s","-d"):q=ipaddress.IPv4Address(n["src" if k=="-s" else "dst"]) in ipaddress.IPv4Network(v)
            elif k=="-i":q=n["iface"].startswith(v[:-1]) if v.endswith("+") else n["iface"]==v
            elif k=="-p":q=v in ("tcp","6","all","0")
            elif k in ("--dport","--dports"):q=port_in(v)
            elif k in ("--ctstate","--state"):q="NEW" in v.split(",")
            elif k=="--dst-type":q="LOCAL" in v.split(",")
            elif k=="--comment":q=True
            elif k=="-m" and v in ("tcp","conntrack","state","addrtype","comment","multiport","icmp","udp"):q=True
            else:q=None
        elif k=="--tcp-flags":
            assert len(terms)>=2;mask,val,*terms=terms
            # Do not assume SYN flag variants (ECN, ALL/NONE) equivalent. A potentially matching terminal is a STOP.
            q=None
        elif k=="--syn":q=None
        else:q=None
        if q is None:unknown=True
        else:known.append(not q if neg else q)
        neg=False
    assert not neg
    if False in known:return False,target,tail
    return (None if unknown else True),target,tail
def decision(lines,n,added=None):
    chains,pol=filter_table(lines)
    assert pol["INPUT"]=="DROP" and "ufw-user-input" in chains and "ufw-before-input" in chains
    visits=[]
    def walk(ch,stack):
        assert ch in chains and ch not in stack and len(stack)<20
        visits.append(ch)
        for a in chains[ch]:
            m,target,tail=match_new(a,n)
            if m is False or target in ("LOG","NFLOG"):continue
            assert m is True,"unknown reachable UFW expression"
            if ch=="ufw-user-input":
                # Never override a prior applicable user rule. In the new state only our rule may match.
                assert added is not None and exact_kernel(a,n) and target=="ACCEPT"
            if target in ("ACCEPT","DROP","REJECT"):
                assert not tail or target=="REJECT"
                return target,ch,a
            if target=="RETURN":
                assert not tail;return None
            assert not tail
            q=walk(target,stack+[ch])
            if q is not None:return q
        return None
    outcome=walk("INPUT",[]) or ("DROP","INPUT",[])
    assert "ufw-user-input" in visits
    if added is None:assert outcome[0] in ("DROP","REJECT")
    else:assert outcome[0]=="ACCEPT" and outcome[1]=="ufw-user-input" and exact_kernel(outcome[2],n)
def exact_kernel(a,n):
    # Exact IPv4 /32, interface, TCP dport, optional own comment. No other matches.
    fields={}
    while a:
        if len(a)<2:return False
        k,v,*a=a
        if k=="-m":
            if v not in ("tcp","comment"):return False
            continue
        if k not in ("-s","-d","-i","-p","--dport","-j","--comment") or k in fields:return False
        fields[k]=v
    try:
        return set(fields) in ({"-s","-d","-i","-p","--dport","-j"},{"-s","-d","-i","-p","--dport","-j","--comment"}) and fields.get("--comment",TAG)==TAG and fields["-i"]==n["iface"] and fields["-p"]=="tcp" and fields["--dport"]==str(PORT) and fields["-j"]=="ACCEPT" and ipaddress.IPv4Network(fields["-s"])==ipaddress.IPv4Network(n["src"]+"/32") and ipaddress.IPv4Network(fields["-d"])==ipaddress.IPv4Network(n["dst"]+"/32")
    except (ValueError,KeyError):return False
def added_delta(before,after,predicate):
    # Exact one new item, all other entries in identical order. No ambiguous ownership.
    ix=[i for i,x in enumerate(after) if predicate(x)]
    assert len(ix)==1 and not any(predicate(x) for x in before)
    i=ix[0];assert after[:i]+after[i+1:]==before
    return after[i]
def nft_table():
    return json.loads(run("nft","-a","-j","-n","list","table","inet",TABLE))["nftables"]
def nft_all():
    return json.loads(run("nft","-s","-j","-n","list","ruleset"))["nftables"]
def clean(a):
    # No metainfo, handles/index/counter values. Semantics, order and comments retained.
    import copy
    out=[]
    for x in copy.deepcopy(a):
        if "metainfo" in x:continue
        k,v=next(iter(x.items()))
        v.pop("handle",None);v.pop("index",None)
        if k=="rule":
            for e in v["expr"]:
                if "counter" in e:e["counter"]=None
        out.append(x)
    return out
def base_check(a,n):
    p=T/"base-check.json";save(p,{"nftables":a})
    ctx={"guard_path":str(p),"guard_uids":(n["iu"],n["ru"]),"normalization":{}}
    exec(compile((T/"base.py").read_text(),"<guard-08-exact>","exec"),ctx)
    return ctx
def split_guard(a):
    sets=[x["set"] for x in a if "set" in x]
    own=[x["rule"] for x in a if "rule" in x and x["rule"].get("comment") in (ITAG,OTAG)]
    base=[x for x in a if not ("set" in x and x["set"].get("name")==SET) and not ("rule" in x and x["rule"].get("comment") in (ITAG,OTAG))]
    return sets,own,base
def verify_aug(a,n,opened=None):
    sets,own,base=split_guard(a)
    assert len(sets)==1 and len(own)==2
    s=sets[0];assert s["name"]==SET and s["family"]=="inet" and s["table"]==TABLE and s["type"]=="ipv4_addr" and s["size"]==1 and set(s["flags"])=={"timeout"}
    assert clean(base)==clean(load(T/"guard.json")["nftables"])
    ctx=base_check(base,n)
    i=[x["rule"] for x in a if "rule" in x and x["rule"]["chain"]=="local_input"]
    o=[x["rule"] for x in a if "rule" in x and x["rule"]["chain"]=="local_output"]
    assert len(i)==3 and len(o)==8 and i[0].get("comment")==ITAG and o[0].get("comment")==OTAG
    ctx["i"]=i;ctx["o"]=o
    m,meta,payload,ct,check=(ctx[x] for x in ("m","meta","payload","ct","check"))
    # Named-set reference may use == or in, both exact membership, nothing else.
    import copy
    def named(r):
        r=copy.deepcopy(r)
        for e in r["expr"]:
            q=e.get("match")
            if q and q["right"]=="@"+SET and q["left"] in (payload("ip","saddr"),payload("ip","daddr")) and q["op"]=="in":q["op"]="=="
        return r
    ni,no=named(i[0]),named(o[0]);ctx["i"]=[ni]+i[1:];ctx["o"]=[no]+o[1:]
    check(ni,[m(meta("iifname"),n["iface"]),m(payload("ip","saddr"),"@"+SET),m(payload("ip","daddr"),n["dst"]),m(payload("tcp","dport"),PORT),m(ct("state"),{"set":["new","established"]}),m(ct("direction"),"original")],"return")
    check(no,[m(meta("skuid"),n["ru"]),m(meta("oifname"),n["iface"]),m(payload("ip","saddr"),n["dst"]),m(payload("ip","daddr"),"@"+SET),m(payload("tcp","sport"),PORT),m(ct("state"),"established"),m(ct("direction"),"reply")],"return")
    elems=s.get("elem",[])
    if opened is False:assert elems==[]
    elif opened is not None:
        assert len(elems)==1 and set(elems[0])=={"elem"}
        e=elems[0]["elem"]
        assert e["val"]==n["src"] and type(e["timeout"]) is int and 0<e["timeout"]<=opened and 0<e["expires"]<=e["timeout"]
    return s,own
def batch(lines):
    p=T/"delta.nft";p.write_text("\n".join(lines)+"\n")
    run("nft","-c","-f",str(p));run("nft","-f",str(p))
def other_nft(a,allow_ufw=False):
    baseline=clean(load(T/"nft.before")["nftables"])
    now=clean(a)
    now=[x for x in now if not ("set" in x and x["set"].get("table")==TABLE and x["set"].get("name")==SET) and not ("rule" in x and x["rule"].get("table")==TABLE and x["rule"].get("comment") in (ITAG,OTAG))]
    if allow_ufw:
        # Exactly one new ip filter ufw-user-input rule; iptables-save verifies its match/target.
        ix=[i for i,x in enumerate(now) if x.get("rule",{}).get("family")=="ip" and x["rule"].get("table")=="filter" and x["rule"].get("chain")=="ufw-user-input" and now[:i]+now[i+1:]==baseline]
        assert len(ix)==1
    else:assert now==baseline
def preflight(n):
    assert "nf_tables" in run("iptables","--version") and "nf_tables" in run("ip6tables","--version")
    # Reject unexpected active IPv4 hooks/NAT rather than speculate about their effects.
    a=load(T/"nft.before")["nftables"]
    input_hooks=[x["chain"] for x in a if "chain" in x and x["chain"].get("family")=="ip" and x["chain"].get("table")=="filter" and x["chain"].get("name")=="INPUT"]
    assert len(input_hooks)==1
    h=input_hooks[0];assert (h["type"],h["hook"],h["prio"],h["policy"])==("filter","input",0,"drop")
    for x in a:
        if "flowtable" in x:raise AssertionError("flowtable review")
        c=x.get("chain")
        if not c or c.get("family") not in ("ip","inet","netdev") or c.get("hook") not in ("input","output","prerouting","postrouting","ingress","egress"):continue
        key=(c["family"],c["table"],c["name"])
        allowed={("inet",TABLE,"local_input"),("inet",TABLE,"local_output"),("inet","montara_pilot_v2","local_output"),("ip","filter","INPUT"),("ip","filter","OUTPUT")}
        if key in allowed:continue
        assert c.get("policy","accept")=="accept" and not any(y.get("rule",{}).get("family")==key[0] and y["rule"].get("table")==key[1] and y["rule"].get("chain")==key[2] for y in a),"unexpected active hook"
    for p in ("/proc/net/ip_tables_names","/proc/net/ip6_tables_names"):
        q=Path(p)
        if q.exists():assert not q.read_text().strip(),"legacy tables review"
    v4=ipt_save();v6=ipt_save(6);added=ufw_added()
    assert not any(any(tag in x for tag in (TAG,"montara-h43-01","montara-h43-02","montara-h43-03","montara-h43-04","montara-h43-05","montara-h43-06","montara-h43-07","montara-wan73-01","montara-wan73-02","montara-wan77-01","montara-wan77-02")) for row in added for x in row)
    assert not any(x.startswith("-A ufw-user-input ") and exact_kernel(shlex.split(x)[2:],n) for x in v4)
    decision(v4,n)
    save(T/"iptables.before",v4);save(T/"ip6tables.before",v6);save(T/"ufw-added.before",added)
    run("ufw","--dry-run",*spec(n))
def arm(n):
    # Atomic addition, base policy stays unchanged; empty set gives no exception.
    (T/"nft.requested").touch(exist_ok=False)
    batch([
      f"add set inet {TABLE} {SET} {{ type ipv4_addr; flags timeout; size 1; }}",
      f'insert rule inet {TABLE} local_input iifname "{n["iface"]}" ip saddr @{SET} ip daddr {n["dst"]} tcp dport {PORT} ct state {{ new, established }} ct direction original counter return comment "{ITAG}"',
      f'insert rule inet {TABLE} local_output meta skuid {n["ru"]} oifname "{n["iface"]}" ip saddr {n["dst"]} ip daddr @{SET} tcp sport {PORT} ct state established ct direction reply counter return comment "{OTAG}"'
    ])
    verify_aug(nft_table(),n,False);other_nft(nft_all())
    save(T/"own-handles.json", {r["comment"]:r["handle"] for r in verify_aug(nft_table(),n,False)[1]})
def allow(n):
    verify_aug(nft_table(),n,False)
    assert ufw_added()==load(T/"ufw-added.before") and ipt_save()==load(T/"iptables.before") and ipt_save(6)==load(T/"ip6tables.before")
    (T/"ufw.requested").touch(exist_ok=False)
    run("ufw",*spec(n))
    added_delta(load(T/"ufw-added.before"),ufw_added(),lambda x:exact_added(x,n))
    after=ipt_save()
    added_delta(load(T/"iptables.before"),after,lambda x:x.startswith("-A ufw-user-input ") and exact_kernel(shlex.split(x)[2:],n))
    assert ipt_save(6)==load(T/"ip6tables.before")
    decision(after,n,added=True)
    verify_aug(nft_table(),n,False);other_nft(nft_all(),True)
def open_one(n,deadline):
    verify_aug(nft_table(),n,False)
    after=ipt_save();added_delta(load(T/"iptables.before"),after,lambda x:x.startswith("-A ufw-user-input ") and exact_kernel(shlex.split(x)[2:],n))
    added_delta(load(T/"ufw-added.before"),ufw_added(),lambda x:exact_added(x,n))
    assert ipt_save(6)==load(T/"ip6tables.before");decision(after,n,added=True);other_nft(nft_all(),True)
    # Expire the element before the independent cutoff, including established connections.
    seconds=min(3000,deadline-int(time.time())-600)
    assert seconds>120 and not (T/"closing").exists()
    batch([f"add element inet {TABLE} {SET} {{ {n['src']} timeout {seconds}s }}"])
    verify_aug(nft_table(),n,seconds)
def deny(n):
    if not (T/"nft.requested").exists():return
    a=nft_table();sets,own,base=split_guard(a)
    if not sets and not own:
        assert clean(a)==clean(load(T/"guard.json")["nftables"]);return
    # Only flush our uniquely named, newly created set. Even if other rules drift, stop origin.
    assert len(sets)==1 and sets[0]["name"]==SET and sets[0]["family"]=="inet" and sets[0]["table"]==TABLE and sets[0]["type"]=="ipv4_addr" and sets[0]["size"]==1 and set(sets[0]["flags"])=={"timeout"}
    if (T/"own-handles.json").exists():
        assert {r["comment"]:r["handle"] for r in own}==load(T/"own-handles.json")
    else:
        verify_aug(a,n,None)
    run("nft","flush","set","inet",TABLE,SET)
    verify_aug(nft_table(),n,False)
def retire_ufw(n):
    if not (T/"ufw.requested").exists():return
    a=ufw_added();base=load(T/"ufw-added.before")
    hits=[x for x in a if exact_added(x,n)]
    assert not any(exact_added(x,n) for x in base) and len(hits)<=1
    if hits:
        # Never delete by index; exact own tag/spec only. Do not delete preexisting rule.
        assert not any(x.startswith("-A ufw-user-input ") and exact_kernel(shlex.split(x)[2:],n) for x in load(T/"iptables.before"))
        live=[x for x in ipt_save() if x.startswith("-A ufw-user-input ") and exact_kernel(shlex.split(x)[2:],n)]
        assert len(live)<=1
        run("ufw","--force","delete",*spec(n))
    assert ufw_added()==base and ipt_save()==load(T/"iptables.before") and ipt_save(6)==load(T/"ip6tables.before")
def retire_nft(n):
    if not (T/"nft.requested").exists():return
    a=nft_table();sets,own,base=split_guard(a)
    if not sets and not own:
        assert clean(a)==clean(load(T/"guard.json")["nftables"]);return
    s,rs=verify_aug(a,n,False)
    assert all(type(r["handle"]) is int and r["handle"]>0 for r in rs)
    if (T/"own-handles.json").exists():assert {r["comment"]:r["handle"] for r in rs}==load(T/"own-handles.json")
    batch([f'delete rule inet {TABLE} {r["chain"]} handle {r["handle"]}' for r in rs]+[f"delete set inet {TABLE} {SET}"])
    assert clean(nft_table())==clean(load(T/"guard.json")["nftables"])
def final(n):
    assert clean(nft_all())==clean(load(T/"nft.before")["nftables"])
    assert ipt_save()==load(T/"iptables.before") and ipt_save(6)==load(T/"ip6tables.before") and ufw_added()==load(T/"ufw-added.before")
if __name__=="__main__":
    mode=sys.argv[1]
    if mode=="input":input_network()
    else:
        n=params()
        if mode=="open":open_one(n,int(sys.argv[2]))
        else:{"preflight":preflight,"arm":arm,"allow":allow,"deny":deny,"retire_ufw":retire_ufw,"retire_nft":retire_nft,"final":final}[mode](n)
PYNET
phase=NETWORK_DELTA
mark "GUARD_STEP=PRIVATE_NETWORK_INPUT"
# Same provider and conditions as accepted WAN02; require Alfred's delta review before GO.
# Recover destination privately; only current PC IPv4 is requested. No repeat questionnaire.
python3 -I -B "$T/net.py" input "$IU" "$RU" 2>>"$LOG"
logged python3 -I -B "$T/net.py" preflight
mark "NETWORK_AND_UFW_NEW_FLOW_PRECONDITIONS=PASS DESTINATION_REUSED=1"
# Snapshot current DB and client CA only while all H3 services are stopped.
# No restore, no re-pin, no migration, no inspection of media or H2. Root-only custody.
cat >"$T/backup.py" <<'PYBACKUP'
import os,sys,stat,sqlite3,json,hashlib,time
from pathlib import Path
slot,d,stage=map(Path,sys.argv[1:4]);mode,pin,dev,ino,prior_digest=sys.argv[4:]
assert mode in ("before","after") and os.geteuid()!=0
assert (mode=="before" and len(prior_digest)==64 and all(x in "0123456789abcdef" for x in prior_digest)) or (mode=="after" and prior_digest=="-")
sys.path[:0]=[str(slot/"experiments/remote_h39_pilot"),str(slot/"experiments/remote_h39_credentials")]
from persistent_issuer import copy_authority
os.umask(0o077)
def ident(p):
    s=p.lstat()
    assert p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1
    return (s.st_dev,s.st_ino)
db=d/"db/core.sqlite";expected=(int(dev),int(ino))
assert ident(db)==expected
# Bound metadata backup size, including a possible WAL; not AV or originals.
assert db.stat().st_size<=64*1024*1024
for suffix in ("-wal","-shm"):
    side=Path(str(db)+suffix)
    if os.path.lexists(side):assert ident(side) and side.stat().st_size<=64*1024*1024
assert not any(stage.iterdir())
a=d/"authority/authority.json"
assert ident(a)
ca_before=hashlib.sha256(a.read_bytes()).digest()
def counts(c):
    assert c.execute("PRAGMA user_version").fetchone()==(12,)
    assert c.execute("PRAGMA quick_check").fetchall()==[("ok",)]
    assert c.execute("PRAGMA foreign_key_check").fetchall()==[]
    def one(sql):return c.execute(sql).fetchone()[0]
    return {"revoked_devices":one("SELECT count(*) FROM channel_devices WHERE revoked=1"),
            "active_devices":one("SELECT count(*) FROM channel_devices WHERE revoked=0"),
            "active_credentials":one("SELECT count(*) FROM channel_credentials WHERE revoked=0"),
            "unrevoked_grants":one("SELECT count(*) FROM companion_grants WHERE revoked=0"),
            "unsettled_jobs":one("SELECT count(*) FROM jobs WHERE state IN ('queued','running')"),
            "running_attempts":one("SELECT count(*) FROM attempts WHERE state='running'"),
            "issued_keys":one("SELECT count(*) FROM remote_issued_keys"),
            "invitations":one("SELECT count(*) FROM remote_invitations"),
            "deliveries":one("SELECT count(*) FROM companion_deliveries"),
            "receipts":one("SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL"),
            "accounts":one("SELECT count(*) FROM accounts"),"projects":one("SELECT count(*) FROM projects"),
            "mix_revisions":one("SELECT count(*) FROM mix_revisions"),"mix_tasks":one("SELECT count(*) FROM mix_tasks"),
            "unconfirmed_invitations":one("SELECT count(*) FROM remote_invitations WHERE confirmed=0")}
def quiet(c):
    return all(c[k]==0 for k in ("active_devices","active_credentials","unrevoked_grants","unsettled_jobs","running_attempts","unconfirmed_invitations"))
def logical(c):
    h=hashlib.sha256()
    for line in c.iterdump():
        h.update(line.encode("utf-8"));h.update(b"\n")
    return h.hexdigest()
def continuation_guard(c,prior_digest,now):
    assert logical(c)==prior_digest,"state differs from sealed H43 after-07"
    q=counts(c)
    assert q["active_devices"]==q["active_credentials"]==1 and all(q[k]==0 for k in ("unsettled_jobs","running_attempts","unconfirmed_invitations"))
    assert c.execute("SELECT count(*) FROM companion_grants WHERE revoked=0 AND expires>?",(now,)).fetchone()==(0,)
    assert c.execute("SELECT count(*) FROM channel_credentials WHERE revoked=0 AND expires>?",(now+3900,)).fetchone()==(1,)
    assert c.execute("SELECT high_water FROM lifecycle_clock WHERE singleton=1").fetchone()[0]<=now
    assert all(not any((d/n).iterdir()) for n in ("media","work","artifacts"))
target=stage/"core.sqlite"
fd=os.open(target,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
# Read-only source connection includes the current WAL, if present; never immutable or raw cp.
src=sqlite3.connect(db.as_uri()+"?mode=ro",uri=True,timeout=3)
dst=sqlite3.connect(target.as_uri()+"?mode=rw",uri=True,timeout=3)
try:
    before=counts(src);dv=src.execute("PRAGMA data_version").fetchone()
    if mode=="before":
        continuation_guard(src,prior_digest,int(time.time()))
    digest=logical(src);end=time.monotonic()+15
    def progress(status,remaining,total):
        assert time.monotonic()<end,"backup budget exceeded"
    src.backup(dst,pages=128,progress=progress,sleep=.05)
    assert counts(dst)==before and logical(dst)==digest and target.stat().st_size<=64*1024*1024
    assert counts(src)==before and logical(src)==digest and src.execute("PRAGMA data_version").fetchone()==dv
finally:
    dst.close();src.close()
copy_authority(d/"authority",stage/"authority",expected_ca_sha256=pin,now=int(time.time()))
assert ident(db)==expected and hashlib.sha256(a.read_bytes()).digest()==ca_before==hashlib.sha256((stage/"authority/authority.json").read_bytes()).digest()
# Private manifest includes counts and digest, not a public report or restore instruction.
with (stage/"snapshot.json").open("x") as f:
    json.dump({"format":1,"phase":mode,"source_identity":list(expected),"ca_sha256":pin,"logical_sha256":digest,"counts":before,"quiescent":quiet(before)},f,sort_keys=True)
    f.write("\n");f.flush();os.fsync(f.fileno())
for p in (target,stage/"authority/authority.json"):
    with p.open("rb") as f:os.fsync(f.fileno())
assert set(x.name for x in stage.iterdir())=={"core.sqlite","authority","snapshot.json"}
PYBACKUP
# Root-only snapshot checks; no live re-conciliation or HMAC, no mutation.
cat >"$T/terminal.py" <<'PYTERMINAL'
import os,sys,stat,json,re,sqlite3,hashlib,pwd,time
from pathlib import Path
from contextlib import closing,contextmanager
from uuid import UUID
COUNT_SQL={
 "revoked_devices":"SELECT count(*) FROM channel_devices WHERE revoked=1",
 "active_devices":"SELECT count(*) FROM channel_devices WHERE revoked=0",
 "active_credentials":"SELECT count(*) FROM channel_credentials WHERE revoked=0",
 "unrevoked_grants":"SELECT count(*) FROM companion_grants WHERE revoked=0",
 "unsettled_jobs":"SELECT count(*) FROM jobs WHERE state IN ('queued','running')",
 "running_attempts":"SELECT count(*) FROM attempts WHERE state='running'",
 "issued_keys":"SELECT count(*) FROM remote_issued_keys",
 "invitations":"SELECT count(*) FROM remote_invitations",
 "deliveries":"SELECT count(*) FROM companion_deliveries",
 "receipts":"SELECT count(*) FROM companion_deliveries WHERE receipt IS NOT NULL",
 "accounts":"SELECT count(*) FROM accounts","projects":"SELECT count(*) FROM projects",
 "mix_revisions":"SELECT count(*) FROM mix_revisions","mix_tasks":"SELECT count(*) FROM mix_tasks",
 "unconfirmed_invitations":"SELECT count(*) FROM remote_invitations WHERE confirmed=0"}
QUIET=("active_devices","active_credentials","unrevoked_grants","unsettled_jobs","running_attempts","unconfirmed_invitations")
TABLES=("accounts","projects","oidc_identities","channel_devices","channel_credentials","remote_invitations",
        "remote_issued_keys","pairing_requests","pairing_nonce_history","channel_nonces","lifecycle_nonces",
        "assets","representations","media_locations","lifecycle_originals","recipe_revisions","recipe_inputs",
        "mix_revisions","mix_tasks","jobs","tasks","attempts","companion_tasks","channel_assignments",
        "companion_deliveries","companion_grants","export_snapshots","artifact_publications")

def need(ok):
    if not ok:raise ValueError("guard")
def one(db,sql,args=()):
    row=db.execute(sql,args).fetchone()
    need(row is not None and len(row)==1 and type(row[0]) is int and row[0]>=0)
    return row[0]
def counts(db):
    return {k:one(db,q) for k,q in COUNT_SQL.items()}
def logical(db):
    h=hashlib.sha256()
    for line in db.iterdump():h.update(line.encode("utf-8")+b"\n")
    return h.hexdigest()
def scope(db):
    rows=db.execute("SELECT id,owner_id,name FROM projects").fetchall()
    need(len(rows)==1)
    project,owner,name=rows[0]
    need(name=="H4.3 Stage ensayo físico" and all(str(UUID(x))==x and UUID(x).version==4 for x in (project,owner)))
    need(db.execute("SELECT id FROM accounts").fetchall()==[(owner,)])
    identity=db.execute("SELECT issuer,subject,account_id FROM oidc_identities").fetchall()
    need(len(identity)==1 and identity[0][0]=="https://accounts.google.com" and identity[0][2]==owner)
    return (project,owner,identity[0][1])
def histogram(db,sql,keys):
    out={k:0 for k in keys}
    for key,n in db.execute(sql):
        need(key in out and type(n) is int and n>=0);out[key]=n
    return out
def summarize(db):
    project,owner,sub=scope(db)
    # Scope is checked in memory; no IDs, locators, hashes, session data or secret material emitted.
    need(not one(db,"SELECT count(*) FROM channel_devices WHERE owner_id<>? OR project_id<>? OR environment<>'h43-physical'",(owner,project)))
    need(not one(db,"SELECT count(*) FROM remote_invitations WHERE owner_id<>? OR project_id<>?",(owner,project)))
    for table in ("assets","jobs","recipe_revisions","mix_revisions"):
        need(not one(db,"SELECT count(*) FROM "+table+" WHERE project_id<>?",(project,)))
    need(not one(db,"SELECT count(*) FROM lifecycle_originals l JOIN representations r ON r.id=l.representation_id JOIN assets a ON a.id=r.asset_id JOIN channel_devices d ON d.id=l.device_id WHERE a.project_id<>d.project_id"))
    need(not one(db,"SELECT count(*) FROM mix_revisions m JOIN channel_devices d ON d.id=m.device_id WHERE m.project_id<>d.project_id"))
    need(not one(db,"SELECT count(*) FROM channel_assignments a JOIN attempts t ON t.id=a.attempt_id JOIN jobs j ON j.id=t.job_id JOIN channel_devices d ON d.id=a.device_id WHERE j.project_id<>d.project_id"))
    n={table:one(db,"SELECT count(*) FROM "+table) for table in TABLES}
    q=counts(db)
    job=histogram(db,"SELECT state,count(*) FROM jobs GROUP BY state",("queued","running","succeeded","failed","cancelled"))
    task=histogram(db,"SELECT kind,count(*) FROM tasks GROUP BY kind",("synthetic","export","mix"))
    attempt=histogram(db,"SELECT state,count(*) FROM attempts GROUP BY state",("running","succeeded","failed","cancelled","interrupted"))
    originals=histogram(db,"SELECT a.kind,count(*) FROM lifecycle_originals l JOIN representations r ON r.id=l.representation_id JOIN assets a ON a.id=r.asset_id GROUP BY a.kind",("audio","video"))
    matrix={"saved_no_task":0,"task_without_master":0,"task_with_master":0}
    for k,value in db.execute("SELECT CASE WHEN m.task_id IS NULL THEN 'saved_no_task' WHEN m.representation_id IS NULL THEN 'task_without_master' ELSE 'task_with_master' END,count(*) FROM mix_revisions r LEFT JOIN mix_tasks m ON m.mix_revision_id=r.id GROUP BY 1"):
        need(k in matrix and type(value) is int and value>=0);matrix[k]=value
    need(sum(matrix.values())==n["mix_revisions"] and matrix["task_with_master"]+matrix["task_without_master"]==n["mix_tasks"])
    # Structural evidence only: not the domain's full cryptographic receipt validation.
    derived_joined=one(db,"SELECT count(*) FROM mix_tasks m JOIN tasks t ON t.id=m.task_id JOIN jobs j ON j.id=t.job_id JOIN attempts a ON a.id=j.result AND a.task_id=t.id AND a.job_id=j.id AND a.generation=j.generation JOIN companion_deliveries d ON d.attempt_id=a.id JOIN channel_assignments x ON x.attempt_id=a.id JOIN mix_revisions r ON r.id=m.mix_revision_id AND x.device_id=r.device_id JOIN representations p ON p.id=m.representation_id JOIN assets asset ON asset.id=p.asset_id AND asset.project_id=r.project_id AND asset.kind='audio' WHERE m.representation_id IS NOT NULL AND m.manifest_json IS NOT NULL AND t.kind='mix' AND t.state='succeeded' AND j.state='succeeded' AND a.state='succeeded' AND d.receipt IS NOT NULL")
    flags={
      "all_devices_revoked":n["channel_devices"]>0 and q["active_devices"]==0 and q["revoked_devices"]==n["channel_devices"],
      "all_credentials_revoked":n["channel_credentials"]>0 and q["active_credentials"]==0,
      "confirmed_invitation_present":q["invitations"]>0 and q["unconfirmed_invitations"]==0,
      "issued_key_present":q["issued_keys"]>0,
      "no_active_work_or_grants":all(q[k]==0 for k in QUIET),
      "all_originals_on_revoked_devices":one(db,"SELECT count(*) FROM lifecycle_originals l JOIN channel_devices d ON d.id=l.device_id WHERE d.revoked=1")==n["lifecycle_originals"],
      "all_mix_revisions_on_revoked_devices":one(db,"SELECT count(*) FROM mix_revisions m JOIN channel_devices d ON d.id=m.device_id WHERE d.revoked=1")==n["mix_revisions"],
      "derived_structural_join_complete":derived_joined==matrix["task_with_master"]}
    out={"counts":n,"ledger_counts":q,"job_states":job,"task_kinds":task,"attempt_states":attempt,"original_kinds":originals,
         "mix_stage_counts":matrix,"derived_structural_join_count":derived_joined,"flags":flags}
    return out

# Accepted root-sealed after-07: delta07 and R2 focal physical PASS, FER accepts changed R2.
# Earlier snapshots/AV/RO06 not re-evaluated. Live digest checked before service start
# and after browser read-only gate; no new work or consent implied.
ALL_TABLES=set(TABLES)|{"pairing_scope","lifecycle_clock"}
DURABLE=set(TABLES)-{"pairing_requests","pairing_nonce_history","channel_nonces","lifecycle_nonces","companion_grants"}
def only(db,sql,args=()):
    rows=db.execute(sql,args).fetchall();need(len(rows)==1);return rows[0]
def validate_existing(c,now):
    # RO06 and delta07/R2 already validated plan, receipt, master and frame authority.
    # Only the admission predicate for the accepted latest R2; no re-reconciliation.
    out=summarize(c);n=out["counts"];q=out["ledger_counts"]
    need(q["active_devices"]==q["active_credentials"]==1 and q["revoked_devices"]==2)
    need(all(q[k]==0 for k in ("unsettled_jobs","running_attempts","unconfirmed_invitations")) and q["receipts"]==1)
    need(n["accounts"]==n["projects"]==n["oidc_identities"]==1)
    need(n["mix_revisions"]==3 and n["lifecycle_originals"]==12 and n["assets"]==n["representations"]==13)
    need(out["mix_stage_counts"]=={"saved_no_task":1,"task_without_master":1,"task_with_master":1} and out["flags"]["derived_structural_join_complete"])
    need(n["jobs"]==n["tasks"]==n["attempts"]==n["mix_tasks"]==n["companion_tasks"]==n["channel_assignments"]==n["companion_deliveries"]==2)
    need(out["job_states"]=={"queued":0,"running":0,"succeeded":1,"failed":0,"cancelled":1} and out["task_kinds"]=={"synthetic":0,"export":0,"mix":2})
    need(n["recipe_revisions"]==2 and n["recipe_inputs"]==6 and n["export_snapshots"]==n["artifact_publications"]==0)
    project,owner,subject=scope(c)
    rev,device,master,attempt=only(c,"SELECT r.id,r.device_id,m.representation_id,a.id FROM mix_revisions r JOIN mix_tasks m ON m.mix_revision_id=r.id JOIN tasks t ON t.id=m.task_id JOIN jobs j ON j.id=t.job_id JOIN attempts a ON a.id=j.result AND a.task_id=t.id AND a.job_id=j.id JOIN channel_assignments x ON x.attempt_id=a.id AND x.device_id=r.device_id JOIN companion_deliveries d ON d.attempt_id=a.id WHERE r.project_id=? AND r.revision=3 AND j.state='succeeded' AND t.state='succeeded' AND a.state='succeeded' AND d.receipt IS NOT NULL AND m.manifest_json IS NOT NULL",(project,))
    need(only(c,"SELECT id FROM channel_devices WHERE revoked=0")==(device,))
    fp,expiry=only(c,"SELECT fingerprint,expires FROM channel_credentials WHERE device_id=? AND revoked=0",(device,))
    need(expiry>now+3900 and only(c,"SELECT expires FROM remote_issued_keys WHERE fingerprint=?",(fp,))==(expiry,))
    need(one(c,"SELECT high_water FROM lifecycle_clock WHERE singleton=1")<=now)
    need(one(c,"SELECT count(*) FROM companion_grants WHERE attempt_id<>? OR (revoked=0 AND expires>?)",(attempt,now))==0)
    old,old_master,old_shots,old_profile=only(c,"SELECT id,master_id,shots_json,profile_json FROM recipe_revisions WHERE project_id=? AND revision=1 AND parent_id IS NULL",(project,))
    recipe,recipe_master,shots,profile=only(c,"SELECT id,master_id,shots_json,profile_json FROM recipe_revisions WHERE project_id=? AND revision=2 AND parent_id=?",(project,old))
    need(old!=recipe and old_master==recipe_master==master and json.loads(old_shots)["schema"]==json.loads(shots)["schema"]==2)
    need(json.loads(old_profile)==json.loads(profile))
    # R2 was accepted with changed cuts and same three exact input references.
    # Do not revalidate the already credited frame-domain/AV evidence.
    a=set(c.execute("SELECT representation_id FROM recipe_inputs WHERE recipe_id=?",(old,)))
    b=set(c.execute("SELECT representation_id FROM recipe_inputs WHERE recipe_id=?",(recipe,)))
    need(a==b and len(b)==3 and (master,) in b)
    aa=json.loads(old_shots)["shots"];bb=json.loads(shots)["shots"]
    need(len(aa)==len(bb)==2 and sum(x["frame_count"] for x in aa)==sum(x["frame_count"] for x in bb)==180)
    need(tuple(x["representation_id"] for x in aa)==tuple(x["representation_id"] for x in bb))
    need(sum(x["frame_count"]!=y["frame_count"] for x,y in zip(aa,bb))==2)
    need(sum(x["song_start_frame"]!=y["song_start_frame"] for x,y in zip(aa,bb))==1)
    need(sum(x["source_start_frame"]!=y["source_start_frame"] for x,y in zip(aa,bb))==1)
    return project,owner,subject,device,recipe,expiry
# This window preserves the accepted device and credentials, no rotation or revoke.
# History guard must not silently admit a new association, MIX or recipe.
UNCHANGED=DURABLE-{"jobs","tasks","attempts","companion_tasks","channel_assignments","companion_deliveries","export_snapshots"}
def continuation_state(before,after,expected):
    # Called only after durable history and CA checks; closure never mutates state.
    for table in sorted(UNCHANGED):
        need(set(before.execute("SELECT * FROM "+table))==set(after.execute("SELECT * FROM "+table)))
    q=counts(after)
    if q["active_devices"]!=1 or q["active_credentials"]!=1 or any(q[k] for k in ("unsettled_jobs","running_attempts","unconfirmed_invitations")):
        return "REVIEW"
    need(only(after,"SELECT id FROM channel_devices WHERE revoked=0")==(expected["device"],))
    old_attempts={row[0] for row in before.execute("SELECT a.id FROM attempts a JOIN mix_tasks m ON m.task_id=a.task_id WHERE a.state=\'succeeded\'")}
    need(len(old_attempts)==1)
    extra_jobs=set(after.execute("SELECT id FROM jobs"))-set(before.execute("SELECT id FROM jobs"))
    if not extra_jobs:
        for table in sorted(DURABLE-UNCHANGED):
            need(set(before.execute("SELECT * FROM "+table))==set(after.execute("SELECT * FROM "+table)))
        if not {r[0] for r in after.execute("SELECT DISTINCT attempt_id FROM companion_grants")}<=old_attempts:return "REVIEW"
        return "NO_NEW_EXPORT"
    if len(extra_jobs)!=1:return "REVIEW"
    job=next(iter(extra_jobs))[0]
    # Only an exact terminal export of the existing recipe can be reported as
    # structurally committed; MP4 availability, AV and receipt domain remain separate.
    rows=after.execute("SELECT j.project_id,j.request_key,j.state,j.generation,j.result,t.id,t.recipe_id,t.kind,t.state,a.id,a.generation,a.state,x.device_id,x.request_id,d.request_id,d.receipt,d.location_id,e.document,d.envelope FROM jobs j JOIN tasks t ON t.job_id=j.id JOIN attempts a ON a.job_id=j.id AND a.task_id=t.id JOIN companion_tasks ct ON ct.task_id=t.id JOIN channel_assignments x ON x.attempt_id=a.id JOIN companion_deliveries d ON d.attempt_id=a.id JOIN export_snapshots e ON e.task_id=t.id WHERE j.id=?",(job,)).fetchall()
    if len(rows)!=1:return "REVIEW"
    project,key,state,generation,result,task,recipe,kind,tstate,attempt,agen,astate,device,req,dreq,receipt,loc,document,envelope=rows[0]
    if (project,state,generation,result,recipe,kind,tstate,agen,astate,device,req,dreq)!=(expected["project"],"succeeded",1,attempt,expected["recipe"],"export","succeeded",1,"succeeded",expected["device"],key,key) or receipt is None or loc is None:return "REVIEW"
    for table in ("jobs","tasks","attempts","companion_tasks","channel_assignments","companion_deliveries","export_snapshots"):
        if one(after,"SELECT count(*) FROM "+table)!=one(before,"SELECT count(*) FROM "+table)+1:return "REVIEW"
    if not {r[0] for r in after.execute("SELECT DISTINCT attempt_id FROM companion_grants")}<=old_attempts|{attempt}:return "REVIEW"
    rec=json.loads(receipt);doc=json.loads(document);env=json.loads(envelope)
    def digest(v):return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()
    master,shots,profile=only(after,"SELECT master_id,shots_json,profile_json FROM recipe_revisions WHERE id=?",(recipe,))
    inputs=[{"representation_id":r,"sha256":h,"size_bytes":n} for r,h,n in after.execute("SELECT r.id,r.sha256,r.size_bytes FROM recipe_inputs i JOIN representations r ON r.id=i.representation_id WHERE i.recipe_id=? ORDER BY r.id",(recipe,))]
    if (doc.get("schema"),doc.get("recipe_revision_id"),doc.get("master_representation_id"),doc.get("shots"),doc.get("profile"),doc.get("inputs"))!=(2,recipe,master,json.loads(shots)["shots"],json.loads(profile),inputs):return "REVIEW"
    origin,environment=only(after,"SELECT origin,environment FROM channel_devices WHERE id=?",(device,))
    want_scope={"owner":expected["owner"],"project":project,"device":device,"origin":origin,"environment":environment,"job":job,"task":task,"attempt":attempt,"generation":1,"operation":"export"}
    if env.get("scope")!=want_scope or env.get("snapshot")!=doc or env.get("snapshot_sha256")!=digest(doc) or env.get("request_id")!=key:return "REVIEW"
    if (rec.get("schema"),rec.get("receipt_id"),rec.get("job_id"),rec.get("task_id"),rec.get("attempt_id"),rec.get("generation"),rec.get("request_id"),rec.get("recipe_revision_id"),rec.get("snapshot_sha256"),rec.get("envelope_sha256"),rec.get("stage_semantics"),rec.get("location"),rec.get("availability"))!=(1,attempt,job,task,attempt,1,key,recipe,digest(doc),digest(env),doc.get("stage_semantics"),{"kind":"local","id":loc,"device":device},"unverified_local"):return "REVIEW"
    if not re.fullmatch("[0-9a-f]{64}",rec.get("sha256","")) or type(rec.get("size_bytes")) is not int or rec["size_bytes"]<=0:return "REVIEW"
    return "EXPORT_COMMITTED_STRUCTURAL"
def image_schema(c):
    schema=tuple(c.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"))
    need({r[1] for r in schema if r[0]=="table"}==ALL_TABLES)
    return schema
def history_preserved(before,after):
    # All durable historical rows including cancelled job/attempt, R1/R2,
    # original/media/representation IDs, issued ledger and confirmed invitations.
    # Ephemeral nonces/grants/requests may expire by contract; high_water may advance.
    need(image_schema(before)==image_schema(after) and scope(before)==scope(after))
    for table in sorted(DURABLE):
        need(set(before.execute("SELECT * FROM "+table))<=set(after.execute("SELECT * FROM "+table)))
    # _collect_pairing may retire tombstones only once a fingerprint is
    # permanently enrolled; unregistered historical tombstones stay intact.
    enrolled={r[0] for r in after.execute("SELECT fingerprint FROM channel_credentials")}
    need({r for r in before.execute("SELECT * FROM pairing_nonce_history") if r[0] not in enrolled}<=set(after.execute("SELECT * FROM pairing_nonce_history")))
    need(tuple(before.execute("SELECT * FROM pairing_scope"))==tuple(after.execute("SELECT * FROM pairing_scope")))
    need(one(after,"SELECT high_water FROM lifecycle_clock WHERE singleton=1")>=one(before,"SELECT high_water FROM lifecycle_clock WHERE singleton=1"))
def private_read(p,owner,limit):
    need(p.resolve()==p)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==owner and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and 0<st.st_size<=limit)
        raw=f.read(limit+1);need(len(raw)==st.st_size);return raw
def directory(p):
    st=p.lstat();need(p.resolve()==p and stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700)
def db_stat(p):
    st=p.lstat();need(p.resolve()==p and stat.S_ISREG(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and 0<st.st_size<=64*1024*1024)
    need(not any(os.path.lexists(str(p)+s) for s in ("-wal","-shm","-journal")))
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
@contextmanager
def snapshot(b,name,phase,pin,identity,require_quiet):
    d=b/name;directory(b);directory(d);directory(d/"authority")
    need(set(x.name for x in d.iterdir())=={"core.sqlite","authority","snapshot.json"} and set(x.name for x in (d/"authority").iterdir())=={"authority.json"})
    raw=private_read(d/"snapshot.json",0,8192);m=json.loads(raw)
    need(set(m)=={"format","phase","source_identity","ca_sha256","logical_sha256","counts","quiescent"} and m["format"]==1 and m["phase"]==phase and m["source_identity"]==identity and m["ca_sha256"]==pin)
    need(re.fullmatch("[0-9a-f]{64}",m["logical_sha256"]) is not None and set(m["counts"])==set(COUNT_SQL) and all(type(n) is int and n>=0 for n in m["counts"].values()))
    need(type(m["quiescent"]) is bool and m["quiescent"]==all(m["counts"][k]==0 for k in QUIET) and (not require_quiet or m["quiescent"]))
    p=d/"core.sqlite";st=db_stat(p)
    with closing(sqlite3.connect(p.as_uri()+"?mode=ro",uri=True,timeout=2)) as c:
        c.execute("PRAGMA query_only=ON");c.execute("BEGIN")
        need(c.execute("PRAGMA user_version").fetchone()==(12,) and c.execute("PRAGMA quick_check").fetchall()==[("ok",)] and c.execute("PRAGMA foreign_key_check").fetchall()==[])
        image_schema(c);need(logical(c)==m["logical_sha256"] and counts(c)==m["counts"])
        yield c,m
    need(db_stat(p)==st and private_read(d/"snapshot.json",0,8192)==raw)
def main():
    mode,base,pin,dev,ino,tmp=sys.argv[1:];need(mode in ("before","after") and os.geteuid()==0 and sys.flags.optimize==0)
    b=Path(base);t=Path(tmp);identity=[int(dev),int(ino)]
    need(re.fullmatch("[0-9a-f]{64}",pin) is not None)
    if mode=="before":
        with snapshot(b,"after-07","after",pin,identity,False) as (c,m):
            need(not m["quiescent"])
            project,owner,sub,device,recipe,expiry=validate_existing(c,int(time.time()))
        prior=private_read(b/"after-07/authority/authority.json",0,65536)
        live=Path("/var/lib/montara-h43/authority/authority.json")
        need(private_read(live,pwd.getpwnam("montara-wan-core").pw_uid,65536)==prior)
        p=json.loads((t/"profile.closed").read_text())
        need(p["allowed_subjects"]==[sub] and p["db_identity"]==identity and p["ca_sha256"]==pin and p["close_at"]==0)
        with (t/"scope.closed").open("x") as f:
            json.dump({"project":project,"owner":owner,"device":device,"recipe":recipe,"credential_expiry":expiry,"logical_sha256":m["logical_sha256"]},f);f.write("\n")
        print(m["logical_sha256"])
    else:
        expected=json.loads((t/"scope.closed").read_text())
        with snapshot(b,"before-08","before",pin,identity,False) as (prior,bm),snapshot(b,"after-08","after",pin,identity,False) as (current,am):
            need(bm["logical_sha256"]==expected["logical_sha256"] and scope(prior)[:2]==(expected["project"],expected["owner"]))
            history_preserved(prior,current)
            # If preservation succeeded but export status is uncertain, still
            # preserve the sealed backup and report review rather than rollback.
            try:
                status=continuation_state(prior,current,expected)
                root=Path("/var/lib/montara-h43")
                if any(any((root/n).iterdir()) for n in ("media","work","artifacts")):status="REVIEW"
            except (ValueError,TypeError,KeyError,IndexError,sqlite3.Error):status="REVIEW"
        need(private_read(b/"before-08/authority/authority.json",0,65536)==private_read(b/"after-08/authority/authority.json",0,65536))
        with (t/"continuity-after.status").open("x") as f:f.write(status+"\n")
if __name__=="__main__":main()
PYTERMINAL
cat >"$T/snapshot.sh" <<'SNAPSHOT'
#!/bin/bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
test "$(id -u)" = 0
test "$#" = 1
T=$(dirname -- "$(realpath "$0")")
C=/etc/montara-h43; D=/var/lib/montara-h43; B=/opt/montara-h43
CORE=montara-h43-core.service; ING=montara-h43-ingress.service; RELAY=montara-h43-relay.service
MARK=/run/montara-h43-authorized; MARK2=/run/montara-h43-mtls-authorized
CU=$(id -u montara-wan-core)
LOG="$T/private.log"
closed_unit(){ test "$(systemctl show "$1" -p MainPID --value)" = 0 && test "$(systemctl show "$1" -p ActiveState --value)" = inactive; }
snapshot(){
    local mode=$1 stage pin dev ino dest u prior_digest=-
    [[ "$mode" = before || "$mode" = after ]] || return 1
    for u in "$CORE" "$ING" "$RELAY"; do closed_unit "$u" || return 1;done
    test ! -e "$MARK" && test ! -L "$MARK" && test ! -e "$MARK2" && test ! -L "$MARK2" || return 1
    local BK=/var/lib/montara-h43-backups
    # Keep H2 reserve; no directory inventory or pruning.
    test "$(df -Pm "$D" | awk 'NR==2{print $4}')" -ge 20736 || return 1
    test "$(stat -c '%u:%a' "$BK")" = 0:700 && test "$(realpath "$BK")" = "$BK" || return 1
    dest="$BK/$mode-08"
    test ! -e "$dest" && test ! -L "$dest" || return 1
    # Independent root pin, not supplied by the Core service.
    read -r pin dev ino < <(python3 -I -B - "$C/pins/authority-db.json" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1]);s=p.lstat()
assert p.resolve()==p and s.st_uid==0 and s.st_mode&0o777==0o600 and s.st_nlink==1
x=json.loads(p.read_text());print(x["client_ca_sha256"],*x["db_identity"])
PY
    ) || return 1
    [[ "$pin" =~ ^[0-9a-f]{64}$ ]] || return 1
    if [[ "$mode" = before ]]; then
        read -r prior_digest < <(python3 -I -B "$T/terminal.py" before "$BK" "$pin" "$dev" "$ino" "$T" 2>>"$LOG") || return 1
        [[ "$prior_digest" =~ ^[0-9a-f]{64}$ ]] || return 1
    fi
    stage=$(mktemp -d "$D/.h43-$mode-08.XXXXXXXX") || return 1
    chown montara-wan-core:montara-wan-core "$stage" || return 1
    local SLOT="$B/releases/5895e883e21d3cb3e59f154c832cb8e6016428a1"
    timeout 60s systemd-run --quiet --wait --collect --pipe -p User=montara-wan-core -p Group=montara-wan-core -p UMask=0077 -p NoNewPrivileges=yes -p CapabilityBoundingSet= -p AmbientCapabilities= -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes -p PrivateDevices=yes -p PrivateNetwork=yes -p RuntimeMaxSec=45s -p "InaccessiblePaths=/opt/montara-pilot /etc/montara-pilot /var/lib/montara-pilot /var/lib/montara-v2-backups /etc/montara-wan /var/lib/montara-wan /var/lib/montara-wan-backups /opt/montara-wan/releases /opt/montara-wan/inputs /opt/montara-wan/stage /etc/montara-h43/pins /etc/montara-h43/relay" -p "ReadWritePaths=$D" /usr/bin/env -i PATH="$PATH" LC_ALL=C.UTF-8 HOME=/nonexistent PYTHONDONTWRITEBYTECODE=1 "$SLOT/venv/bin/python" -I -B - "$SLOT" "$D" "$stage" "$mode" "$pin" "$dev" "$ino" "$prior_digest" <"$T/backup.py" >>"$LOG" 2>&1 || return 1
    # Seal only exact new files in the closed stage. No recursive traversal of arbitrary paths.
    python3 -I -B - "$stage" "$dest" "$CU" "$mode" >>"$LOG" 2>&1 <<'PY'
import os,sys,stat,json
from pathlib import Path
s,d=map(Path,sys.argv[1:3]);uid=int(sys.argv[3]);mode=sys.argv[4]
assert s.resolve()==s and d.parent.resolve()==d.parent and not os.path.lexists(d)
def check(p,dir):
    v=p.lstat();assert p.resolve()==p and v.st_uid==uid and stat.S_IMODE(v.st_mode)==(0o700 if dir else 0o600)
    assert stat.S_ISDIR(v.st_mode) if dir else stat.S_ISREG(v.st_mode) and v.st_nlink==1
assert set(x.name for x in s.iterdir())=={"core.sqlite","authority","snapshot.json"}
assert set(x.name for x in (s/"authority").iterdir())=={"authority.json"}
for p in (s,s/"authority"):check(p,True)
for p in (s/"core.sqlite",s/"snapshot.json",s/"authority/authority.json"):check(p,False)
m=json.loads((s/"snapshot.json").read_text())
assert m["phase"]==mode and type(m["quiescent"]) is bool
if mode=="before":
    q=m["counts"];assert m["quiescent"] is False and q["active_devices"]==q["active_credentials"]==1 and all(q[k]==0 for k in ("unsettled_jobs","running_attempts","unconfirmed_invitations"))
# Same filesystem only, new destination; original service state never changed.
assert s.stat().st_dev==d.parent.stat().st_dev
for p in (s/"core.sqlite",s/"snapshot.json",s/"authority/authority.json",s/"authority",s):
    os.chown(p,0,0,follow_symlinks=False)
os.rename(s,d)
for p in (d,d.parent,s.parent):
    fd=os.open(p,os.O_DIRECTORY|os.O_NOFOLLOW);os.fsync(fd);os.close(fd)
PY
    local rc=$?
    return "$rc"
}
snapshot "$1"
SNAPSHOT
chmod 0700 "$T/snapshot.sh"
bash -n "$T/snapshot.sh"

phase=BACKUP_BEFORE
# Bound disk use; existing H2 reserve not touched. Snapshot is tiny metadata, not media.
/bin/bash "$T/snapshot.sh" before
mark "CURRENT_DB_CLIENT_CA_REVOCATION_LEDGER_BACKUP=PASS"
mark "H43_AFTER07_STATE_EXACT=PASS"
mark "H43_R3_R2_EXISTING_LEDGER_EXACT=PASS"
# Materialize only a temporary relay config from exact installed template.
python3 -I -B - "$T" "$C" "$B" >>"$LOG" 2>&1 <<'PY'
import sys,json,hashlib,stat,subprocess
from pathlib import Path
t,c,b=map(Path,sys.argv[1:]);n=json.loads((t/"net.json").read_text())
p=Path("/opt/montara-wan/stage/recipe/nginx.conf.in")
assert p.stat().st_uid==0
assert subprocess.check_output(["git","hash-object","--no-filters",str(p)],text=True).strip()=="462b56d4af14c00e276ebe4722b16535b67d0e91"
s=p.read_text()
for k,v in {"MODULE":"/opt/montara-wan/nginx/modules/ngx_stream_module.so","RUN_DIR":"/run/montara-h43-relay","LISTEN_IP":"127.0.0.1","LISTEN_PORT":"28444","CORE_PORT":"28443"}.items():s=s.replace("@"+k+"@",v)
assert "@" not in s and (c/"relay/closed.conf").read_text()==s
assert s.count("listen 127.0.0.1:28444 backlog=16;")==1
(t/"relay.conf").write_text(s.replace("listen 127.0.0.1:28444 backlog=16;","listen "+n["dst"]+":28444 backlog=16;",1))
PY
grep -Fxq 'ExecStart=/opt/montara-wan/nginx/bin/nginx -e stderr -p /run/montara-h43-relay -c /etc/montara-h43/relay/closed.conf' "/etc/systemd/system/$RELAY"
cat >"$T/relay-dropin" <<'UNIT'
[Unit]
ConditionPathExists=/run/montara-h43-mtls-authorized
[Service]
ExecStart=
ExecStartPre=/opt/montara-wan/nginx/bin/nginx -e stderr -p /run/montara-h43-relay -c /etc/montara-h43/relay/h43-window-08.conf -t
ExecStart=/opt/montara-wan/nginx/bin/nginx -e stderr -p /run/montara-h43-relay -c /etc/montara-h43/relay/h43-window-08.conf
UNIT
cat >"$T/window.py" <<'PY'
import os,sys,json,stat
from pathlib import Path
p=Path("/etc/montara-h43/core/pilot.json");base=json.loads(Path(sys.argv[1]).read_text())
fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
with os.fdopen(fd,"rb") as f:
    s=os.fstat(f.fileno());assert stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1
    current=json.load(f)
assert dict(current,close_at=0)==base
target=int(sys.argv[2]);assert target==0 or current["close_at"]==0
q=p.with_name(".h43-window-08")
fd=os.open(q,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f:
    os.fchown(f.fileno(),s.st_uid,s.st_gid);f.write((json.dumps(dict(base,close_at=target),sort_keys=True)+"\n").encode("ascii"));f.flush();os.fsync(f.fileno())
os.replace(q,p)
fd=os.open(p.parent,os.O_DIRECTORY);os.fsync(fd);os.close(fd)
PY
# Closure helper is root-private and independently callable only by the cutoff service.
cat >"$T/close.sh" <<'CLOSE'
#!/bin/bash
set +x
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
T=$(dirname -- "$(realpath "$0")")
exec 8>"$T/close.lock"
flock -w 30 8
mode=$1
[[ "$mode" = manual || "$mode" = auto ]]
rc=0
touch "$T/closing"
# First deny even established traffic. If verification fails, still stop all named H3 services.
python3 -I -B "$T/net.py" deny || rc=1
for M in /run/montara-h43-mtls-authorized /run/montara-h43-authorized; do
    if test -e "$M" || test -L "$M"; then
        if test ! -L "$M" && cmp -s "$M" "$T/marker"; then rm -- "$M" || rc=1
        else rc=1
        fi
    fi
done
# No new invitations after edge disabled by Alfred; emergency also stops origin.
for u in montara-h43-relay.service montara-h43-ingress.service montara-h43-core.service; do
    timeout 20s systemctl stop "$u" || rc=1
done
listeners_closed=1
for u in montara-h43-relay.service montara-h43-ingress.service montara-h43-core.service; do
    test "$(systemctl show "$u" -p MainPID --value)" = 0 || listeners_closed=0
    test "$(systemctl show "$u" -p ActiveState --value)" = inactive || listeners_closed=0
done
for M in /run/montara-h43-mtls-authorized /run/montara-h43-authorized; do test ! -e "$M" && test ! -L "$M" || rc=1; done
python3 -I -B "$T/window.py" "$T/profile.closed" 0 || rc=1
python3 -I -B - <<'PY' || listeners_closed=0
import subprocess,time
ports={"28080","28443","28444","28445"}
end=time.monotonic()+8
while True:
    rows=[x.split() for x in subprocess.check_output(["ss","-H","-tan"],text=True).splitlines()]
    # TIME-WAIT is kernel teardown, not a live process/session. Other H3 live states fail.
    active=[x for x in rows if len(x)>=5 and x[0] not in ("TIME-WAIT","CLOSE") and (x[3].rsplit(":",1)[-1] in ports or x[4].rsplit(":",1)[-1] in ports)]
    if not active:break
    assert time.monotonic()<end
    time.sleep(.2)
PY
if (( listeners_closed )); then
    # Only remove the exact own UFW entry, then own two nft rules/empty set. No global reload.
    python3 -I -B "$T/net.py" retire_ufw || rc=1
    if (( rc==0 )); then python3 -I -B "$T/net.py" retire_nft || rc=1; fi
    CONF=/etc/montara-h43/relay/h43-window-08.conf
    DROP=/run/systemd/system/montara-h43-relay.service.d
    if test -e "$CONF" || test -L "$CONF"; then
        if test ! -L "$CONF" && cmp -s "$CONF" "$T/relay.conf"; then rm -- "$CONF" || rc=1;else rc=1;fi
    fi
    if test -e "$DROP" || test -L "$DROP"; then
        if test ! -L "$DROP" && cmp -s "$DROP/90-h43-08.conf" "$T/relay-dropin"; then
            rm -- "$DROP/90-h43-08.conf" && rmdir "$DROP" && systemctl daemon-reload || rc=1
        else rc=1;fi
    fi
else rc=1;fi
python3 -I -B "$T/net.py" final || rc=1
ufw status verbose >"$T/ufw.after" || rc=1
cmp -s "$T/ufw.before" "$T/ufw.after" || rc=1
test "$(realpath /opt/montara-pilot/current)" = /opt/montara-pilot/releases/66dd2e627d47 || rc=1
for u in montara-pilot-acl montara-pilot-http montara-pilot-ingress; do systemctl is-active --quiet "$u.service" || rc=1; done
# Automatic and manual closure share this lock and the exact one after snapshot.
for u in montara-wan-core.service montara-wan-ingress.service montara-wan-relay.service; do
    test "$(systemctl show "$u" -p MainPID --value)" = 0 || rc=1
    test "$(systemctl show "$u" -p ActiveState --value)" = inactive || rc=1
done
if (( rc==0 )); then
    if test ! -e "$T/backup-after.ok"; then
        if /bin/bash "$T/snapshot.sh" after; then ( set -o noclobber; echo PASS >"$T/backup-after.ok" );else rc=1;fi
    else
        test "$(cat "$T/backup-after.ok")" = PASS && test -f /var/lib/montara-h43-backups/after-08/snapshot.json || rc=1
    fi
fi
# This guard is intentionally separate from successful withdrawal and backup.
# Even nonquiescent/changed state is preserved; never restore, cancel or replay here.
if (( rc==0 )) && ! test -e "$T/history-after.status"; then
    if read -r pin dev ino < <(python3 -I -B - /etc/montara-h43/pins/authority-db.json <<'PYPIN'
import json,sys,stat
from pathlib import Path
p=Path(sys.argv[1]);s=p.lstat()
assert p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_mode&0o777==0o600 and s.st_nlink==1
x=json.loads(p.read_text());print(x["client_ca_sha256"],*x["db_identity"])
PYPIN
    ) && python3 -I -B "$T/terminal.py" after /var/lib/montara-h43-backups "$pin" "$dev" "$ino" "$T"; then
        ( set -o noclobber; echo PASS >"$T/history-after.status" )
    else
        ( set -o noclobber; echo REVIEW >"$T/history-after.status" )
    fi
fi
if [[ "$mode" = auto ]]; then
    printf 'H43_WAN_CUTOFF=%s\n' "$([[ "$rc" = 0 ]] && echo PASS || echo REVIEW)" >"$T/cutoff.report"
    printf 'H43_HISTORICAL_ROWS=%s\n' "$(cat "$T/history-after.status" 2>/dev/null || echo REVIEW)" >>"$T/cutoff.report"
    printf 'H43_EXISTING_CONTINUITY=%s\n' "$(cat "$T/continuity-after.status" 2>/dev/null || echo REVIEW)" >>"$T/cutoff.report"
    runuser -u sentinelx -- /bin/bash -c 'umask 077; set -o noclobber; cat > "$1"' _ /srv/montara-core/workspaces/efrain/h43-contabo-cutoff-08.txt < "$T/cutoff.report" || rc=1
fi
exit "$rc"
CLOSE
chmod 0700 "$T/close.sh"
bash -n "$T/close.sh"
phase=ARM_WAN
# Arm independent cutoff BEFORE any network rule or listener. Opening lock prevents race.
printf '%s\n' "h43-window-08-$(basename "$T")" >"$T/marker"
deadline=$(( $(date +%s) + 3600 ))
exec 8>"$T/close.lock"
flock -n 8
armed=1
logged systemd-run --unit="$CUT" --on-active=55min --timer-property=AccuracySec=1s /bin/bash "$T/close.sh" auto
timer=1
systemctl is-active --quiet "$CUT.timer"
logged python3 -I -B "$T/net.py" arm
mark "CUTOFF_ARMED_EMPTY_ADMISSION=PASS max_minutes=60 cutoff_minutes=55"
# No public admission yet. Temporary configuration and interlock are only for this window.
install -o root -g montara-wan-relay -m 0440 "$T/relay.conf" "$WANCONF"
mkdir -m 0755 "$DROP"
install -o root -g root -m 0644 "$T/relay-dropin" "$DROP/90-h43-08.conf"
logged systemctl daemon-reload
test "$(systemctl show "$RELAY" -p DropInPaths --value)" = "$DROP/90-h43-08.conf"
logged python3 -I -B "$T/window.py" "$T/profile.closed" "$deadline"
( set -o noclobber; cat "$T/marker" >"$MARK" )
test ! -e "$MARK2";test ! -L "$MARK2"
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
phase=OWNER_INIT_GATE
# Edge writer must permit read-only preflight and deny all project/invite/work mutations.
# Companion remains externally denied until the single attended confirmation below.
mark "H43_WEB_READY_COMPANION_DENIED=PASS"
mark "WAN_CONTROL_CLOSE_AT_EPOCH=$((deadline-600))"
mark "CORE_CLOSE_AT_EPOCH=$deadline"
export_agent "$REPORT" "$W/h43-contabo-web-ready-08.txt"
printf '\n%s\n%s\n' 'H43_WEB_READY: Alfred habilita SOLO Edge preflight aceptado; reutiliza la cuenta y el proyecto existentes. No crear proyecto ni pulsar Vincular.' 'Alfred: config schema2 existing, misma association/device/credential, nuevo cutoff real y slot format6 exacto. INIT/READY local y GET owner/project + latest/exact R3 y receta frame latest/exact R2 aceptada, sin hello/probe/invitacion/trabajo. Espera confirmacion.' >/dev/tty
# One bounded operator acknowledgement, only after Alfred/Compi verify INIT + exact readback.
# The opening lock remains bounded: this wait ends well before independent cutoff.
remaining=$((deadline-1500-$(date +%s)))
test "$remaining" -gt 0
printf '%s\n' 'Solo cuando Alfred confirme INIT/READY existing, cuenta/proyecto exactos, R3 y receta frame R2 exactas y ausencia de efectos nuevos, escribe H43_INIT_READY_NO_EFFECTS (una vez):' >/dev/tty
IFS= read -r -t "$remaining" approval </dev/tty
test "$approval" = H43_INIT_READY_NO_EFFECTS
unset approval
test "$(date +%s)" -lt "$((deadline-1500))"
test ! -e "$T/closing"
closed_unit "$RELAY"
test ! -e "$MARK2";test ! -L "$MARK2"
systemctl is-active --quiet "$CUT.timer"
# Private live read-only check after authenticated browser preflight, before mTLS.
python3 -I -B - "$T" >>"$LOG" 2>&1 <<'PY'
import json,sqlite3,sys,stat,pwd,time
from pathlib import Path
from contextlib import closing
t=Path(sys.argv[1]);p=json.loads((t/"profile.closed").read_text())
expected=json.loads((t/"scope.closed").read_text())
db=Path("/var/lib/montara-h43/db/core.sqlite")
s=db.lstat()
assert db.resolve()==db and stat.S_ISREG(s.st_mode) and s.st_uid==pwd.getpwnam("montara-wan-core").pw_uid and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and [s.st_dev,s.st_ino]==p["db_identity"]
with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True,timeout=2)) as c:
    assert c.execute("PRAGMA user_version").fetchone()==(12,)
    c.execute("PRAGMA query_only=ON");c.execute("BEGIN")
    import hashlib
    h=hashlib.sha256()
    for line in c.iterdump():h.update(line.encode("utf-8")+b"\n")
    assert h.hexdigest()==expected["logical_sha256"],"unexpected persisted effect before admission"
    assert expected["credential_expiry"]>int(time.time())+3900,"existing credential margin insufficient"
    rows=c.execute("SELECT id,owner_id,name FROM projects").fetchall()
    assert rows==[(expected["project"],expected["owner"],"H4.3 Stage ensayo físico")]
    assert c.execute("SELECT id FROM accounts").fetchall()==[(expected["owner"],)]
    assert c.execute("SELECT issuer,subject,account_id FROM oidc_identities").fetchall()==[("https://accounts.google.com",p["allowed_subjects"][0],expected["owner"])]
PY
mark "H43_OWNER_PROJECT_EXACT_READBACK=PASS"
mark "H43_AFTER07_DIGEST_UNCHANGED_BEFORE_ADMISSION=PASS"
mark "H43_INIT_READY_NO_EFFECTS_OPERATOR_CONFIRMED=PASS"
phase=UFW_EXACT
closed_unit "$RELAY"
test "$(date +%s)" -lt "$((deadline-600))"
systemctl is-active --quiet "$CUT.timer"
logged python3 -I -B "$T/net.py" allow
mark "UFW_EXACT_RULE_AND_EMPTY_BARRIER=PASS RELAY_NOT_STARTED=1"
phase=RELAY_CLOSED_GATE
cmp -s "$T/marker" "$MARK"
test "$(date +%s)" -lt "$((deadline-600))"
( set -o noclobber; cat "$T/marker" >"$MARK2" )
logged timeout 30s systemctl start "$RELAY"
# The only new actual service/bind test. UFW exact and verified; admission set remains empty.
python3 -I -B - "$T" "$RELAY" "$RU" >>"$LOG" 2>&1 <<'PY'
import sys,time,subprocess,json
from pathlib import Path
t=Path(sys.argv[1]);u,uid=sys.argv[2:]
dst=json.loads((t/"net.json").read_text())["dst"]
def run(*a):return subprocess.check_output(a,text=True).strip()
end=time.monotonic()+10
while time.monotonic()<end:
    p=int(run("systemctl","show",u,"-p","MainPID","--value"))
    local=[x.split()[3] for x in run("ss","-H","-ltn").splitlines() if len(x.split())>=5]
    if p>0 and dst+":28444" in local:break
    time.sleep(.2)
else:raise RuntimeError("relay listener not ready")
assert sorted(x for x in local if x.rsplit(":",1)[-1] in {"28080","28443","28444","28445"})==sorted(["127.0.0.1:28080","127.0.0.1:28443","127.0.0.1:28445",dst+":28444"])
s={k:v.split() for k,v in (x.split(":",1) for x in Path(f"/proc/{p}/status").read_text().splitlines() if ":" in x)}
assert s["Uid"]==[uid]*4 and s["NoNewPrivs"]==["1"] and all(int(s[k][0],16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
PY
mark "RELAY_REAL_IPV4_BIND_UID_NNP_CAP0=PASS ADMISSION_CLOSED=1"
phase=ADMIT_ONE
cmp -s "$T/marker" "$MARK"
cmp -s "$T/marker" "$MARK2"
systemctl is-active --quiet "$CUT.timer"
logged python3 -I -B "$T/net.py" open "$deadline"
mark "WAN_IPV4_SINGLE_SOURCE_TIMEOUT=PASS"
# Same cutoff already published at web-ready; do not extend or reissue.
flock -u 8
mark "H43_WAN_READY=PASS"
export_agent "$REPORT" "$READY"
ready=1
phase=ATTENDED_WAN
printf '\n%s\n%s\n%s\n' 'H43_WAN_READY=PASS: Alfred habilita solo operaciones autorizadas; existing misma asociacion y dispositivo, hello/restore R3 y reabrir latest R2 exacta sin guardar. ui-flow-v2 consentimiento fresco y cierre cualificado; solo un export autorizado.' 'Antes del cierre: recibo/MP4 local y conciliacion si disponible; preservar vinculo/credencial, Alfred edge off; Ctrl+C UNA VEZ. No cancelar/revocar por rutina.' 'Si fallo, cambio IP o incertidumbre: Ctrl+C de emergencia, no reabrir ni repetir intento.' >/dev/tty
# No reliance on read/Enter (the accepted #71 session required INT).
# At 50 min normal attended window stops; independent timer at 55, Core absolute 60.
while (( $(date +%s) < deadline-600 )); do
    if test -e "$T/closing"; then mark "INDEPENDENT_CUTOFF_OBSERVED";exit 1;fi
    sleep 2
done
mark "ATTENDED_WINDOW_TIMEOUT"
exit 1
