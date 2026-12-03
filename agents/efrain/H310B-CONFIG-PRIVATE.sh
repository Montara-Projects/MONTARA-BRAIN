#!/bin/bash
# BRAIN #70: final private configuration only. No listener, tunnel or public admission.
set +x
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset BASH_ENV ENV PYTHONPATH PYTHONHOME LD_PRELOAD LD_LIBRARY_PATH
test "$(id -u)" = 0
test "$#" = 0
B=/opt/montara-wan
C=/etc/montara-wan
D=/var/lib/montara-wan
BK=/var/lib/montara-wan-backups
W=/srv/montara-core/workspaces/efrain
PIN=fb3300667e01f54742ccc1f0d41cbcfa9fbc1ec4
SLOT="$B/releases/$PIN"
PYEXE="$SLOT/venv/bin/python"
CORE=montara-wan-core
RELAY=montara-wan-relay
INGRESS=montara-wan-ingress
TABLE=montara_wan_h310b
WEB_PORT=28080
CORE_PORT=28443
RELAY_PORT=28444
METRICS_PORT=28445
SERVICE_NAME=montara-wan-pilot.invalid
ENVIRONMENT=montara-wan-h310b
# Hashes of exact H3 Cloudflare metadata, NOT token/secret hashes or actual identifiers.
ORIGIN_SHA=c4aaf141b44828aa17fd431f5b2472129787ce92b70b8be4bce49bbbffa5a612
TUNNEL_SHA=ff75ac4fc0aadc7e988754a641e3a9e6b58365f79abb578bc766d9054fed824a
ACCOUNT_SHA=3371812105662bfaeda95032f975ea1d14fc6c0d1efa8fbe21d107a54e0c4c09
AUD_SHA=60339132646e65cb7d7c02e7cd85c89764df382f6779a3c5de762b69021b72e9
CF_SHA=56f13335143ec0e22772963290683a84a04114a35ec64cbc794a4d39ff9bb8cf
CF_OLD=/opt/montara-pilot/ingress/cloudflared
RESULT="$W/h310b-config-result-01.txt"
PUBLIC_CLIENT="$W/h310b-client-ca-public-01.pem"
PUBLIC_SERVER="$W/h310b-server-ca-public-01.pem"
T=$(mktemp -d /root/montara-h310b-config.XXXXXXXX)
REPORT="$T/report.txt"
LOG="$T/private.log"
phase=GUARDS
mark(){ printf '%s\n' "$*" | tee -a "$REPORT"; }
logged(){ "$@" >>"$LOG" 2>&1; }
as_core(){ runuser -u "$CORE" -- env -i PATH="$PATH" LC_ALL=C.UTF-8 HOME=/nonexistent PYTHONDONTWRITEBYTECODE=1 "$@"; }
export_agent(){
    runuser -u sentinelx -- /bin/bash -c 'umask 077; set -o noclobber; cat > "$1"' _ "$2" < "$1"
}
finish(){
    local rc=$?
    trap - EXIT
    set +e
    if (( rc )); then
        mark "H310B_CONFIG=STOP phase=$phase rc=$rc"
        mark "PRESERVE_PARTIAL_NO_RETRY=YES NO_ACTIVATION_REQUESTED=1"
    fi
    if ! export_agent "$REPORT" "$RESULT"; then
        mark "RESULT_EXPORT=FAIL_SEND_TERMINAL_MARKERS"
        rc=1
    fi
    exit "$rc"
}
trap finish EXIT
mark "H310B_CONFIG_BEGIN"
# Minimal changed-state guards. The installation/gate PASS is not repeated.
test -x "$PYEXE"
test "$(realpath /opt/montara-pilot/current)" = /opt/montara-pilot/releases/66dd2e627d47
for u in montara-pilot-acl montara-pilot-http montara-pilot-ingress; do systemctl is-active --quiet "$u.service"; done
for u in "$CORE.service" "$RELAY.service"; do
    test "$(systemctl show "$u" -p LoadState --value)" = loaded
    test "$(systemctl show "$u" -p ActiveState --value)" = inactive
    test "$(systemctl show "$u" -p UnitFileState --value)" = static
    test "$(systemctl show "$u" -p MainPID --value)" = 0
done
test "$(systemctl show "$INGRESS.service" -p LoadState --value)" = not-found
for p in "$C/ingress" "$C/pins" "$B/ingress" "/etc/systemd/system/$INGRESS.service" "/run/systemd/system/$INGRESS.service" /run/montara-wan-authorized "$D/authority" "$RESULT" "$PUBLIC_CLIENT" "$PUBLIC_SERVER"; do
    test ! -e "$p" && test ! -L "$p"
done
test "$(stat -c %u "$SLOT/manifest.json")" = 0
printf '%s  %s\n' 4345f35034d5550bfe86e361417a2e15f04666565af18e28438044ebb94712b7 "$SLOT/manifest.json" | sha256sum -c --status
test "$(stat -c %u "$CF_OLD")" = 0
test "$(realpath "$CF_OLD")" = "$CF_OLD"
printf '%s  %s\n' "$CF_SHA" "$CF_OLD" | sha256sum -c --status
CU=$(id -u "$CORE"); IU=$(id -u "$INGRESS"); RU=$(id -u "$RELAY")
test "$CU" != 0 && test "$IU" != 0 && test "$RU" != 0
test "$CU" != "$IU" && test "$CU" != "$RU" && test "$IU" != "$RU"
for a in "$CORE" "$INGRESS" "$RELAY"; do test "$(id -Gn "$a")" = "$a"; done
test -z "$(find "$C/core" -mindepth 1 -print -quit)"
test -z "$(find "$D/db" -mindepth 1 -print -quit)"
test -z "$(find "$BK" -mindepth 1 -print -quit)"
test "$(timedatectl show -p NTPSynchronized --value)" = yes
nft -s -j -n list ruleset >"$T/nft.before"
nft -j -n list table inet "$TABLE" >"$T/guard.before"
python3 -I -B - "$T/guard.before" "$METRICS_PORT" "$WEB_PORT" "$CORE_PORT" "$RELAY_PORT" "$IU" "$RU" >>"$LOG" 2>&1 <<'PY'
import json,re,subprocess,sys
arr=json.load(open(sys.argv[1]))["nftables"]
chains=[x["chain"] for x in arr if "chain" in x]; rules=[x["rule"] for x in arr if "rule" in x]
assert {(c["name"],c["hook"],c["prio"],c["policy"]) for c in chains}=={("local_input","input",-10,"accept"),("local_output","output",-10,"accept")}
i=[r for r in rules if r["chain"]=="local_input"];o=[r for r in rules if r["chain"]=="local_output"]
assert len(i)==1 and len(o)==6 and "drop" in i[0]["expr"][-1]
# Confirm current private restriction and exact relay/ingress UID context, without reading H2 rules.
assert [next(k for k in ("reject","accept") if k in r["expr"][-1]) for r in o]==["reject","reject","reject","accept","accept","reject"]
def matches(r):return [e["match"] for e in r["expr"] if "match" in e]
def contains(r,left,right,op="=="):
    return any(m["left"]==left and m["right"]==right and m["op"]==op for m in matches(r))
ports=list(map(int,sys.argv[3:6]));iu,ru=map(int,sys.argv[6:8])
assert contains(i[0],{"meta":{"key":"iifname"}},"lo","!=")
assert any(m["left"]=={"payload":{"protocol":"tcp","field":"dport"}} and set(m["right"]["set"])==set(ports) for m in matches(i[0]))
for r,p,u in zip(o[:3],ports,(iu,ru,0)):
    assert contains(r,{"payload":{"protocol":"tcp","field":"dport"}},p)
    assert contains(r,{"meta":{"key":"oifname"}},"lo")
    assert any(m["left"]=={"meta":{"key":"skuid"}} and m["op"]=="!=" and (m["right"]==0 if u==0 else set(m["right"]["set"])=={0,u}) for m in matches(r))
assert contains(o[-1],{"meta":{"key":"skuid"}},ru)
s=subprocess.check_output(["ss","-H","-tan"],text=True)
reserved={int(sys.argv[2]),*ports}
assert not any(int(m.group(1)) in reserved for line in s.splitlines() if len(line.split())>=5 for m in [re.search(r":(\d+)$",line.split()[3])] if m)
q=subprocess.check_output(["systemctl","list-sockets","--all","--no-pager","--no-legend"],text=True)
assert not any(re.search(r":"+str(p)+r"(?:\s|$)",q) for p in reserved)
PY
# Confirm exact existing relay configuration matches set A; do not modify it.
grep -Fq "listen 127.0.0.1:$RELAY_PORT backlog=16;" "$C/relay/nginx.conf"
grep -Fq "proxy_pass 127.0.0.1:$CORE_PORT;" "$C/relay/nginx.conf"
ufw status verbose >"$T/ufw.before"
grep -qx 'Status: active' "$T/ufw.before"
mark "INSTALLED_SLOT_AND_CLOSED_H3=PASS"
phase=PRIVATE_INPUTS
# Only two human inputs: downloaded H3 Web OAuth JSON and the existing H3 tunnel token.
# Neither appears in argv, stdout, shell history, workspace or GitHub.
python3 -I -B - "$C" "$D" "$CORE" "$INGRESS" "$ORIGIN_SHA" "$ACCOUNT_SHA" "$TUNNEL_SHA" "$AUD_SHA" "$SERVICE_NAME" "$ENVIRONMENT" "$WEB_PORT" "$CORE_PORT" "$RELAY_PORT" >>"$LOG" 2>&1 <<'PY'
import os,sys,json,base64,hashlib,stat,termios,pwd,re,tomllib,shlex
from pathlib import Path
from urllib.parse import urlsplit
c,d=map(Path,sys.argv[1:3])
core,ingress,oh,ah,th,auh,name,environment,wp,cp,rp=sys.argv[3:]
cu=pwd.getpwnam(core);iu=pwd.getpwnam(ingress)
def sha(v):return hashlib.sha256(v.encode("ascii")).hexdigest()
def unique(pairs):
    out={}
    for k,v in pairs:
        assert k not in out
        out[k]=v
    return out
def read_file(p,owner,mode=0o600,group=None,limit=65536):
    assert p.resolve()==p
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        assert stat.S_ISREG(s.st_mode) and s.st_uid==owner and stat.S_IMODE(s.st_mode)==mode and (group is None or s.st_gid==group) and s.st_nlink==1 and 0<s.st_size<=limit
        raw=f.read(limit+1);assert len(raw)==s.st_size
    return raw
def private_dir(p,uid):
    s=p.lstat()
    assert p.resolve()==p and stat.S_ISDIR(s.st_mode) and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o700
def put(p,raw,uid,gid):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        os.fchown(f.fileno(),uid,gid);f.write(raw);f.flush();os.fsync(f.fileno())
def mkdir(p,uid,gid):
    p.mkdir(mode=0o700);os.chown(p,uid,gid);private_dir(p,uid)
def hidden(prompt,parse,maxbytes):
    fd=os.open("/dev/tty",os.O_RDWR|os.O_NOCTTY)
    old=termios.tcgetattr(fd)
    new=list(old);new[3]&=~(termios.ECHO|termios.ECHONL)
    try:
        termios.tcsetattr(fd,termios.TCSAFLUSH,new)
        os.write(fd,prompt.encode("utf-8"))
        raw=b""
        with os.fdopen(os.dup(fd),"rb",buffering=0) as f:
            while len(raw)<maxbytes:
                line=f.readline(maxbytes-len(raw)+1)
                if not line:raise ValueError("input incomplete")
                raw+=line
                if len(raw)>maxbytes:raise ValueError("input too large")
                try: result=parse(raw.decode("utf-8"))
                except json.JSONDecodeError:
                    if not line.strip():raise ValueError("JSON incompleto") from None
                    continue
                return result
        raise ValueError("input incomplete")
    finally:
        termios.tcsetattr(fd,termios.TCSADRAIN,old);os.write(fd,b"\n");os.close(fd)
# Read only the historical allowlist and TOML, never H2 DB, token or OAuth secret.
for p in (c/"core",d,d/"db",d/"media",d/"work",d/"artifacts"):
    private_dir(p,cu.pw_uid)
assert not any((c/"core").iterdir()) and not any((d/"db").iterdir())
h2=Path("/etc/montara-pilot")
h2gid=pwd.getpwnam("montara-pilot").pw_gid
old=tomllib.loads(read_file(h2/"core.toml",0,mode=0o640,group=h2gid).decode("utf-8"))
subs=read_file(h2/"allowed-subjects",0).decode("ascii").splitlines()
assert len(subs)==4 and len(set(subs))==4 and all(re.fullmatch(r"[\x21-\x7e]{1,255}",s) for s in subs)
assert old["pilot"]["allowed_subjects"]==subs
assert old["oidc"]["issuer"]=="https://accounts.google.com"
# #32 original two verified subjects, then append-only +2. Reuse whole first cohort;
# no assertion which individual is primary, no email-to-sub inference.
selected=subs[:2]
j=hidden("Pega el JSON completo del cliente Web Montara WAN Pilot (oculto) y pulsa Enter: ",lambda s:json.loads(s,object_pairs_hook=unique),65536)
assert type(j) is dict and set(j)=={"web"} and type(j["web"]) is dict
web=j["web"];cid=web["client_id"];secret=web["client_secret"]
assert isinstance(cid,str) and re.fullmatch(r"[A-Za-z0-9._-]{1,480}\.apps\.googleusercontent\.com",cid)
assert cid!=old["oidc"]["client_id"]
assert isinstance(secret,str) and re.fullmatch(r"[\x21-\x7e]{1,4096}",secret)
assert web["auth_uri"] in ("https://accounts.google.com/o/oauth2/auth","https://accounts.google.com/o/oauth2/v2/auth")
assert web["token_uri"]=="https://oauth2.googleapis.com/token"
uris=web["redirect_uris"];assert isinstance(uris,list) and len(uris)==1
uri=uris[0];assert isinstance(uri,str) and uri.endswith("/auth/callback")
origin=uri[:-len("/auth/callback")]
assert re.fullmatch(r"https://montara-wan-pilot\.[a-z0-9-]+\.workers\.dev",origin) and sha(origin)==oh
assert old["oidc"]["public_origin"]!=origin
def parse_token(raw):
    s=raw.strip()
    if s.startswith(("sudo cloudflared ","cloudflared ")):
        parts=shlex.split(s)
        if parts and parts[0]=="sudo":parts=parts[1:]
        assert len(parts)==4 and parts[:3]==["cloudflared","service","install"]
        s=parts[3]
    assert re.fullmatch(r"[A-Za-z0-9_+/\-=]{20,8192}",s)
    try:obj=json.loads(base64.b64decode(s+"="*((-len(s))%4),altchars=b"-_",validate=True),object_pairs_hook=unique)
    except (ValueError,UnicodeError):raise ValueError("invalid tunnel token") from None
    assert isinstance(obj,dict) and set(obj)=={"a","t","s"}
    assert all(isinstance(obj[k],str) for k in obj) and obj["s"]
    assert sha(obj["a"])==ah and sha(obj["t"])==th
    return s
token=hidden("Pega solo el token del tunel H3 montara-wan-pilot (oculto) y pulsa Enter: ",parse_token,8192)
# All inputs validated before creating any final configuration.
mkdir(c/"ingress",iu.pw_uid,iu.pw_gid)
mkdir(c/"pins",0,0)
put(c/"core/client-secret",(secret+"\n").encode("ascii"),cu.pw_uid,cu.pw_gid)
put(c/"ingress/token",(token+"\n").encode("ascii"),iu.pw_uid,iu.pw_gid)
sections={
"http":{"port":int(wp)},
"storage":{"sqlite_path":str(d/"db/core.sqlite"),"media_root":str(d/"media"),"workspace_root":str(d/"work"),"artifact_root":str(d/"artifacts")},
"oidc":{"issuer":"https://accounts.google.com","authorization_endpoint":"https://accounts.google.com/o/oauth2/v2/auth","token_endpoint":"https://oauth2.googleapis.com/token","jwks_uri":"https://www.googleapis.com/oauth2/v3/certs","client_id":cid,"client_secret_file":str(c/"core/client-secret"),"public_origin":origin}}
toml="\n".join("["+k+"]\n"+"\n".join(n+" = "+json.dumps(v,ensure_ascii=True) for n,v in a.items())+"\n" for k,a in sections.items())
assert tomllib.loads(toml)==sections
put(c/"core/core.toml",toml.encode("ascii"),cu.pw_uid,cu.pw_gid)
profile={"environment":environment,"allowed_subjects":selected,"authority_dir":str(d/"authority"),"ca_sha256":"","client_ca":str(c/"core/client-ca.pem"),"server_cert":str(c/"core/server-leaf.pem"),"server_key":str(c/"core/server-leaf.key"),"service_name":name,"service_port":int(rp),"remote_port":int(cp),"db_identity":None,"close_at":0}
put(c/"core/pending-profile.json",(json.dumps(profile,sort_keys=True)+"\n").encode("ascii"),cu.pw_uid,cu.pw_gid)
put(c/"pins/cloudflare.json",(json.dumps({"origin_sha256":oh,"account_sha256":ah,"tunnel_sha256":th,"access_aud_sha256":auh},sort_keys=True)+"\n").encode("ascii"),0,0)
PY
mark "H3_OAUTH_CALLBACK_DISTINCT_AND_TUNNEL_PIN=PASS"
mark "H2_ORIGINAL_VERIFIED_COHORT_REUSED=PASS count=2"
phase=AUTHORITIES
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
ca_name=name("Montara WAN pilot server CA")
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
profile["close_at"]=now+5400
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
as_core "$PYEXE" -I -B "$SLOT/experiments/remote_h39_pilot/core_start.py" --config "$C/core/core.toml" --profile "$C/core/pilot.json" initialize >"$T/init.json" 2>>"$LOG"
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
from core_start import settings,compose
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
    assert src.execute("PRAGMA user_version").fetchone()==(10,)
    assert src.execute("PRAGMA quick_check").fetchall()==[("ok",)]
    assert src.execute("PRAGMA foreign_key_check").fetchall()==[]
    with sqlite3.connect(initial/"core.sqlite") as dst:
        src.backup(dst)
        assert dst.execute("PRAGMA user_version").fetchone()==(10,)
        assert dst.execute("PRAGMA quick_check").fetchall()==[("ok",)]
        assert dst.execute("PRAGMA foreign_key_check").fetchall()==[]
after=db.stat();assert [after.st_dev,after.st_ino]==profile["db_identity"]
assert all(not any((d/n).iterdir()) for n in ("media","work","artifacts"))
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
mark "INSTALLED_CORE_PRIVATE_COMPOSE_SCHEMA10_TLS_CONTEXT=PASS SERVE=NOT_RUN"
mark "INITIAL_CA_DB_BACKUP_AND_CLOSED_PROFILE=PASS"
phase=INGRESS_CONFIG
# Reuse exact already-installed cloudflared bytes. No install/upgrade or network.
install -d -o root -g "$INGRESS" -m 0750 "$B/ingress"
install -o root -g "$INGRESS" -m 0550 "$CF_OLD" "$B/ingress/cloudflared"
printf '%s  %s\n' "$CF_SHA" "$B/ingress/cloudflared" | sha256sum -c --status
runuser -u "$INGRESS" -- "$B/ingress/cloudflared" --version >"$T/cloudflared-version" 2>>"$LOG"
grep -Fq '2026.11.2' "$T/cloudflared-version"
runuser -u "$INGRESS" -- "$B/ingress/cloudflared" tunnel run --help >"$T/cloudflared-help" 2>>"$LOG"
grep -q -- '--token-file' "$T/cloudflared-help"
cat >"/etc/systemd/system/$INGRESS.service" <<UNIT
[Unit]
Description=Montara H3 independent private HTTPS outbound connector (attended)
After=network-online.target $CORE.service
Requisite=$CORE.service
StopPropagatedFrom=$CORE.service
ConditionPathExists=/run/montara-wan-authorized
ConditionPathExists=$C/ingress/token
[Service]
Type=exec
User=$INGRESS
Group=$INGRESS
Environment=HOME=/nonexistent
ExecStart=$B/ingress/cloudflared tunnel --no-autoupdate --protocol quic --metrics 127.0.0.1:$METRICS_PORT --loglevel error run --token-file $C/ingress/token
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
InaccessiblePaths=/opt/montara-pilot /etc/montara-pilot /var/lib/montara-pilot /var/lib/montara-v2-backups /etc/montara-pilot-ingress $D $BK $C/core $C/pins $C/relay $B/python $B/releases $B/inputs $B/stage
MemoryMax=512M
CPUQuota=50%
TasksMax=128
StandardOutput=null
StandardError=null
UNIT
chmod 0644 "/etc/systemd/system/$INGRESS.service"
# Exclusive new metrics restrictions in the existing H3 table. No input allowance.
cat >"$T/metrics.nft" <<NFT
add rule inet $TABLE local_input iifname != "lo" tcp dport $METRICS_PORT counter drop
add rule inet $TABLE local_output oifname "lo" tcp dport $METRICS_PORT meta skuid != 0 counter reject
NFT
logged nft -c -f "$T/metrics.nft"
logged nft -f "$T/metrics.nft"
logged systemd-analyze verify "/etc/systemd/system/$INGRESS.service"
logged systemctl daemon-reload
mark "REUSED_CLOUDFLARED_AND_INACTIVE_INGRESS_UNIT=PASS"
phase=FINAL_CLOSED_GATE
for u in "$CORE.service" "$RELAY.service" "$INGRESS.service"; do
    test "$(systemctl show "$u" -p LoadState --value)" = loaded
    test "$(systemctl show "$u" -p ActiveState --value)" = inactive
    test "$(systemctl show "$u" -p MainPID --value)" = 0
    test "$(systemctl show "$u" -p UnitFileState --value)" = static
done
test ! -e /run/montara-wan-authorized && test ! -L /run/montara-wan-authorized
test "$(realpath /opt/montara-pilot/current)" = /opt/montara-pilot/releases/66dd2e627d47
for u in montara-pilot-acl montara-pilot-http montara-pilot-ingress; do systemctl is-active --quiet "$u.service"; done
ufw status verbose >"$T/ufw.after"; cmp -s "$T/ufw.before" "$T/ufw.after"
nft -s -j -n list ruleset >"$T/nft.after"
python3 -I -B - "$T/nft.before" "$T/nft.after" "$TABLE" "$C" "$D" "$WEB_PORT" "$CORE_PORT" "$RELAY_PORT" "$METRICS_PORT" >>"$LOG" 2>&1 <<'PY'
import sys,json,subprocess,os,hashlib,ssl
from pathlib import Path
def groups(p):
    arr=json.load(open(p))["nftables"];own=[];other=[]
    for o in arr:
        if "metainfo" in o:continue
        k,v=next(iter(o.items()))
        target=v.get("table")==sys.argv[3] or (k=="table" and v.get("name")==sys.argv[3])
        (own if target else other).append(o)
    return own,other
a,x=groups(sys.argv[1]);b,y=groups(sys.argv[2])
assert x==y
# Only two new rules, all original H3 rules and chains unchanged.
assert len(b)==len(a)+2
a_rules=[o["rule"] for o in a if "rule" in o];b_rules=[o["rule"] for o in b if "rule" in o]
assert [o for o in a if "rule" not in o]==[o for o in b if "rule" not in o]
for ch in ("local_input","local_output"):
    old=[r for r in a_rules if r["chain"]==ch];new=[r for r in b_rules if r["chain"]==ch]
    assert new[:-1]==old
    assert "drop" in new[-1]["expr"][-1] if ch=="local_input" else "reject" in new[-1]["expr"][-1]
c,d=map(Path,sys.argv[4:6]);p=json.loads((c/"core/pilot.json").read_text());pin=json.loads((c/"pins/authority-db.json").read_text())
s=(d/"db/core.sqlite").stat()
assert p["close_at"]==0 and p["db_identity"]==pin["db_identity"]==[s.st_dev,s.st_ino] and p["ca_sha256"]==pin["client_ca_sha256"]
auth=json.loads((c/"pins/authority-ca.json").read_text())
assert all(auth[k]==pin[k] for k in ("client_ca_sha256","server_ca_sha256","server_leaf_sha256"))
assert not os.path.lexists(c/"core/server-ca-transient.key")
def sha(f):return hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read_text("ascii"))).hexdigest()
assert sha(c/"core/client-ca.pem")==pin["client_ca_sha256"] and sha(c/"core/server-ca.pem")==pin["server_ca_sha256"]
ports=set(sys.argv[6:])
out=subprocess.check_output(["ss","-H","-ltn"],text=True)
assert not any(line.split()[3].rsplit(":",1)[-1] in ports for line in out.splitlines() if len(line.split())>=5)
PY
mark "H2_SERVICES_SLOT_UFW_EXISTING_RULES=PASS"
mark "H3_STATIC_INACTIVE_NO_LISTENERS=PASS"
# Export ONLY public trust anchors and their fingerprints, not leaf private key, issuer or token.
export_agent "$C/core/client-ca.pem" "$PUBLIC_CLIENT"
export_agent "$C/core/server-ca.pem" "$PUBLIC_SERVER"
python3 -I -B - "$C" "$REPORT" <<'PY'
import json,sys
from pathlib import Path
p=json.loads((Path(sys.argv[1])/"pins/authority-db.json").read_text())
lines=["CLIENT_CA_PUBLIC_SHA256="+p["client_ca_sha256"],"SERVER_CA_PUBLIC_SHA256="+p["server_ca_sha256"]]
with open(sys.argv[2],"a") as f:
    for s in lines:print(s,flush=True);f.write(s+"\n")
PY
mark "PUBLIC_ANCHORS_EXPORTED=PASS PRIVATE_KEYS_EXPORTED=0"
mark "OAUTH_REAL_LOGIN=NOT_RUN TUNNEL_CONNECTED=0 SERVE=NOT_RUN PUBLIC_OPEN=0 AV=0"
mark "H310B_CONFIG=PASS"
