#!/usr/bin/env python3
"""H44 diagnostic only. No product startup, state mutation or proof issuance."""
import argparse
import base64
import collections
import contextlib
import fcntl
import hashlib
import http.server
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

MAX = 256
SECONDS = 540
SENTINEL = "192.0.2.1"
MARK = Path("/run/montara-h43-authorized")
MTLS = Path("/run/montara-h43-mtls-authorized")
ING = "montara-h43-ingress.service"
ING_FILE = Path("/etc/systemd/system")/ING
PREVIOUS_SHA = "c9dda21f94a3116d0265bdc1eeaae4ef35d9370f7e3d1af9fbcd35bffc18d232"
TOKEN_PATH = Path("/etc/montara-wan/ingress/token")
ING_DONOR = """[Unit]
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
"""
CORE = "montara-h43-core.service"
RELAY = "montara-h43-relay.service"
LOCK = Path("/run/lock/montara-wan-web.lock")
C = Path("/etc/montara-h43")
PIN = C/"pins/h44-release.json"
DRAFT_SHA = "db30e012dd9090b18eb10ae44ff61a1bfdea26b73571e4bc3fe74f2161c4fe42"
CANDIDATE = "6e2831c887dd4d347784a53fb034d4baf7ae508cbb1d4b9483152d6b9070087c"
EDGE_SHA = "a5eb804aedb6fcc87e9ec039ae9f27d45e23b7522e0318b0097c9c7694a626d2"
ENV = {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","HOME":"/nonexistent"}
BLOCKED = ("/etc/montara-h43","/etc/montara-wan","/var/lib","/opt","/home","/root","/run/montara-h44-admission")

def need(ok):
    if not ok:
        raise RuntimeError("H44_DIAGNOSTIC_STOP")

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def encode(v):
    return json.dumps(v, sort_keys=True, separators=(",",":")).encode()

def nonce_ok(v):
    return type(v) is str and re.fullmatch(r"[a-f0-9]{32}",v) is not None

def global_ipv4(v):
    try:
        x=ipaddress.IPv4Address(v)
        return str(x)==v and x.is_global and not x.is_multicast and not x.is_reserved and not x.is_loopback
    except (ValueError,TypeError):
        return False

def classify(raw, h, nonce, origin):
    """Pure bounded classifier. Never include a header value or address in output."""
    out={"kind":"unexpected","nonce_match":False,"origin_match":False,
         "ipv4_global":False,"sentinel_replaced":False,"inert_header_absent":False,
         "cookie_absent":False,"access_headers_absent":False}
    def one(name):
        values=h.get_all(name,[])
        return values[0] if len(values)==1 else None
    out["origin_match"]=one("Origin")==origin
    v=one("X-Montara-Admission-IPv4")
    out["ipv4_global"]=global_ipv4(v)
    out["sentinel_replaced"]=out["ipv4_global"] and v!=SENTINEL
    out["inert_header_absent"]=not h.get_all("X-Montara-Diagnostic-Inert",[])
    out["cookie_absent"]=not h.get_all("Cookie",[])
    out["access_headers_absent"]=not any(h.get_all(k,[]) for k in (
        "Cf-Access-Jwt-Assertion","Cf-Access-Client-Id","Cf-Access-Client-Secret","Authorization"))
    try:
        def unique(pairs):
            obj=dict(pairs)
            need(len(obj)==len(pairs))
            return obj
        body=json.loads(raw.decode("utf-8"),object_pairs_hook=unique)
        if type(body) is dict and set(body)=={"probe","nonce"} and body["probe"] in ("direct","worker"):
            out["kind"]=body["probe"]
            out["nonce_match"]=body["nonce"]==nonce
    except (ValueError,RuntimeError,UnicodeError,TypeError):
        pass
    return out

def page(nonce):
    # Browser carries its own Access session; never reads or exports its credentials.
    script="""const n="""+json.dumps(nonce)+""";
const button=document.getElementById('go'), out=document.getElementById('result');
button.onclick=async(e)=>{
 if(!e.isTrusted||document.visibilityState!=='visible'||!document.hasFocus())return;
 button.disabled=true;
 try{
  document.cookie='montara_diagnostic_inert=1; Path=/; Secure; SameSite=Strict; Max-Age=60';
  if(!globalThis.cookieStore||(await cookieStore.get('montara_diagnostic_inert'))?.value!=='1')throw Error();
  const r=await fetch('/api/companion/admission',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',
   headers:{'Content-Type':'application/json','X-Montara-Admission-IPv4':'192.0.2.1','X-Montara-Diagnostic-Inert':'1'},
   body:JSON.stringify({probe:'direct',nonce:n})});
  const v=await r.json();
  out.textContent=r.ok&&v.result==='DIAG_DIRECT_OBSERVED'?'DIRECT_OBSERVED: consultar reporte root':'STOP: resultado no acreditado';
 }catch{out.textContent='STOP: conservar evidencia, no repetir';}
 finally{document.cookie='montara_diagnostic_inert=; Path=/; Secure; SameSite=Strict; Max-Age=0';}
};"""
    html=("<!doctype html><html lang='es'><meta charset='utf-8'><title>Montara diagnóstico</title>"
          "<h1>Prueba aislada de ingreso</h1><p>No se ejecutará Core ni se transferirán medios.</p>"
          "<button id='go'>Realizar única comprobación directa</button><p id='result' role='status'></p>"
          "<script>"+script+"</script></html>").encode()
    csp="default-src 'none'; script-src 'sha256-"+base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()+"'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    return html,csp

class Receiver(http.server.HTTPServer):
    allow_reuse_address=False
    def __init__(self, nonce, origin, deadline):
        self.nonce,self.origin,self.deadline=nonce,origin,deadline
        self.sequence=0
        super().__init__(("127.0.0.1",28080),Handler)
    def get_request(self):
        sock,peer=super().get_request()
        sock.settimeout(2)
        self.event("connection")
        return sock,peer
    def handle_error(self,*_):
        print("DIAG_EVENT_ERROR",flush=True)
    def event(self,kind,**fields):
        self.sequence+=1
        print("DIAG_EVENT "+encode({"seq":self.sequence,"kind":kind,**fields}).decode(),flush=True)

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    server_version="Diagnostic"
    sys_version=""
    def log_message(self,*_):
        pass
    def log_request(self,*_):
        pass
    def log_error(self,*_):
        self.server.event("unexpected")
    def reply(self,status,raw=b"",content_type="application/json",csp="default-src 'none'"):
        self.close_connection=True
        self.send_response_only(status)
        self.send_header("Content-Type",content_type)
        self.send_header("Content-Length",str(len(raw)))
        self.send_header("Cache-Control","private, no-store")
        self.send_header("Content-Security-Policy",csp)
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","no-referrer")
        self.end_headers()
        if raw and self.command!="HEAD":
            self.wfile.write(raw)
    def parse_request(self):
        if not super().parse_request():return False
        if len(list(self.headers.items()))>40 or sum(len(k)+len(v) for k,v in self.headers.items())>8192:
            self.server.event("unexpected");self.reply(400);return False
        return True
    def send_error(self,code,*_args,**_kwargs):
        self.server.event("unexpected")
        self.reply(400,b'{"result":"DENIED"}')
    def expired(self):
        return time.time()>=self.server.deadline
    def do_GET(self):
        if self.expired() or self.path!="/health":
            self.server.event("unexpected")
            self.reply(404);return
        self.server.event("health")
        raw,csp=page(self.server.nonce)
        self.reply(200,raw,"text/html; charset=utf-8",csp)
    def do_POST(self):
        h=self.headers
        lens=h.get_all("Content-Length",[])
        types=h.get_all("Content-Type",[])
        if (self.expired() or self.path!="/api/companion/admission" or len(lens)!=1
            or re.fullmatch(r"[1-9][0-9]{0,2}",lens[0]) is None or int(lens[0])>MAX
            or types!=["application/json"] or h.get_all("Transfer-Encoding",[])):
            self.server.event("unexpected");self.reply(400);return
        raw=self.rfile.read(int(lens[0]))
        if len(raw)!=int(lens[0]):
            self.server.event("unexpected");self.reply(400);return
        row=classify(raw,h,self.server.nonce,self.server.origin)
        kind=row.pop("kind")
        self.server.event(kind,**row)
        ok=kind=="direct" and all(row.values())
        self.reply(200 if ok else 403,encode({"result":"DIAG_DIRECT_OBSERVED" if ok else "DENIED"}))

def receive(nonce,origin,deadline):
    need(os.geteuid()!=0 and nonce_ok(nonce) and time.time()<deadline)
    # Access to protected state must actually fail; no contents read.
    for path in BLOCKED:
        try:
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        except (PermissionError,FileNotFoundError):
            continue
        else:
            os.close(fd);raise RuntimeError("SANDBOX_STOP")
    with Receiver(nonce,origin,deadline) as server:
        server.timeout=.25
        print("DIAG_RECEIVER_READY",flush=True)
        while time.time()<deadline:
            server.handle_request()

def run(*a,timeout=15,check=True):
    return subprocess.run(a,env=ENV,timeout=timeout,check=check,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
def active(unit):
    return run("systemctl","is-active","--quiet",unit,check=False).returncode==0
def rootfile(p):
    s=p.lstat()
    need(p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o022)
    return p.read_bytes()
def newfile(p,raw):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
def write_json(p,v):
    newfile(p,encode(v))
def trusted_ops(ops):
    # Check every byte against the accepted root pin before importing anything.
    pin=json.loads(rootfile(PIN))
    need(pin["candidate_sha256"]==CANDIDATE)
    s=ops.lstat();need(ops.resolve()==ops and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022)
    found={}
    for p in ops.iterdir():
        raw=rootfile(p)
        found[p.name]={"size":len(raw),"sha256":digest(raw)}
    need(found==pin["ops"])
    sys.path.insert(0,str(ops))
    import h44_operation as O
    need(Path(O.__file__).resolve().parent==ops)
    return O

def network(O):
    N=O.N
    return {"nft":N.clean(N.nft_all()),"v4":N.ipt_save(),"v6":N.ipt_save(6),"ufw":N.ufw_added()}
def diag_names(nonce):
    need(nonce_ok(nonce))
    return ("montara-h44-diag-r-"+nonce, "montara-h44-diag-i-"+nonce,
            "montara-h44-diag-t-"+nonce)

def diag_marker(nonce):
    need(nonce_ok(nonce))
    return Path("/run")/("montara-h44-diag-"+nonce+".authorized")

def ingress_args(raw,nonce,remaining):
    # Only the exact historical, already accredited donor, not a generic converter.
    need(raw==ING_DONOR.encode() and type(remaining) is int and 0<remaining<=SECONDS)
    receiver,connector,_=diag_names(nonce)
    receiver+=".service"
    props=["After=network-online.target "+receiver,"Requisite="+receiver,
           "StopPropagatedFrom="+receiver,"ConditionPathExists="+str(diag_marker(nonce)),
           "ConditionPathExists="+str(TOKEN_PATH)]
    service=raw.decode().split("[Service]\n",1)[1]
    inaccessible=[]
    argv=None
    for line in service.splitlines():
        key,value=line.split("=",1)
        if key=="ExecStart":
            need(argv is None);argv=shlex.split(value)
        elif key=="InaccessiblePaths":
            inaccessible.extend(shlex.split(value))
        elif key=="RuntimeMaxSec":
            need(value=="90min");props.append("RuntimeMaxSec="+str(remaining)+"s")
        else:props.append(line)
    need(argv and argv[0]=="/opt/montara-wan/ingress/cloudflared" and len(inaccessible)==18)
    props.append("InaccessiblePaths="+" ".join(inaccessible))
    return ["systemd-run","--unit="+connector,*["--property="+x for x in props],"--",*argv]

def effective_donor(O):
    raw=rootfile(ING_FILE)
    need(raw==ING_DONOR.encode())
    need(set(O.show(ING,"Requisite").split())=={CORE})
    need(set(O.show(ING,"StopPropagatedFrom").split())=={CORE})
    need({"network-online.target",CORE}<=set(O.show(ING,"After").split()))
    return raw

def conditions(unit):
    dest="org.freedesktop.systemd1"
    mgr="/org/freedesktop/systemd1"
    obj=shlex.split(run("busctl","call",dest,mgr,dest+".Manager","GetUnit","s",unit).stdout)
    need(len(obj)==2 and obj[0]=="o" and obj[1].startswith(mgr+"/unit/"))
    raw=shlex.split(run("busctl","get-property",dest,obj[1],dest+".Unit","Conditions").stdout)
    need(len(raw)>=2 and raw[0]=="a(sbbsi)")
    count=int(raw[1]);need(0<=count<=8 and len(raw)==2+5*count)
    return {tuple(raw[i:i+5]) for i in range(2,len(raw),5)}

def conditions_match(unit,marker,token):
    rows=conditions(unit)
    return (len(rows)==2 and {x[3] for x in rows}=={str(marker),str(token)}
            and all(x[:3]==("ConditionPathExists","false","false") and x[4]=="1" for x in rows))

def effective_connector(O,connector,receiver,nonce):
    need(O.show(connector,"Transient")=="yes")
    need(conditions_match(connector,diag_marker(nonce),TOKEN_PATH))
    need(set(O.show(connector,"Requisite").split())=={receiver})
    need(set(O.show(connector,"StopPropagatedFrom").split())=={receiver})
    after=set(O.show(connector,"After").split())
    need({receiver,"network-online.target"}<=after and CORE not in after)
    for name in ("Requires","Wants","BindsTo","PartOf"):
        need(CORE not in O.show(connector,name).split() and RELAY not in O.show(connector,name).split())
    for name in ("Type","User","Group","Environment","Restart","KillMode","SendSIGKILL",
                 "TimeoutStopUSec","UMask","NoNewPrivileges","CapabilityBoundingSet","AmbientCapabilities",
                 "PrivateTmp","PrivateDevices","ProtectSystem","ProtectHome","ProtectKernelTunables",
                 "ProtectKernelModules","ProtectControlGroups","RestrictSUIDSGID","MemoryMax",
                 "CPUQuotaPerSecUSec","TasksMax","StandardOutput","StandardError"):
        need(O.show(connector,name)==O.show(ING,name))
    for name in ("RestrictAddressFamilies","InaccessiblePaths"):
        need(set(O.show(connector,name).split())==set(O.show(ING,name).split()))
    def cmd(unit):
        v=O.show(unit,"ExecStart")
        need(" ; ignore_errors=" in v)
        return v.split(" ; ignore_errors=",1)[0]
    need(cmd(connector)==cmd(ING))
    need(not active(ING) and not active(CORE) and not active(RELAY))

def dependency_event(rows):
    for row in rows:
        if row.get("_PID")=="1" and row.get("UNIT")==ING and (
            row.get("JOB_RESULT")=="dependency" or
            row.get("MESSAGE")==ING+": Job "+ING+"/start failed with result 'dependency'."):
            return True
    return False

def previous_attempt():
    # Match exact failed source and private closure; never print paths or logs.
    matches=[]
    for p in Path("/root").glob("montara-h44-diag.*"):
        try:
            if digest(rootfile(p/"diagnostic.py"))!=PREVIOUS_SHA:continue
            st=p.lstat()
            need(p.resolve()==p and stat.S_ISDIR(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700)
            c=json.loads(rootfile(p/"context.json"))
            need(nonce_ok(c["nonce"]) and c["unit"]=="montara-h44-diag-r-"+c["nonce"])
            need(type(c["deadline"]) is int and rootfile(p/"closed.ok")==b"PASS\n")
            ev=json.loads(rootfile(p/"events.json"))
            need(collections.Counter(x["kind"] for x in ev)=={"connection":1,"health":1})
            matches.append(c)
        except FileNotFoundError:continue
    need(len(matches)==1)
    return matches[0]

def confirm_dependency():
    need(os.geteuid()==0)
    need(rootfile(ING_FILE)==ING_DONOR.encode())
    need(set(run("systemctl","show",ING,"-p","Requisite","--value").stdout.split())=={CORE})
    c=previous_attempt()
    raw=run("journalctl","-u",ING,"--since=@"+str(c["deadline"]-SECONDS-5),
            "--until=@"+str(c["deadline"]+30),"--no-pager","-o","json",
            "--output-fields=UNIT,JOB_RESULT,MESSAGE,_PID",timeout=8).stdout
    rows=[json.loads(line) for line in raw.splitlines() if line.startswith("{")]
    confirmed=dependency_event(rows)
    print("DIAG_PREVIOUS_DEPENDENCY="+("CONFIRMED" if confirmed else "UNCONFIRMED")+" READ_ONLY NO_SERVICE_CHANGE",flush=True)
    need(confirmed)

def preflight(O,draft):
    raw=rootfile(draft);need(digest(raw)==DRAFT_SHA)
    plan=json.loads(raw)
    need(plan["mode"]=="renewal" and plan["edge"]=={"proof_sha256":None,"source_sha256":EDGE_SHA,"policy":"access-retained-v1"})
    need(O.sha(O.I.PROFILE)==plan["profile_sha256"] and O.sha(O.I.UNIT_PINS)==plan["unit_pins_sha256"])
    need(not os.path.lexists(C/"pins/h44-promotion/renewal-complete.json"))
    need((C/"pins/h44-promotion/complete").read_bytes()==b"PASS\n")
    users=O.units_and_frontier()
    need(not O.listeners() and not os.path.lexists(O.CONF))
    O.no_live_connections()
    # Existing base ACL only; no RootNetwork object, admission or rules added.
    O.N.base_check(O.N.nft_table(),{"iu":users[1].pw_uid,"ru":users[2].pw_uid})
    O.N.preflight_hooks(O.N.nft_all())
    # Extract the pinned public origin without logging any configuration value.
    import tomllib
    cfg=C/"core/core.toml";O.B.check(cfg,users[0].pw_uid,0o600)
    origin=tomllib.loads(cfg.read_text())["oidc"]["public_origin"]
    u=urlsplit(origin)
    need(u.scheme=="https" and u.hostname and not u.username and not u.password and not u.path and not u.query and not u.fragment)
    cf=json.loads(rootfile(C/"pins/cloudflare.json"))
    need(digest(origin.encode("ascii"))==cf["origin_sha256"])
    return users,origin,network(O),effective_donor(O)

@contextlib.contextmanager
def lock(path,existing=False):
    flags=os.O_RDWR|os.O_NOFOLLOW|(0 if existing else os.O_CREAT)
    fd=os.open(path,flags,0o600)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)

def ctx_at(t):
    s=t.lstat();need(t.parent==Path("/root") and t.name.startswith("montara-h44-diag.") and t.resolve()==t and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o700)
    ctx=json.loads(rootfile(t/"context.json"))
    need((ctx["unit"],ctx["connector"],ctx["timer"])==diag_names(ctx["nonce"]))
    return ctx

def remove_own_marker(nonce):
    marker=diag_marker(nonce)
    if os.path.lexists(marker):
        need(rootfile(marker)==(nonce+"\n").encode())
        marker.unlink()

def stop_owned(unit):
    # A transient receiver may not yet exist or may already have been collected.
    if unit.startswith(("montara-h44-diag-r-","montara-h44-diag-i-")) and run("systemctl","show",unit,"-p","LoadState","--value",check=False).stdout.strip()=="not-found":
        return
    run("systemctl","stop",unit,timeout=15)

def closing(t):
    ctx=ctx_at(t)
    # Arm an independent fence even when the attending operator disappears.
    try:newfile(t/"closing",b"1\n")
    except FileExistsError:need(rootfile(t/"closing")==b"1\n")
    # Allow bounded wait for an in-progress start; on contention stop only own ingress and receiver.
    end=time.monotonic()+20
    while True:
        try:
            with lock(t/"close.lock",True):
                if os.path.lexists(t/"closed.ok"):
                    need(rootfile(t/"closed.ok")==b"PASS\n");return
                failures=[]
                def attempt(fn):
                    try:fn()
                    except Exception:failures.append(1)
                attempt(lambda:remove_own_marker(ctx["nonce"]))
                for unit in (ctx["connector"]+".service",ctx["unit"]+".service"):
                    attempt(lambda unit=unit:stop_owned(unit))
                def readback():
                    O=trusted_ops(Path(ctx["ops"]))
                    O.I.closed_guard();O.no_live_connections()
                    need(not O.listeners() and not active(ctx["unit"]+".service") and not active(ctx["connector"]+".service") and not os.path.lexists(diag_marker(ctx["nonce"])))
                    need(network(O)==json.loads(rootfile(t/"network.before")))
                    need(O.sha(O.I.PROFILE)==ctx["profile_sha256"] and O.sha(O.I.UNIT_PINS)==ctx["unit_pins_sha256"])
                    need(not os.path.lexists(C/"pins/h44-promotion/renewal-complete.json"))
                attempt(readback)
                if failures:
                    print("DIAG_HOST_CLOSE=REVIEW PRESERVE NO_REOPEN",flush=True);raise RuntimeError("CLOSE_REVIEW")
                newfile(t/"closed.ok",b"PASS\n")
                print("DIAG_HOST_CLOSE=PASS NO_LISTENERS NO_MARKERS NETWORK_PROFILE_H2_UNCHANGED",flush=True)
                return
        except BlockingIOError:
            if time.monotonic()>=end:
                try:remove_own_marker(ctx["nonce"])
                except Exception:pass
                for unit in (ctx["connector"]+".service",ctx["unit"]+".service"):
                    try:stop_owned(unit)
                    except Exception:pass
                print("DIAG_HOST_CLOSE=REVIEW LOCK_BUSY ORIGIN_STOP_ATTEMPTED",flush=True)
                raise
            time.sleep(.1)

def operate(ops,draft,source_sha):
    need(os.geteuid()==0 and __debug__ and re.fullmatch(r"[a-f0-9]{64}",source_sha) is not None)
    os.umask(0o077)
    source=Path(__file__).resolve()
    need(digest(rootfile(source))==source_sha)
    with lock(LOCK):
        O=trusted_ops(ops)
        confirm_dependency()
        users,origin,before,donor=preflight(O,draft)
        print("DIAG_PREFLIGHT=PASS CLOSED_BASELINE_EXACT",flush=True)
        nonce=secrets.token_hex(16)
        t=Path(tempfile.mkdtemp(prefix="montara-h44-diag.",dir="/root"))
        # Copy reviewed immutable source for independent timer, not a mutable staged file.
        newfile(t/"diagnostic.py",rootfile(source))
        newfile(t/"close.lock",b"")
        write_json(t/"network.before",before)
        deadline=int(time.time())+SECONDS
        end=time.monotonic()+SECONDS
        unit,connector,timer=diag_names(nonce)
        ctx={"nonce":nonce,"unit":unit,"connector":connector,"timer":timer,"deadline":deadline,"ops":str(ops),
             "profile_sha256":O.sha(O.I.PROFILE),"unit_pins_sha256":O.sha(O.I.UNIT_PINS)}
        write_json(t/"context.json",ctx)
        armed=False
        def guard():
            need(time.time()<deadline and time.monotonic()<end and not os.path.lexists(t/"closing") and active(timer+".timer"))
        def interrupt(*_):
            raise KeyboardInterrupt
        for sig in (signal.SIGTERM,signal.SIGHUP):signal.signal(sig,interrupt)
        try:
            run("systemd-run","--unit="+timer,"--on-active="+str(SECONDS)+"s","--timer-property=AccuracySec=1s",
                "/usr/bin/python3","-I","-B",str(t/"diagnostic.py"),"close","--workdir",str(t))
            armed=True
            guard()
            print("DIAG_CUTOFF=ARMED",flush=True)
            # Core UID is required for the exact existing ACL, but no Core code or files.
            # Inline reviewed source avoids exposing any root workdir inside the sandbox.
            props=["User="+users[0].pw_name,"Group="+users[0].pw_name,"NoNewPrivileges=yes",
              "CapabilityBoundingSet=","AmbientCapabilities=","ProtectSystem=strict","ProtectHome=yes",
              "PrivateDevices=yes","ProtectKernelTunables=yes","ProtectKernelModules=yes",
              "ProtectControlGroups=yes","ProtectProc=invisible","RestrictSUIDSGID=yes",
              "RestrictAddressFamilies=AF_INET","IPAddressDeny=any","IPAddressAllow=localhost",
              "TemporaryFileSystem=/run:ro /tmp:ro /var/tmp:ro",
              "InaccessiblePaths=/etc/montara-h43 /etc/montara-wan /var/lib /opt",
              "Restart=no","RuntimeMaxSec="+str(SECONDS)+"s","TimeoutStopSec=5s",
              "StandardOutput=journal","StandardError=journal","UMask=0077","TasksMax=8","MemoryMax=128M"]
            with lock(t/"close.lock",True):
                guard()
                run("systemd-run","--unit="+unit,*["--property="+x for x in props],
                    "/usr/bin/python3","-I","-B","-c",rootfile(t/"diagnostic.py").decode(),
                    "receive","--nonce",nonce,"--origin",origin,"--deadline",str(deadline))
            # Ready means real bind, exact UID and allowed/denied local access.
            O.wait_ready(unit+".service",users[0].pw_uid,["127.0.0.1:28080"])
            print("DIAG_RECEIVER=BOUND_UID_SANDBOX_CHECK",flush=True)
            run("runuser","-u",users[1].pw_name,"--","/usr/bin/curl","--noproxy","*","-fsS","--max-time","3","http://127.0.0.1:28080/health")
            bad=run("runuser","-u","nobody","--","/usr/bin/curl","--noproxy","*","-sS","--max-time","2","http://127.0.0.1:28080/health",timeout=4,check=False)
            need(bad.returncode!=0)
            receiver=O.proc_identity(int(O.show(unit+".service","MainPID")),users[0].pw_uid)
            with lock(t/"close.lock",True):
                guard()
                need(O.alive(receiver) and not active(ING) and not active(CORE) and not active(RELAY)
                     and not os.path.lexists(MARK) and not os.path.lexists(MTLS))
                newfile(diag_marker(nonce),(nonce+"\n").encode())
                guard()
                remaining=int(min(deadline-time.time(),end-time.monotonic()))
                need(remaining>90)
                run(*ingress_args(donor,nonce,remaining),timeout=15)
                guard()
            ingress=O.wait_ready(connector+".service",users[1].pw_uid,["127.0.0.1:28080","127.0.0.1:28445"],metric=True)
            effective_connector(O,connector+".service",unit+".service",nonce)
            print("DIAG_CONNECTOR=TRANSIENT_DONOR_MATCH",flush=True)
            guard()
            print("DIAG_HOST_READY nonce="+nonce+" cutoff="+str(deadline)+" LOCAL_ACL=PASS NO_CORE NO_RELAY",flush=True)
            print("DIAG_OPERATOR: Alfred habilita sólo Edge diagnóstico; al terminar Edge cerrado, Ctrl+C.",flush=True)
            seen=0
            while True:
                guard();need(O.alive(ingress) and O.alive(receiver) and not active(ING) and not active(CORE) and not active(RELAY) and not os.path.lexists(MARK) and not os.path.lexists(MTLS) and rootfile(diag_marker(nonce))==(nonce+"\n").encode())
                rows=events(unit)
                for row in rows[seen:]:
                    print("DIAG_SANITIZED "+encode(row).decode(),flush=True)
                seen=len(rows)
                need(not any(row.get("kind") in ("worker","unexpected","error") or
                    (row.get("kind")=="direct" and not all(v is True for k,v in row.items() if k not in ("seq","kind"))) for row in rows))
                need(sum(r.get("kind")=="direct" for r in rows)<=1)
                # HTTP/1.0 closes each connection. An extra connection without
                # parsed request is review at final evidence reconciliation.
                time.sleep(.5)
        except KeyboardInterrupt:
            pass
        finally:
            # Even a failed readiness/start after timer creation must close.
            if armed or active(timer+".timer"):
                closing(t)
                run("systemctl","stop",timer+".timer")
                need(not active(timer+".timer"))
                rows=events(unit)
                write_json(t/"events.json",rows)
                counts=collections.Counter(r["kind"] for r in rows)
                print("DIAG_SUMMARY "+encode(dict(counts)).decode(),flush=True)
                direct=[r for r in rows if r["kind"]=="direct"]
                observed=(len(direct)==1 and all(v is True for k,v in direct[0].items() if k not in ("seq","kind"))
                          and counts["health"]>=2 and not any(counts[x] for x in ("worker","unexpected","error"))
                          and counts["connection"]==counts["health"]+counts["direct"])
                print("DIAG_HOST_OBSERVATION="+("COMPLETE" if observed else "REVIEW")+" EXTERNAL_EDGE_AUTH_AND_CLOSURE_SEPARATE NO_PROOF",flush=True)

def events(unit):
    raw=run("journalctl","-u",unit+".service","--no-pager","-o","cat","-n","256",timeout=4).stdout
    rows=[]
    for line in raw.splitlines():
        if line=="DIAG_EVENT_ERROR":
            rows.append({"kind":"error"})
        elif line.startswith("DIAG_EVENT "):
            row=json.loads(line[len("DIAG_EVENT "):])
            need(type(row) is dict and type(row.get("seq")) is int and row.get("kind") in ("connection","health","direct","worker","unexpected"))
            allowed={"seq","kind","nonce_match","origin_match","ipv4_global","sentinel_replaced","inert_header_absent","cookie_absent","access_headers_absent"}
            need(set(row)<=allowed and all(type(v) is bool for k,v in row.items() if k not in ("seq","kind")))
            rows.append(row)
    seq=[r["seq"] for r in rows if "seq" in r]
    need(seq==list(range(1,len(seq)+1)) and len(seq)<200)
    for r in rows:
        if r["kind"] in ("direct","worker"):
            need(set(r)=={"seq","kind","nonce_match","origin_match","ipv4_global","sentinel_replaced","inert_header_absent","cookie_absent","access_headers_absent"})
    return rows

def selftest():
    from email.message import Message
    n="1"*32;o="https://example.invalid"
    h=Message()
    h["Origin"]=o;h["X-Montara-Admission-IPv4"]="8.8.8.8"
    direct=encode({"probe":"direct","nonce":n})
    r=classify(direct,h,n,o)
    need(r["kind"]=="direct" and all(v for k,v in r.items() if k!="kind"))
    need(classify(encode({"probe":"worker","nonce":n}),h,n,o)["kind"]=="worker")
    need(not classify(direct,h,"2"*32,o)["nonce_match"])
    need(not classify(direct,h,n,"https://wrong.invalid")["origin_match"])
    need(classify(b'{"probe":"direct","probe":"worker","nonce":"1"}',h,n,o)["kind"]=="unexpected")
    h["X-Montara-Admission-IPv4"]=SENTINEL
    need(not classify(direct,h,n,o)["ipv4_global"])
    del h["X-Montara-Admission-IPv4"];h["X-Montara-Admission-IPv4"]=SENTINEL
    need(not classify(direct,h,n,o)["sentinel_replaced"])
    h["Cookie"]="inert=1";h["X-Montara-Diagnostic-Inert"]="1";h["Authorization"]="synthetic"
    r=classify(direct,h,n,o)
    need(not any(r[k] for k in ("cookie_absent","inert_header_absent","access_headers_absent")))
    need("synthetic" not in str(r) and SENTINEL not in str(r))
    html,csp=page(n)
    script=html.split(b"<script>",1)[1].split(b"</script>",1)[0]
    need(base64.b64encode(hashlib.sha256(script).digest()).decode() in csp)
    # Exercise actual HTTP parsing/response in memory, no socket or listener.
    from io import BytesIO
    class Wire:
        def __init__(self, request):
            self.reader=BytesIO(request);self.written=bytearray()
        def makefile(self,*_args):return self.reader
        def sendall(self,data):self.written.extend(data)
    class Fixture:
        nonce=n;origin=o;deadline=time.time()+60
        def __init__(self):self.rows=[]
        def event(self,kind,**fields):self.rows.append({"kind":kind,**fields})
    def request(method,path,raw=b"",headers=()):
        all_headers=[("Host","example.invalid"),*headers]
        packet=(method+" "+path+" HTTP/1.0\r\n"+"".join(k+": "+v+"\r\n" for k,v in all_headers)+"\r\n").encode()+raw
        wire=Wire(packet);server=Fixture()
        Handler(wire,("127.0.0.1",1),server)
        return bytes(wire.written),server.rows
    hdr=[("Origin",o),("Content-Type","application/json"),("Content-Length",str(len(direct))),("X-Montara-Admission-IPv4","8.8.8.8")]
    response,rows=request("POST","/api/companion/admission",direct,hdr)
    need(response.startswith(b"HTTP/1.0 200 ") and rows[0]["kind"]=="direct")
    worker=encode({"probe":"worker","nonce":n})
    response,rows=request("POST","/api/companion/admission",worker,[(k,str(len(worker)) if k=="Content-Length" else v) for k,v in hdr])
    need(response.startswith(b"HTTP/1.0 403 ") and rows[0]["kind"]=="worker")
    response,rows=request("POST","/api/companion/admission",direct,hdr+[("Content-Length",str(len(direct)))])
    need(response.startswith(b"HTTP/1.0 400 ") and rows[0]["kind"]=="unexpected")
    response,rows=request("POST","/api/companion/admission",direct,[(k,"https://wrong.invalid" if k=="Origin" else v) for k,v in hdr])
    need(response.startswith(b"HTTP/1.0 403 ") and not rows[0]["origin_match"])
    response,rows=request("GET","/health")
    need(response.startswith(b"HTTP/1.0 200 ") and b"script-src 'sha256-" in response and rows==[{"kind":"health"}])
    response,rows=request("GET","/auth/login")
    need(response.startswith(b"HTTP/1.0 404 ") and rows==[{"kind":"unexpected"}])
    print("DIAG_MODEL=PASS CLASSIFIER_HTTP_IN_MEMORY_CSP_NO_SECRET_OUTPUT NO_SOCKET NO_SERVICE NO_PROOF")

def selftest_dependency():
    n="1"*32;r,i,t=diag_names(n)
    args=ingress_args(ING_DONOR.encode(),n,123)
    props=[x.removeprefix("--property=") for x in args if x.startswith("--property=")]
    need("Requisite="+r+".service" in props and "StopPropagatedFrom="+r+".service" in props)
    need("After=network-online.target "+r+".service" in props)
    need("RuntimeMaxSec=123s" in props and "ConditionPathExists="+str(diag_marker(n)) in props)
    need("ConditionPathExists="+str(TOKEN_PATH) in props and not any(CORE in x or str(MARK) in x for x in props))
    need(args[args.index("--")+1:]==shlex.split(ING_DONOR.split("ExecStart=",1)[1].splitlines()[0]))
    service=ING_DONOR.split("[Service]\n",1)[1].splitlines()
    for line in service:
        if line.startswith(("ExecStart=","RuntimeMaxSec=","InaccessiblePaths=")):continue
        need(line in props)
    need(set(next(x.split("=",1)[1] for x in props if x.startswith("InaccessiblePaths=")).split())==
         {v for x in service if x.startswith("InaccessiblePaths=") for v in x.split("=",1)[1].split()})
    for invalid in (ING_DONOR.replace("NoNewPrivileges=yes","NoNewPrivileges=no").encode(),ING_DONOR.encode()+b"\n"):
        try:ingress_args(invalid,n,123)
        except RuntimeError:pass
        else:need(False)
    need(dependency_event([{"_PID":"1","UNIT":ING,"JOB_RESULT":"dependency"}]))
    need(not dependency_event([{"_PID":"2","UNIT":ING,"JOB_RESULT":"dependency"},{"_PID":"1","UNIT":CORE,"JOB_RESULT":"dependency"}]))
    need(not dependency_event([{"_PID":"1","UNIT":ING,"JOB_RESULT":"failed"}]))
    print("DIAG_DEPENDENCY_DELTA=PASS EXACT_DONOR TRANSIENT_ONLY PRIVATE_MARKER JOURNAL_MATCH NO_SOCKET NO_SERVICE")

def main():
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument("mode",choices=("selftest","selftest-dependency","inspect","run","close","receive"))
    p.add_argument("--ops",type=Path);p.add_argument("--draft",type=Path);p.add_argument("--source-sha")
    p.add_argument("--workdir",type=Path);p.add_argument("--nonce");p.add_argument("--origin");p.add_argument("--deadline",type=int)
    a=p.parse_args()
    if a.mode=="selftest":selftest()
    elif a.mode=="selftest-dependency":selftest_dependency()
    elif a.mode=="inspect":confirm_dependency()
    elif a.mode=="receive":receive(a.nonce,a.origin,a.deadline)
    elif a.mode=="close":
        need(os.geteuid()==0 and a.workdir is not None);closing(a.workdir)
    else:
        need(a.ops is not None and a.draft is not None and a.source_sha is not None)
        operate(a.ops,a.draft,a.source_sha)

if __name__=="__main__":
    try:main()
    except (Exception,KeyboardInterrupt):
        print("DIAG_STOP_PRESERVE NO_PROOF NO_RETRY",file=sys.stderr,flush=True)
        raise SystemExit(1) from None
