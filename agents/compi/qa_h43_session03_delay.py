"""Only delayed final navigation with exact Session03 sidecar/Edge and loopback HMAC.
No WAN, real credentials, invite, Core state, media, MIX or render.
"""
import base64, hashlib, importlib.util, json, os, secrets, ssl, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from playwright.sync_api import sync_playwright,expect

BRAIN=Path(__file__).resolve().parents[2]
CORE=BRAIN/"core"
EDGE=BRAIN/"agents/compi/H43-EDGE-INIT-CANDIDATE.mjs"
assert hashlib.sha256(EDGE.read_bytes()).hexdigest()=="f4fca40089b35a91cd2301764fd6b154da198ee5babef9d7e69fc8c83f2532ad"
spec=importlib.util.spec_from_file_location("session03",BRAIN/"agents/compi/H43-SESSION03-HANDOFF.py")
sidecar=importlib.util.module_from_spec(spec);spec.loader.exec_module(sidecar)
sys.path[:0]=[str(CORE/x) for x in ("src","experiments/companion_h3_2","experiments/companion_h3_3","experiments/companion_h4_2","experiments/av_h4_2")]
from composition import accepted_bridge,local_assets
from preview import preview_handler
h41=CORE/"release/companion-h4.1";h42=CORE/"experiments/companion_h4_2"
accepted=accepted_bridge(h41)
fixture_js="""import edge from %s;
const url=process.argv[2];const origin=new URL(url).origin;
const response=await edge.fetch(new Request(url),{PUBLIC_ORIGIN:origin,ACCESS_AUD:'synthetic',CORE:{fetch:async r=>{
  if(new URL(r.url).pathname!='/api/me'||r.method!=='GET') throw Error('unexpected upstream');
  return new Response('Unauthenticated',{status:401});
}}},{access:{aud:'synthetic'}});
console.log(JSON.stringify({status:response.status,headers:[...response.headers],body:Buffer.from(await response.arrayBuffer()).toString('base64')}));
""" % json.dumps(EDGE.as_uri())

def check(ok,label):
    if not ok:raise AssertionError(label)

def case(browser,tmp,mode):
    requests=[];errors=[];navigation_started=threading.Event();release_navigation=threading.Event()
    class Owner(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_GET(self):
            requests.append(self.path)
            try:
                raw=subprocess.check_output(["node",str(tmp/"edge-driver.mjs"),origin+self.path],timeout=10)
                row=json.loads(raw)
                if self.path=="/h42/":
                    navigation_started.set()
                    if not release_navigation.wait(150):raise RuntimeError("navigation fixture timeout")
                body=base64.b64decode(row["body"]);self.send_response(row["status"])
                for k,v in row["headers"]:self.send_header(k,v)
                self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
            except Exception:
                errors.append("owner fixture error");self.close_connection=True
        def do_POST(self):errors.append("unexpected mutation");self.send_error(403)
    owner=ThreadingHTTPServer(("127.0.0.1",0),Owner)
    origin=f"https://127.0.0.1:{owner.server_port}"
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(tmp/"cert.pem",tmp/"key.pem")
    owner.socket=tls.wrap_socket(owner.socket,server_side=True)
    t=threading.Thread(target=owner.serve_forever,daemon=True);t.start()
    p=SimpleNamespace(origin=origin,export=tmp/"export",close_at=int(time.time())+1000)
    channel=secrets.token_hex(32);key=secrets.token_bytes(32)
    ceremony=accepted.Ceremony(p,channel)
    # Native Windows label derivation only; browser and local HMAC are real.
    with patch("sys.platform","win32"):
        assets,digest=local_assets(h41,h42,origin,native_platform="win32",source_labels=("a.mp4","b.mp4","a.wav","b.wav"))
    assets,digest=sidecar.derive_assets(assets,digest)
    # The original Host, Origin, HMAC and CSP handler is untouched.
    rpc=accepted.Rpc(key,channel,ceremony.dispatch)
    local=accepted.ExclusiveHTTP(("127.0.0.1",0),preview_handler(accepted.handler(rpc,assets,digest)))
    lt=threading.Thread(target=local.serve_forever,daemon=True);lt.start()
    context=browser.new_context(ignore_https_errors=True)
    try:
        page=context.new_page()
        page.goto(f"http://127.0.0.1:{local.server_port}/#{key.hex()}-{channel}")
        page.locator("#open").wait_for()
        page.locator("#open").click(timeout=15000,no_wait_after=True)
        expect(page.locator("#status")).to_contain_text("Esperando la página segura",timeout=15000)
        check(navigation_started.wait(10),"no final navigation request")
        check(ceremony.phase=="ready" and rpc.seq==2,"pre-effects only")
        # Test-only clock fence injection in the existing browser state.
        # Avoid Playwright virtual-clock blocking on a pending popup navigation.
        # The exact product script, CSP and real HMAC remain unchanged.
        if mode=="expired":
            page.evaluate("handoffUntil=performance.now()-1")
            expect(page.locator("#status")).to_contain_text("HANDOFF_TIMEOUT",timeout=10000)
            release_navigation.set()
            until=time.monotonic()+15
            while len(context.pages)<2 and time.monotonic()<until:
                page.wait_for_timeout(100)
            stage=context.pages[-1]
            stage.wait_for_url(origin+"/h42/",wait_until="domcontentloaded",timeout=20000)
            expect(stage.locator("#status")).to_have_text("Esperando Companion.",timeout=10000)
            check(stage.evaluate("window.opener!==null && typeof localOrigin==='function' && phase==='waiting'"),"late page waiting")
            check("/api/me" not in requests,"late page preflight")
            expect(page.locator("#status")).to_contain_text("HANDOFF_TIMEOUT")
            check(rpc.seq==3 and ceremony.phase=="stop","irreversible STOP")
            print("H43_SESSION03_EXPIRED=PASS LATE_NAVIGATION_DENIED=PASS STOP_IRREVERSIBLE=PASS INVITES=0",flush=True)
        else:
            # Model timer throttling: no tick yet but monotonic deadline passed.
            page.evaluate("clearInterval(timer);handoffUntil=performance.now()-1")
            release_navigation.set()
            until=time.monotonic()+15
            while len(context.pages)<2 and time.monotonic()<until:
                page.wait_for_timeout(100)
            stage=context.pages[-1]
            stage.wait_for_url(origin+"/h42/",wait_until="domcontentloaded",timeout=20000)
            expect(stage.locator("#status")).to_have_text("Esperando Companion.",timeout=10000)
            check(stage.evaluate("phase==='waiting' && window.opener!==null"),"owner available")
            # Deliberately inject the already-sent INIT after the fence in QA
            # to exercise the exact real owner ready and the sender receive fence.
            page.evaluate("""popup.postMessage(message("init",{device_label:"Companion Windows",mode:"initial"}),origin)""")
            expect(page.locator("#status")).to_contain_text("HANDOFF_TIMEOUT",timeout=10000)
            until=time.monotonic()+5
            while rpc.seq<3 and time.monotonic()<until:page.wait_for_timeout(100)
            check(rpc.seq==3 and ceremony.phase=="stop","late ready stopped")
            check(page.evaluate("phase==='stop'"),"late ready revived")
            # No additional handshake or effect on the already stopped client.
            stage.evaluate("""window.opener.postMessage({v:1,channel,type:"ready",body:{}},peerOrigin)""")
            page.wait_for_timeout(250)
            check(page.evaluate("phase==='stop'") and rpc.seq==3,"second late ACK revived")
            print("H43_SESSION03_LATE_READY_FENCE=PASS TIMER_THROTTLE=PASS STOP_IRREVERSIBLE=PASS INVITES=0",flush=True)
        check(not errors and all(x in ("/h42/","/h42/owner.js","/h42/frame-editor.js","/h42/mix-levels.js","/h42/montara.css","/favicon.ico","/api/me") for x in requests),"unexpected request")
    finally:
        release_navigation.set();context.close();local.shutdown();local.server_close();owner.shutdown();owner.server_close();lt.join(5);t.join(5)

def main():
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d);(tmp/"edge-driver.mjs").write_text(fixture_js,encoding="utf-8")
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(tmp/"key.pem"),"-out",str(tmp/"cert.pem"),"-days","1","-subj","/CN=127.0.0.1"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=os.environ["CHROME"],headless=True,args=["--no-sandbox","--disable-background-networking"])
            try:
                for mode in ("expired","late_ready"):case(browser,tmp,mode)
            finally:browser.close()
    print("H43_SESSION03_NEGATIVES=PASS WAN=0 INVITES=0 AV=0 MIX=0",flush=True)
if __name__=="__main__":main()
