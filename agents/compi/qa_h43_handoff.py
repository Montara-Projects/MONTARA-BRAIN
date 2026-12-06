"""Only browser INIT/READY with exact H43 owner assets and loopback HMAC.
No WAN, real credentials, invite, Core state, media, MIX or render.
"""
import base64, hashlib, json, os, secrets, ssl, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from playwright.sync_api import sync_playwright

BRAIN=Path(__file__).resolve().parents[2]
CORE=BRAIN/"core"
EDGE=BRAIN/"agents/alfred/H43-EDGE-01.mjs"
assert hashlib.sha256(EDGE.read_bytes()).hexdigest()=="ab6dc4d978321f791fa80ab7aae71bc9aea400ec4f4052aa373bfc59feb60f86"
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
    requests=[];errors=[]
    class Owner(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_GET(self):
            requests.append(self.path)
            try:
                raw=subprocess.check_output(["node",str(tmp/"edge-driver.mjs"),origin+self.path],timeout=10)
                row=json.loads(raw)
                if mode=="asset404" and self.path=="/h42/owner.js":
                    row={"status":404,"headers":[["content-type","text/plain"]],"body":base64.b64encode(b"Unavailable").decode()}
                body=base64.b64decode(row["body"]);self.send_response(row["status"])
                for k,v in row["headers"]:self.send_header(k,v)
                if mode=="coop" and self.path=="/h42/":
                    self.send_header("Cross-Origin-Opener-Policy","same-origin")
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
    rpc=accepted.Rpc(key,channel,ceremony.dispatch)
    local=accepted.ExclusiveHTTP(("127.0.0.1",0),preview_handler(accepted.handler(rpc,assets,digest)))
    lt=threading.Thread(target=local.serve_forever,daemon=True);lt.start()
    context=browser.new_context(ignore_https_errors=True)
    try:
        page=context.new_page()
        page.goto(f"http://127.0.0.1:{local.server_port}/#{key.hex()}-{channel}")
        page.locator("#open").wait_for()
        with page.expect_popup() as pop:
            page.locator("#open").click(timeout=15000)
        stage=pop.value
        stage.wait_for_load_state("load",timeout=20000)
        if mode=="exact":
            page.wait_for_function("document.getElementById('status').textContent.includes('Autoriza el vínculo')",timeout=15000)
            stage.wait_for_function("document.getElementById('status').textContent.includes('Todavía no se ha creado ninguna invitación')",timeout=15000)
            check(stage.evaluate("window.opener!==null && typeof localOrigin==='function' && phase==='linked'"),"owner loaded/opener")
            check(ceremony.phase=="ready" and rpc.seq==2,"no effect beyond local ready")
            check(all(x in requests for x in ("/h42/","/h42/owner.js","/h42/mix-levels.js","/h42/frame-editor.js","/h42/montara.css","/api/me")),"assets")
            print("H43_EXACT_EDGE_BROWSER_HANDOFF=PASS SESSION_401_RECOVERABLE=PASS RPC_SEQ=2",flush=True)
        else:
            if mode=="coop":
                check(stage.evaluate("window.opener===null"),"COOP opener not severed")
            else:
                check(stage.evaluate("window.opener!==null && typeof localOrigin==='undefined'"),"missing script not isolated")
            # Browser handshake is bounded to 30 attempts. Wait only for this.
            page.wait_for_function("document.getElementById('status').textContent.includes('HANDOFF_TIMEOUT')",timeout=40000)
            check(stage.locator("#status").inner_text()=="Esperando Companion.","same Stage symptom")
            check("/api/me" not in requests,"preflight started")
            print("H43_"+mode.upper()+"_REPRO=PASS HANDOFF_TIMEOUT=PASS PREFLIGHT=0",flush=True)
        check(not errors and all(x in ("/h42/","/h42/owner.js","/h42/frame-editor.js","/h42/mix-levels.js","/h42/montara.css","/favicon.ico","/api/me") for x in requests),"unexpected request")
    finally:
        context.close();local.shutdown();local.server_close();owner.shutdown();owner.server_close();lt.join(5);t.join(5)

def main():
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d);(tmp/"edge-driver.mjs").write_text(fixture_js,encoding="utf-8")
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(tmp/"key.pem"),"-out",str(tmp/"cert.pem"),"-days","1","-subj","/CN=127.0.0.1"],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=os.environ["CHROME"],headless=True,args=["--no-sandbox","--disable-background-networking"])
            try:
                for mode in ("exact","coop","asset404"):case(browser,tmp,mode)
            finally:browser.close()
    print("H43_HANDOFF_FOCAL=PASS WAN=0 INVITES=0 AV=0 MIX=0",flush=True)
if __name__=="__main__":main()
