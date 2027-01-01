"""Public V4 contract probe only: synthetic profiles, loopback, no AV, no real data."""
import os, ssl, threading, tempfile, json
from pathlib import Path
from http.client import HTTPConnection, HTTPSConnection
from http.server import ThreadingHTTPServer
import unittest
from uuid import uuid4
from test_companion_channel import ChannelTests, CAPS

ORIGIN = "https://editor.invalid"
def req(conn, method, path, body=None, headers=None):
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response=conn.getresponse(); response.read()
        return response.status
    finally:
        conn.close()

class ContractProbe(ChannelTests):
    def test_jm_browser_requests_at_fer_channel(self):
        def conn(): return HTTPSConnection("127.0.0.1", self.port, context=self.context(self.a), timeout=5)
        self.assertEqual(self.hello()[0],200)
        for route in ("/projects","/video-renders"):
            self.assertEqual(req(conn(),"POST",route,b"{}",{"Content-Type":"application/json","Origin":ORIGIN}),403)
            self.assertEqual(req(conn(),"POST",route,b"{}",{"Content-Type":"application/json"}),404)
        self.assertEqual(req(conn(),"GET","/health"),405)
        print("FER_NATIVE_HELLO=200 JM_BROWSER_ORIGIN=403 JM_ROUTES_WITHOUT_ORIGIN=404 JM_HEALTH=405")

class ReverseProbe(unittest.TestCase):
    def test_fer_native_requests_at_jm_companion(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); (root/"originals").mkdir()
            os.environ["HOME"]=d
            os.environ["MONTARA_COMPANION_HOME"]=str(root/"companion")
            os.environ["MONTARA_COMPANION_ROOTS"]=str(root/"originals")
            os.environ["MONTARA_COMPANION_ORIGINS"]="https://editor\\.invalid"
            from companion import Handler
            class QuietHandler(Handler):
                def log_message(self,*a): pass
            with ThreadingHTTPServer(("127.0.0.1",0),QuietHandler) as server:
                thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
                port=server.server_port
                try:
                    def conn():return HTTPConnection("127.0.0.1",port,timeout=5)
                    self.assertEqual(req(conn(),"GET","/health"),200)
                    hello=json.dumps({"nonce":str(uuid4()),"protocol_min":1,"protocol_max":2,"capabilities":CAPS}).encode()
                    self.assertEqual(req(conn(),"POST","/companion/v1/hello",hello,{"Content-Type":"application/json"}),403)
                    self.assertEqual(req(conn(),"POST","/companion/v1/hello",hello,{"Content-Type":"application/json","Origin":ORIGIN}),404)
                    with self.assertRaises((ssl.SSLError,ConnectionError,OSError)):
                        req(HTTPSConnection("127.0.0.1",port,timeout=5),"POST","/companion/v1/hello",hello,{"Content-Type":"application/json"})
                    print("JM_HEALTH=200 FER_NATIVE_NO_ORIGIN=403 FER_ROUTE_WITH_ORIGIN=404 FER_TLS_TO_JM=REJECTED")
                finally:
                    server.shutdown();thread.join(5)
if __name__=="__main__":
    suite=unittest.TestSuite([ContractProbe("test_jm_browser_requests_at_fer_channel"),ReverseProbe("test_fer_native_requests_at_jm_companion")])
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
