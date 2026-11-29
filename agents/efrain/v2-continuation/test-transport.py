"""Isolated root Linux sandbox. No actual pilot helper, units or network."""
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import broker
import client

UID=12345
GID=12345

def child(code,*args,uid=UID):
    return subprocess.run(["/usr/bin/setpriv",f"--reuid={uid}",f"--regid={GID}","--clear-groups","--no-new-privs",sys.executable,"-B","-c",code,*map(str,args)],capture_output=True,text=True,timeout=10)

class Transport(unittest.TestCase):
    def test_real_peer_credentials_nnp_and_negatives(self):
        with tempfile.TemporaryDirectory(prefix="d2-") as t:
            p=Path(t); p.chmod(0o755); sock=p/"test.sock"
            calls=[]
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
                listener.bind(str(sock)); os.chown(sock,0,GID); sock.chmod(0o660); listener.listen(4); listener.settimeout(5)
                def operation(action):
                    calls.append(action); return 0,b'{"action":"status","result":{}}\n'
                def serve_once():
                    with listener.accept()[0] as s: broker.serve(s,UID,operation)
                def run(code,*args,uid=UID):
                    th=threading.Thread(target=serve_once); th.start()
                    r=child(code,*args,uid=uid); th.join(6); self.assertFalse(th.is_alive()); return r
                code="import sys;sys.path.insert(0,sys.argv[1]);import client;assert 'NoNewPrivs:\\t1' in open('/proc/self/status').read(); print(client.call('status',sys.argv[2]))"
                r=run(code,Path(client.__file__).parent,sock)
                self.assertEqual(r.returncode,0,r.stderr); self.assertIn('status',r.stdout)
                raw="import socket,sys\ns=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1])\ntry:\n s.sendall(bytes.fromhex(sys.argv[2]));s.shutdown(socket.SHUT_WR);assert s.recv(100)==b''\nexcept (ConnectionResetError,BrokenPipeError): pass"
                for bad in (b"restore\n",b"status extra\n",b"status\nworker\n",b"status\x00\n",b"x"*17):
                    self.assertEqual(run(raw,sock,bad.hex()).returncode,0)
                self.assertEqual(run(raw,sock,b"status\n".hex(),uid=UID+1).returncode,0)
                self.assertEqual(calls,["status"])
                print("REAL_NNP_PEER_UID_AND_REQUEST_NEGATIVES=PASS")
    def test_fixed_helper_pin_and_argv(self):
        with tempfile.TemporaryDirectory(prefix="d2-helper-",dir="/root") as t:
            p=Path(t)/"helper"; raw=b'#!/bin/sh\nprintf "%s|%s|%s\\n" "$#" "$1" "$SUDO_USER"\n'
            p.write_bytes(raw); p.chmod(0o755)
            digest=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
            with patch.object(broker,"HELPER",p),patch.object(broker,"PINS",{digest}):
                self.assertEqual(broker.invoke("status"),(0,b"1|status|sentinelx\n"))
                p.write_bytes(raw+b"# drift\n")
                with self.assertRaises(ValueError): broker.invoke("status")
            print("FIXED_HELPER_PIN_AND_ARGV=PASS")

if __name__=="__main__":
    assert os.geteuid()==0
    unittest.main(verbosity=2)
