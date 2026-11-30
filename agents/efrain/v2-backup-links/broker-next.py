#!/usr/bin/python3 -I
"""Single request per systemd-accepted local socket. Fixed six audited verbs."""
import hashlib
import os
from pathlib import Path
import pwd
import socket
import stat
import struct
import subprocess

ACTIONS=(b"status",b"start",b"stop",b"restart",b"backup",b"worker")
HELPER=Path("/usr/local/sbin/montara-v2-ops-root")
PINS={"e5945b0894bcab5e178d180c4e6c5676421c7b47","be12848b4a2b6fc4ce1abdf32fc6e4478b9c2be5"}
LIMIT=16384

def request(s,uid):
    if s.family!=socket.AF_UNIX: raise ValueError("peer")
    _,peer,_=struct.unpack("3i",s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    if peer!=uid: raise ValueError("peer")
    s.settimeout(3)
    data=b""
    while True:
        chunk=s.recv(17-len(data))
        if not chunk: break
        data+=chunk
        if len(data)>16: raise ValueError("request")
    if not data.endswith(b"\n") or data[:-1] not in ACTIONS: raise ValueError("request")
    return data[:-1].decode("ascii")

def invoke(action):
    p=HELPER
    if p.resolve()!=p: raise ValueError("helper")
    for q in p.parents:
        st=q.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022: raise ValueError("parent")
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o755 or st.st_nlink!=1: raise ValueError("helper")
    data=p.read_bytes()
    if hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest() not in PINS: raise ValueError("pin")
    # SO_PEERCRED, not the environment variable, authenticates the caller.
    r=subprocess.run([str(p),action],env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C","HOME":"/root","SUDO_USER":"sentinelx"},cwd="/",stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=850)
    if r.returncode not in (0,1) or len(r.stdout)>LIMIT: raise ValueError("result")
    return r.returncode,r.stdout

def serve(s,uid,operation=invoke):
    try: action=request(s,uid)
    except (ValueError,OSError): return
    try: rc,out=operation(action)
    except Exception: rc,out=1,b"BROKER_REVIEW_REQUIRED_NO_RETRY\n"
    try:
        s.settimeout(3)
        s.sendall(str(rc).encode()+b"\n"+out)
    except OSError: pass

if __name__=="__main__":
    if os.geteuid()!=0: raise SystemExit(1)
    os.umask(0o077)
    with socket.socket(fileno=0) as s:
        serve(s,pwd.getpwnam("sentinelx").pw_uid)
