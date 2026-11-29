#!/usr/bin/python3 -I
"""Only the two existing root-owned launchers call this local transport."""
import os
import pwd
import socket
import struct
import sys

def call(action,path="/run/montara-v2-ops.sock"):
    if action not in ("status","start","stop","restart","backup","worker"): raise ValueError("action")
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(900)
        s.connect(path)
        _,uid,_=struct.unpack("3i",s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid!=0: raise ValueError("peer")
        s.sendall(action.encode("ascii")+b"\n")
        s.shutdown(socket.SHUT_WR)
        data=b""
        while True:
            chunk=s.recv(16387-len(data))
            if not chunk: break
            data+=chunk
            if len(data)>16386: raise ValueError("response")
    rc,sep,out=data.partition(b"\n")
    if not sep or rc not in (b"0",b"1") or not out: raise ValueError("response")
    return int(rc),out

if __name__=="__main__":
    if os.getuid()!=pwd.getpwnam("sentinelx").pw_uid or len(sys.argv)!=2: raise SystemExit(2)
    try:
        rc,out=call(sys.argv[1])
        sys.stdout.buffer.write(out)
        raise SystemExit(rc)
    except (OSError,ValueError):
        print("BROKER_UNAVAILABLE_OR_RESULT_UNCERTAIN_NO_RETRY")
        raise SystemExit(1)
