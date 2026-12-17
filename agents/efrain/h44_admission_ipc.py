"""H44 B: local admission-v1 server, inside the existing root supervisor.
No standalone listener, no HTTP, no commands or paths from request.
The Core peer is pinned by SO_PEERCRED and filesystem DAC. Wire framing is
one length-prefixed UTF-8 JSON request, write EOF, one response, close.
"""
import json
import os
import socket
import stat
import struct
import time
from pathlib import Path
from h44_admission_supervisor import (Admission, Confirmation, Retirement,
    Scope, Rejected, Stopped)

LIMIT=4096
READ_SECONDS=2
PATH=Path("/run/montara-h44-admission/admission.sock")
COMMON={"window_id","event_id","challenge","owner","project","association_id",
        "device_id","certificate_sha256","issued_at"}
FIELDS={
    "admit":COMMON|{"mode","session_hash","observed_ipv4","expires_at"},
    "confirm":COMMON|{"mode","session_hash","credential_until","registry_until","ca_until"},
    "retire":COMMON,
}
INTS={"issued_at","expires_at","credential_until","registry_until","ca_until"}
TYPES={"admit":Admission,"confirm":Confirmation,"retire":Retirement}
SUCCESS={"admit":"pending","confirm":"active","retire":"retired"}
STATUSES=frozenset(SUCCESS.values())|{"denied","stopped"}

def require(ok):
    if not ok:raise Rejected("admission denied")

def unique(pairs):
    out={}
    for k,v in pairs:
        require(k not in out)
        out[k]=v
    return out

def no_constant(_):
    raise Rejected("admission denied")

def decode(raw,*,persistent=False):
    try:
        require(0<len(raw)<=LIMIT)
        doc=json.loads(raw.decode("utf-8",errors="strict"),
            object_pairs_hook=unique,parse_constant=no_constant)
        require(type(doc) is dict and set(doc)=={"schema","op","event"})
        require(type(doc["schema"]) is int and doc["schema"]==1)
        op,e=doc["op"],doc["event"]
        require(type(op) is str and op in TYPES)
        require(type(persistent) is bool)
        fields=FIELDS[op]
        if persistent and op in ("admit","confirm"):
            fields=fields|{"session_until"}
        require(type(e) is dict and set(e)==fields)
        for k,v in e.items():
            integer=k in INTS or (persistent and k=="session_until")
            require(type(v) is (int if integer else str))
            if integer:require(0<=v<=2**63-1)
            else:require(1<=len(v)<=128)
        scope=Scope(e["owner"],e["project"],e["association_id"])
        data={k:v for k,v in e.items() if k not in {"owner","project","association_id"}}
        cls=TYPES[op]
        if persistent:
            from h44_persistent_supervisor import PersistentAdmission,PersistentConfirmation
            cls={"admit":PersistentAdmission,"confirm":PersistentConfirmation,"retire":Retirement}[op]
        return op,cls(scope=scope,**data)
    except (UnicodeError,ValueError,TypeError,RecursionError,OverflowError):
        raise Rejected("admission denied") from None

def _read_exact(sock,n,end):
    out=bytearray()
    while len(out)<n:
        remaining=end-time.monotonic()
        if remaining<=0:raise TimeoutError()
        sock.settimeout(remaining)
        chunk=sock.recv(n-len(out))
        if not chunk:raise EOFError()
        out.extend(chunk)
    return bytes(out)

def read_frame(sock):
    end=time.monotonic()+READ_SECONDS
    n=struct.unpack("!I",_read_exact(sock,4,end))[0]
    require(0<n<=LIMIT)
    data=_read_exact(sock,n,end)
    remaining=end-time.monotonic()
    if remaining<=0:raise TimeoutError()
    sock.settimeout(remaining)
    require(sock.recv(1)==b"")
    return data

def frame(doc):
    data=json.dumps(doc,separators=(",",":"),ensure_ascii=True).encode("ascii")
    require(0<len(data)<=LIMIT)
    return struct.pack("!I",len(data))+data

def send_status(sock,status):
    require(status in STATUSES)
    sock.settimeout(READ_SECONDS)
    sock.sendall(frame({"schema":1,"status":status}))

def peer(sock):
    pid,uid,gid=struct.unpack("3i",sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    return pid,uid,gid

class Server:
    """Root-only pathname; no stale socket adoption or unlink-on-open.
    scope/lock/independent cutoff are supplied by the existing root wrapper.
    A peer denied by DAC or SO_PEERCRED cannot create an event.
    """
    def __init__(self,*,core_uid,core_gid,supervisor,transaction,guard,path=PATH):
        require(os.geteuid()==0 and type(core_uid) is int and core_uid>0)
        require(type(core_gid) is int and core_gid>0)
        self.uid,self.gid=core_uid,core_gid
        self.supervisor,self.transaction,self.guard=supervisor,transaction,guard
        self.path=Path(path);self.directory=self.path.parent
        require(self.path.name=="admission.sock")
        require(self.directory.parent==Path("/run"))
        require(self.directory.parent.resolve()==self.directory.parent)
        self.listener=None;self.identity=None;self.dir_identity=None
        self.next_tick=time.monotonic()+5

    @staticmethod
    def _identity(path):
        s=path.lstat()
        return s,(s.st_dev,s.st_ino)

    def open(self):
        require(self.guard() is True and self.listener is None)
        # mkdir fails on collisions, including symlinks. Never chmod existing objects.
        self.directory.mkdir(mode=0o700)
        st,self.dir_identity=self._identity(self.directory)
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==0)
        os.chown(self.directory,0,self.gid)
        os.chmod(self.directory,0o710)
        s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.listener=s
        try:
            require(self.guard() is True)
            # bind is exclusive. No writable directory for the Core peer.
            s.bind(str(self.path))
            st,self.identity=self._identity(self.path)
            require(stat.S_ISSOCK(st.st_mode) and st.st_uid==0)
            os.chown(self.path,0,self.gid)
            os.chmod(self.path,0o660)
            self._verify()
            s.listen(2)
            s.settimeout(.25)
        except BaseException:
            self.close()
            raise

    def _verify(self):
        d,di=self._identity(self.directory)
        p,pi=self._identity(self.path)
        require(di==self.dir_identity and pi==self.identity)
        require(stat.S_ISDIR(d.st_mode) and d.st_uid==0 and d.st_gid==self.gid
                and stat.S_IMODE(d.st_mode)==0o710)
        require(stat.S_ISSOCK(p.st_mode) and p.st_uid==0 and p.st_gid==self.gid
                and stat.S_IMODE(p.st_mode)==0o660)

    def close(self):
        if self.listener is not None:
            self.listener.close();self.listener=None
        # Only unlink our exact inode. Leave any ambiguity for recovery.
        if self.identity is not None:
            st,pi=self._identity(self.path)
            require(pi==self.identity and stat.S_ISSOCK(st.st_mode) and st.st_uid==0)
            self.path.unlink();self.identity=None
        if self.dir_identity is not None:
            st,di=self._identity(self.directory)
            require(di==self.dir_identity and stat.S_ISDIR(st.st_mode) and st.st_uid==0)
            self.directory.rmdir();self.dir_identity=None

    def _fatal(self):
        # Don't fabricate ACK if guard, transport or readback is uncertain.
        self.supervisor.close()
        raise Stopped("admission stopped")

    def _request(self,conn):
        pid,uid,gid=peer(conn)
        if not (pid>0 and uid==self.uid and gid==self.gid):
            return
        try:
            op,event=decode(read_frame(conn),persistent=getattr(self.supervisor,"persistent",False) is True)
        except (Rejected,EOFError,TimeoutError,OSError):
            # No event dispatched, so a denied response is safe, if possible.
            try:send_status(conn,"denied")
            except OSError:pass
            return
        # Serialise with the same cutoff close lock, including the final ACK.
        with self.transaction():
            try:
                self._verify()
            except Exception:
                self._fatal()
            try:
                if self.guard() is not True:self._fatal()
                status=getattr(self.supervisor,op)(event)
                if status!=SUCCESS[op] or self.guard() is not True:self._fatal()
            except Rejected:
                try:send_status(conn,"denied")
                except OSError:pass
                return
            except Stopped:
                try:send_status(conn,"stopped")
                except OSError:pass
                raise
            except Exception:
                self._fatal()
            try:send_status(conn,status)
            except OSError:
                # The event may have taken effect. Never retry/continue.
                self._fatal()

    def step(self):
        if self.guard() is not True:
            with self.transaction():self._fatal()
        if time.monotonic()>=self.next_tick:
            with self.transaction():
                if self.guard() is not True:self._fatal()
                # Kernel expiry is independent; periodic readback is bounded.
                self.supervisor.tick()
            self.next_tick=time.monotonic()+5
        try:conn,_=self.listener.accept()
        except TimeoutError:return
        with conn:self._request(conn)
