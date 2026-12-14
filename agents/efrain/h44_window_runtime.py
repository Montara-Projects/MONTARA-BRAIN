"""Ordinary B window lifecycle. Imported by the existing root wrapper only.
The wrapper retains release, DB/CA pin, services, backups and independent timer.
No invocation path from Core or browser, no new daemon or service.
"""
import contextlib
import fcntl
import json
import os
import stat
import time
from pathlib import Path
from h44_admission_ipc import Server, PATH
from h44_admission_network import RootNetwork
from h44_admission_supervisor import Supervisor, Stopped, Scope, Plan, identifier, digest

def load_plan(profile, sealed_admission, expected_cutoff):
    """Use one plan, not a second authority. Compare Core's admitted scope
    block to the root-sealed plan produced by the existing wrapper.
    The caller has verified profile pin/DB/CA/subjects and ingress exclusivity.
    """
    if type(profile) is not dict or profile.get("authority_mode")!="private-beta-v1":
        raise Stopped("beta authority required")
    if profile.get("environment")!="h43-physical" or type(profile.get("close_at")) is not int:
        raise Stopped("profile mismatch")
    if not (type(expected_cutoff) is int and time.time()<expected_cutoff<=profile["close_at"]):
        raise Stopped("cutoff mismatch")
    p=profile.get("admission")
    if p!=sealed_admission or type(p) is not dict or set(p)!={"schema","window_id","ingress","plans"}:
        raise Stopped("admission plan mismatch")
    if type(p["schema"]) is not int or p["schema"]!=1 or p["ingress"]!="exclusive-vpc-v1":
        raise Stopped("admission mode mismatch")
    if not identifier(p["window_id"]) or type(p["plans"]) is not list or not 1<=len(p["plans"])<=2:
        raise Stopped("plan invalid")
    plans=[]
    for q in p["plans"]:
        base={"owner","project","association_id","mode","device_id"}
        if type(q) is not dict:raise Stopped("plan invalid")
        renewal=q.get("mode")=="renewal"
        if set(q)!=(base|{"predecessor","epoch_id"} if renewal else base):
            raise Stopped("plan fields invalid")
        if not all(identifier(q[k]) for k in ("owner","project","association_id")):
            raise Stopped("scope invalid")
        if renewal:
            t=profile.get("trust_epoch")
            if (len(p["plans"])!=1 or not identifier(q["device_id"]) or
                not digest(q["predecessor"]) or not identifier(q["epoch_id"]) or
                type(t) is not dict or set(t)!={"schema","epoch_id","policy","server_ca","server_ca_sha256"} or
                type(t["schema"]) is not int or t["schema"]!=1 or t["epoch_id"]!=q["epoch_id"] or
                t["policy"]!="h44-180d-v1" or type(t["server_ca"]) is not str or
                not Path(t["server_ca"]).is_absolute() or not digest(t["server_ca_sha256"])):
                raise Stopped("renewal epoch plan invalid")
        elif not ((q["mode"]=="initial" and q["device_id"] is None) or
                  (q["mode"]=="existing" and identifier(q["device_id"]))):
            raise Stopped("device plan invalid")
        plans.append(Plan(Scope(q["owner"],q["project"],q["association_id"]),
                          q["mode"],q["device_id"],q.get("predecessor"),q.get("epoch_id")))
    for k in ("owner","project","association_id"):
        if len({getattr(p.scope,k) for p in plans})!=len(plans):raise Stopped("duplicate scope")
    dev=[p.device_id for p in plans if p.device_id is not None]
    if len(dev)!=len(set(dev)):raise Stopped("duplicate device")
    return p["window_id"],tuple(plans)

def _private_json(path,limit=32768):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and
               stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=limit):
            raise Stopped("private journal invalid")
        data=f.read(limit+1)
        if len(data)!=st.st_size:raise Stopped("private journal changed")
    return json.loads(data)

def _seal_socket(t,server):
    doc={"directory":list(server.dir_identity),"socket":list(server.identity)}
    path=t/"h44-ipc.json"
    with path.open("x",encoding="ascii") as f:
        os.fchmod(f.fileno(),0o600)
        json.dump(doc,f,sort_keys=True);f.flush();os.fsync(f.fileno())
    fd=os.open(t,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def retire_socket_only(workdir,path=PATH):
    """Closure-only. Never adopt a stale or unexpected socket/directory."""
    t=Path(workdir);path=Path(path);directory=path.parent
    if not os.path.lexists(directory):return
    j=_private_json(t/"h44-ipc.json")
    if set(j)!={"directory","socket"}:raise Stopped("IPC journal invalid")
    s=directory.lstat()
    if not(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and
           stat.S_IMODE(s.st_mode)==0o710 and [s.st_dev,s.st_ino]==j["directory"]):
        raise Stopped("IPC directory changed")
    if os.path.lexists(path):
        s=path.lstat()
        if not(stat.S_ISSOCK(s.st_mode) and s.st_uid==0 and
               stat.S_IMODE(s.st_mode)==0o660 and [s.st_dev,s.st_ino]==j["socket"]):
            raise Stopped("IPC socket changed")
        path.unlink()
    directory.rmdir()

class Window:
    """Single process, with the existing global window lock held by caller.
    transaction() uses the exact same close.lock as the independent timer.
    Runtime guard verifies release/service/marker/cutoff outside this class;
    no callback may be constructed from a remote event.
    """
    def __init__(self, *, workdir, network, plans, window_id, cutoff,
                 core_uid, core_gid, guard, ready, path=PATH):
        if os.geteuid()!=0:raise Stopped("root window required")
        self.t=Path(workdir)
        st=self.t.lstat()
        if not (self.t.resolve()==self.t and stat.S_ISDIR(st.st_mode)
                and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700):
            raise Stopped("private window required")
        self.network=network;self.plans=tuple(plans)
        self.window_id,self.cutoff=window_id,cutoff
        self.uid,self.gid=core_uid,core_gid
        self.external_guard,self.ready,self.path=guard,ready,path
        self.supervisor=None;self.server=None
        self._locked=False
        self._deadline=time.monotonic()+max(0,cutoff-time.time())
        self._fd=os.open(self.t/"close.lock",os.O_RDWR|os.O_NOFOLLOW)
        st=os.fstat(self._fd)
        if not (stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1
                and stat.S_IMODE(st.st_mode)==0o600):
            os.close(self._fd)
            raise Stopped("invalid window lock")

    def guard(self):
        return (not os.path.lexists(self.t/"closing") and
                time.time()<self.cutoff and time.monotonic()<self._deadline
                and self.external_guard() is True)

    @contextlib.contextmanager
    def transaction(self):
        if self._locked:raise Stopped("nested close lock")
        end=time.monotonic()+2
        while True:
            try:fcntl.flock(self._fd,fcntl.LOCK_EX|fcntl.LOCK_NB);break
            except BlockingIOError:
                if time.monotonic()>=end:raise Stopped("close lock busy")
                time.sleep(.025)
        self._locked=True
        try:yield
        finally:
            self._locked=False
            fcntl.flock(self._fd,fcntl.LOCK_UN)

    def start(self):
        with self.transaction():
            if not self.guard():raise Stopped("window not admitted")
            # No open source on startup, regardless of planned identities.
            self.network.arm()
            self.supervisor=Supervisor(window_id=self.window_id,plans=self.plans,
                cutoff=self.cutoff,network=self.network)
            self.server=Server(core_uid=self.uid,core_gid=self.gid,
                supervisor=self.supervisor,transaction=self.transaction,
                guard=self.guard,path=self.path)
            self.server.open()
            _seal_socket(self.t,self.server)
            if not self.guard():raise Stopped("window not admitted")
            # Readiness is an internal sanitized marker; NOT a lease/identity.
            self.ready()

    def run(self):
        try:
            self.start()
            while self.guard():self.server.step()
        finally:
            self.close()

    def close(self):
        """Close even after failure. Always attempt socket and origin closure.
        Actual wrapper/cutoff retains responsibility for durable backup and
        exact profile/service restoration. No reinitialization or replay.
        """
        failed=False
        try:
            with self.transaction():
                # Timer/normal close both obey the same lock and closing marker.
                (self.t/"closing").touch(mode=0o600,exist_ok=True)
                if self.server is not None:
                    try:
                        if not os.path.lexists(self.path.parent):
                            # Independent cutoff already retired the pinned directory.
                            if self.server.listener is not None:self.server.listener.close()
                            self.server.listener=None
                        else:self.server.close()
                    except Exception:failed=True
                if self.supervisor is not None:
                    try:self.supervisor.close()
                    except Exception:failed=True
                # A partially failed start may not have constructed Supervisor.
                for action in (self.network.deny,self.network.stop_origin):
                    try:action()
                    except Exception:failed=True
        finally:
            os.close(self._fd)
        if failed:raise Stopped("window closure review")

def retire_network_only(workdir):
    """Independent close helper's exact network phase; no reopening.
    Must be called under the existing close lock with closing marker set.
    Service/profile/backup closure remains the existing wrapper's job.
    If no journal exists because start never reached network arm, caller
    verifies baseline directly; this routine intentionally refuses adoption.
    """
    t=Path(workdir)
    st=(t/"closing").lstat()
    if not (stat.S_ISREG(st.st_mode) and st.st_uid==0):
        raise Stopped("closure marker required")
    net=RootNetwork.for_closure(t)
    failed=False
    for action in (net.deny,net.stop_origin,net.retire,lambda:retire_socket_only(t)):
        try:action()
        except Exception:failed=True
    if failed:raise Stopped("network retirement review")
