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
from h44_admission_supervisor import Supervisor, Stopped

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
                    try:self.server.close()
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
    for action in (net.deny,net.stop_origin,net.retire):
        try:action()
        except Exception:failed=True
    if failed:raise Stopped("network retirement review")
