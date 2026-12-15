"""Root persistent-v1 adapter to the existing supervisor, IPC and window lock.

The finite service authority bound is not a user's session deadline.
Every invocation uses a fresh generation supplied by the root host runner.
"""
import json
from h44_window_runtime import Window,_seal_socket
from h44_admission_ipc import Server
from h44_admission_supervisor import Plan,Scope,Stopped,identifier
from h44_persistent_supervisor import PersistentSupervisor,MAX_TRUSTED_HORIZON

def need(ok):
    if not ok:raise Stopped("persistent profile refused")

def load_persistent(profile,sealed_admission,service_until):
    need(type(profile) is dict and profile.get("authority_mode")=="private-beta-v1"
         and profile.get("environment")=="h43-physical"
         and profile.get("service_mode")=="persistent-v1" and profile.get("leaf_policy")=="leaf-7d-v1"
         and "close_at" in profile and profile["close_at"] is None
         and type(service_until) is int and profile.get("service_until")==service_until)
    n=profile.get("session_seconds")
    need(type(n) is int and 300<n<=MAX_TRUSTED_HORIZON)
    a=profile.get("admission")
    need(a==sealed_admission and type(a) is dict and set(a)=={"schema","window_id","ingress","plans"}
         and type(a["schema"]) is int and a["schema"]==1 and identifier(a["window_id"])
         and a["ingress"]=="exclusive-vpc-v1" and type(a["plans"]) is list and 1<=len(a["plans"])<=2)
    plans=[]
    for q in a["plans"]:
        need(type(q) is dict and set(q)=={"owner","project","association_id","mode","device_id"}
             and q["mode"]=="existing" and all(identifier(q[k]) for k in ("owner","project","association_id","device_id")))
        plans.append(Plan(Scope(q["owner"],q["project"],q["association_id"]),"existing",q["device_id"]))
    for key in ("owner","project","association_id"):
        need(len({getattr(p.scope,key) for p in plans})==len(plans))
    need(len({p.device_id for p in plans})==len(plans))
    return a["window_id"],tuple(plans),n

class PersistentWindow(Window):
    def __init__(self,*,service_until,max_session_seconds,**kwargs):
        # Window already provides private directory, lock, socket retirement,
        # exact guard and closure. Its finite cutoff here is service authority,
        # not the old LAB timer and not the duration of a device lease.
        super().__init__(cutoff=service_until,**kwargs)
        need(type(max_session_seconds) is int and 300<max_session_seconds<=MAX_TRUSTED_HORIZON)
        need(self.network.persistent is True and self.network.ttl_limit==max_session_seconds)
        self.max_session_seconds=max_session_seconds

    def start(self):
        with self.transaction():
            need(self.guard())
            self.network.arm()
            self.supervisor=PersistentSupervisor(window_id=self.window_id,plans=self.plans,
                max_session_seconds=self.max_session_seconds,service_until=self.cutoff,network=self.network)
            self.server=Server(core_uid=self.uid,core_gid=self.gid,supervisor=self.supervisor,
                transaction=self.transaction,guard=self.guard,path=self.path)
            self.server.open()
            _seal_socket(self.t,self.server)
            need(self.guard())
            self.ready()
