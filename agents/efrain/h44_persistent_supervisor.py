"""Persistent-v1 lease supervisor, using the existing authenticated IPC boundary.

Availability of the process is not a lease. A new boot generation must be
provided by the root composition; no leases or nonce authority restored.
The laboratory Supervisor is left unchanged.
"""
from dataclasses import dataclass
import math
import time
from h44_admission_supervisor import (Supervisor,Admission,Confirmation,Retirement,
    Plan,Scope,Lease,Stopped,Rejected,require,identifier,digest,public_ipv4)

FRESH_SECONDS=300
MAX_REPLAY_RECORDS=4096
MAX_TRUSTED_HORIZON=28800  # 8h, trusted composition may choose smaller

@dataclass(frozen=True)
class PersistentAdmission(Admission):
    session_until: int

@dataclass(frozen=True)
class PersistentConfirmation(Confirmation):
    session_until: int

class PersistentSupervisor(Supervisor):
    persistent=True

    def __init__(self,*,window_id,plans,network,max_session_seconds,service_until,
                 wall=time.time,mono=time.monotonic):
        plans=tuple(plans)
        require(identifier(window_id) and 1<=len(plans)<=2)
        require(all(type(p) is Plan and type(p.scope) is Scope and p.mode=="existing"
                    and identifier(p.device_id) and p.predecessor is None and p.epoch_id is None
                    and all(identifier(s) for s in (p.scope.owner,p.scope.project,p.scope.association_id))
                    for p in plans))
        for key in ("owner","project","association_id"):
            require(len({getattr(p.scope,key) for p in plans})==len(plans))
        require(len({p.device_id for p in plans})==len(plans))
        now,m=wall(),mono()
        require(math.isfinite(now) and math.isfinite(m) and type(service_until) is int and service_until>now+8)
        require(type(max_session_seconds) is int and FRESH_SECONDS<max_session_seconds<=MAX_TRUSTED_HORIZON)
        self.window_id=window_id;self.plans={p.scope:p for p in plans}
        self.network,self.wall,self.mono=network,wall,mono
        self.service_until=service_until
        self.service_mono=m+service_until-now
        self.max_session_seconds=max_session_seconds
        self.last_wall,self.last_mono=now,m
        self.leases={};self.events={};self.challenges={}
        self.closed=False
        self._apply({})

    def _time(self):
        if self.closed:raise Stopped("persistent supervisor closed")
        now,m=self.wall(),self.mono()
        if (not math.isfinite(now) or not math.isfinite(m) or
            now<self.last_wall or m<self.last_mono or now>=self.service_until or m>=self.service_mono):
            self._stop()
            raise Stopped("service authority expired or clock regression")
        self.last_wall,self.last_mono=now,m
        return now,m

    def _prune(self,now,m):
        # Both clocks must have passed the freshness bound before eviction.
        self.events={k:b for k,b in self.events.items() if now<b[0] or m<b[1]}
        active={g.admission.challenge for g in self.leases.values()}
        self.challenges={k:b for k,b in self.challenges.items()
                         if k in active or now<b[0] or m<b[1]}

    def _remember(self,e,now,m):
        self.events[e.event_id]=(e.issued_at+FRESH_SECONDS,m+FRESH_SECONDS)

    def _hold_challenge(self,a,until,mono_until):
        self.challenges[a.challenge]=(until+FRESH_SECONDS,mono_until+FRESH_SECONDS)

    def _sync(self,now,m):
        self.leases={s:g for s,g in self.leases.items()
                     if now+8<g.epoch_until and m+8<g.mono_until}
        self._prune(now,m)
        sources={}
        for g in self.leases.values():
            deadline=math.floor(min(g.mono_until,m+g.epoch_until-now,
                                     self.service_mono,m+self.service_until-now))
            ip=g.admission.observed_ipv4
            sources[ip]=max(sources.get(ip,0),deadline)
        return self._apply(sources)

    def _common(self,e,now,m):
        require(type(e.scope) is Scope and e.scope in self.plans)
        require(e.window_id==self.window_id and identifier(e.event_id) and digest(e.challenge))
        require(identifier(e.device_id) and e.device_id==self.plans[e.scope].device_id)
        require(digest(e.certificate_sha256) and type(e.issued_at) is int
                and 0<=now-e.issued_at<FRESH_SECONDS)
        self._prune(now,m)
        require(e.event_id not in self.events and len(self.events)<MAX_REPLAY_RECORDS)

    def admit(self,e):
        require(type(e) is PersistentAdmission)
        now,m=self._time()
        self._sync(now,m)
        now,m=self._time();self._common(e,now,m)
        require(e.mode=="existing" and digest(e.session_hash)
                and e.scope not in self.leases and e.challenge not in self.challenges
                and len(self.challenges)<MAX_REPLAY_RECORDS)
        require(not any(g.phase=="pending" for g in self.leases.values()))
        public_ipv4(e.observed_ipv4)
        require(type(e.session_until) is int and now+8<e.session_until<=
                min(e.issued_at+self.max_session_seconds,self.service_until))
        require(type(e.expires_at) is int and now+8<e.expires_at<=
                min(e.issued_at+FRESH_SECONDS,e.session_until,self.service_until))
        self._remember(e,now,m)
        until=min(self.service_mono,m+e.expires_at-now)
        self._hold_challenge(e,e.session_until,min(self.service_mono,m+e.session_until-now))
        self.leases[e.scope]=Lease(e,"pending",e.expires_at,until)
        live=self._sync(*self._time())
        now,m=self._time()
        if e.scope not in self.leases or e.observed_ipv4 not in live or now+8>=e.expires_at:
            self._stop();raise Stopped("pending readback expired; no acknowledgement")
        return "pending"

    def confirm(self,e):
        require(type(e) is PersistentConfirmation)
        now,m=self._time();self._common(e,now,m)
        g=self.leases.get(e.scope)
        require(g is not None and g.phase=="pending" and now+8<g.epoch_until and m+8<g.mono_until)
        a=g.admission
        require((e.challenge,e.mode,e.device_id,e.certificate_sha256,e.session_hash)==
                (a.challenge,a.mode,a.device_id,a.certificate_sha256,a.session_hash)
                and e.issued_at>=a.issued_at)
        bounds=(e.credential_until,e.registry_until,e.ca_until,e.session_until)
        require(all(type(x) is int and now+8<x for x in bounds))
        # A session cannot be extended by a late confirmation or traffic.
        require(e.session_until==a.session_until and e.session_until<=a.issued_at+self.max_session_seconds)
        until=min(self.service_until,*bounds)
        mono_until=min(self.service_mono,m+until-now)
        self._remember(e,now,m)
        # Keep the challenge through the bound fixed at admission, even if a
        # certificate/registry limit shortens the resulting active lease.
        self._hold_challenge(a,a.session_until,min(self.service_mono,m+a.session_until-now))
        self.leases[e.scope]=Lease(a,"active",until,mono_until)
        live=self._sync(*self._time())
        now,m=self._time()
        if e.scope not in self.leases or a.observed_ipv4 not in live or now+8>=until:
            self._stop();raise Stopped("active readback expired; no acknowledgement")
        return "active"

    def retire(self,e):
        require(type(e) is Retirement)
        now,m=self._time();self._common(e,now,m)
        g=self.leases.get(e.scope);require(g is not None)
        a=g.admission
        require((e.challenge,e.device_id,e.certificate_sha256)==
                (a.challenge,a.device_id,a.certificate_sha256) and e.issued_at>=a.issued_at)
        self._remember(e,now,m)
        # Keep the challenge tombstone through its original authority horizon.
        del self.leases[e.scope]
        self._sync(*self._time())
        return "retired"
