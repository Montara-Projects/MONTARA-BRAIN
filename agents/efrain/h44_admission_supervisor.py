"""H4.4 B: root supervisor lease lifecycle. No listener or commands at import.
Only a verified local Core adapter may construct these internal events.
The event transport/peer authentication and installation are separate gates.
No acceptance of browser JSON, Access JWT, IP-only identity or media grants.
"""
from dataclasses import dataclass, field
from ipaddress import IPv4Address
import math
import re
import time
from uuid import UUID

class Rejected(Exception):
    """No admission side effects. Do not retry an uncertain accepted event."""

class Stopped(RuntimeError):
    """Fail closed; caller must preserve state and execute independent closure."""

def require(ok):
    if not ok:
        raise Rejected("admission rejected")

def identifier(s):
    if type(s) is not str:return False
    try:
        u=UUID(s)
        return u.version==4 and str(u)==s
    except ValueError:return False

def digest(s):
    return type(s) is str and re.fullmatch(r"[0-9a-f]{64}", s) is not None

def public_ipv4(s):
    require(type(s) is str)
    try:
        ip = IPv4Address(s)
    except ValueError:
        raise Rejected("admission rejected") from None
    require(str(ip) == s and ip.is_global and not (
        ip.is_multicast or ip.is_reserved or ip.is_loopback))
    return s

@dataclass(frozen=True)
class Scope:
    owner: str = field(repr=False)
    project: str = field(repr=False)
    association_id: str = field(repr=False)

@dataclass(frozen=True)
class Plan:
    scope: Scope
    mode: str
    # Existing device fixed before launch; initial device bound by issued ledger.
    device_id: str | None = field(default=None, repr=False)
    predecessor: str | None = field(default=None, repr=False)
    epoch_id: str | None = field(default=None, repr=False)

@dataclass(frozen=True)
class Admission:
    # Internal admission-v1 fields; only from authenticated Core adapter.
    window_id: str = field(repr=False)
    event_id: str = field(repr=False)
    challenge: str = field(repr=False)
    scope: Scope
    mode: str
    device_id: str = field(repr=False)
    certificate_sha256: str = field(repr=False)
    session_hash: str = field(repr=False)
    observed_ipv4: str = field(repr=False)
    issued_at: int
    expires_at: int

@dataclass(frozen=True)
class Confirmation:
    # Local internal event following real pair-confirm / hello and registry readback.
    window_id: str = field(repr=False)
    event_id: str = field(repr=False)
    challenge: str = field(repr=False)
    scope: Scope
    mode: str
    device_id: str = field(repr=False)
    certificate_sha256: str = field(repr=False)
    session_hash: str = field(repr=False)
    issued_at: int
    # Bounds are verified by the Core adapter, not supplied by browser.
    credential_until: int
    registry_until: int
    ca_until: int

@dataclass(frozen=True)
class Retirement:
    window_id: str = field(repr=False)
    event_id: str = field(repr=False)
    challenge: str = field(repr=False)
    scope: Scope
    device_id: str = field(repr=False)
    certificate_sha256: str = field(repr=False)
    issued_at: int

@dataclass(frozen=True)
class Lease:
    admission: Admission = field(repr=False)
    phase: str
    epoch_until: int
    mono_until: float

class Supervisor:
    """Single writer under the existing window lock. Never reopen on restart.

    Network contract: reconcile({IPv4: absolute monotonic deadline}) must
    return only after effective exact readback. deny() and stop_origin() are
    distinct closure attempts; independent kernel expiry and cutoff remain
    mandatory. No event ACK until reconcile returns.
    """
    def __init__(self, *, window_id, plans, cutoff, network, wall=time.time,
                 mono=time.monotonic):
        plans = tuple(plans)
        require(identifier(window_id) and 1 <= len(plans) <= 2)
        require(all(type(p) is Plan and type(p.scope) is Scope for p in plans))
        for p in plans:
            require(all(identifier(s) for s in (
                p.scope.owner, p.scope.project, p.scope.association_id)))
            require(((p.mode == "initial" and p.device_id is None) or
                     (p.mode == "existing" and identifier(p.device_id))) and
                    p.predecessor is None and p.epoch_id is None or
                    (p.mode == "renewal" and len(plans)==1 and identifier(p.device_id)
                     and digest(p.predecessor) and identifier(p.epoch_id)))
        for key in ("owner", "project", "association_id"):
            require(len({getattr(p.scope, key) for p in plans}) == len(plans))
        devices = [p.device_id for p in plans if p.device_id is not None]
        require(len(devices) == len(set(devices)))
        now, m = wall(), mono()
        require(math.isfinite(now) and math.isfinite(m) and
                type(cutoff) is int and now < cutoff <= now + 3600)
        self.window_id, self.plans, self.cutoff = window_id, {p.scope:p for p in plans}, cutoff
        self.network, self.wall, self.mono = network, wall, mono
        self.cutoff_mono = m + cutoff - now
        self.last_wall, self.last_mono = now, m
        self.leases, self.events, self.challenges = {}, set(), set()
        self.one_shot_consumed=set()
        self.closed = False
        # The integration must have armed independent cutoff and verified empty set first.
        self._apply({})

    def _stop(self):
        self.closed = True
        self.leases.clear()
        failed = False
        for action in (self.network.deny, self.network.stop_origin):
            try:
                action()
            except Exception:
                failed = True
        if failed:
            raise Stopped("closure review; independent cutoff required") from None

    def close(self):
        if not self.closed:
            self._stop()

    def _time(self):
        if self.closed:
            raise Stopped("window closed")
        now, m = self.wall(), self.mono()
        if (not math.isfinite(now) or not math.isfinite(m) or
                now < self.last_wall or m < self.last_mono):
            self._stop()
            raise Stopped("clock regression")
        self.last_wall, self.last_mono = now, m
        if now >= self.cutoff or m >= self.cutoff_mono:
            self._stop()
            raise Stopped("window cutoff")
        return now, m

    def _apply(self, desired):
        try:
            live=self.network.reconcile(desired)
            if not isinstance(live,(set,frozenset)) or not live<=set(desired):
                raise RuntimeError("network readback invalid")
            return live
        except Exception:
            self._stop()
            raise Stopped("network reconciliation failed; preserve evidence") from None

    def _sync(self, now, m):
        self.leases = {s:g for s,g in self.leases.items()
                       if now + 8 < g.epoch_until and m + 8 < g.mono_until}
        sources = {}
        for g in self.leases.values():
            deadline = math.floor(min(g.mono_until, m + g.epoch_until - now,
                           self.cutoff_mono, m + self.cutoff - now))
            ip = g.admission.observed_ipv4
            sources[ip] = max(sources.get(ip, 0), deadline)
        return self._apply(sources)

    def tick(self):
        self._sync(*self._time())

    def _common(self, e, now):
        require(all(identifier(s) for s in (e.scope.owner,e.scope.project,e.scope.association_id)))
        require(e.window_id == self.window_id and e.scope in self.plans)
        require(identifier(e.event_id) and e.event_id not in self.events)
        require(digest(e.challenge) and identifier(e.device_id))
        require(digest(e.certificate_sha256) and type(e.issued_at) is int)
        # No future event; explicit finite transport freshness.
        require(0 <= now - e.issued_at < 300)
        # Bounded replay ledger; never evict a consumed nonce in a live window.
        if len(self.events) >= 128:
            self._stop()
            raise Stopped("event capacity exhausted")

    def admit(self, e):
        require(type(e) is Admission and type(e.scope) is Scope)
        now,m = self._time()
        self._common(e, now)
        require(e.scope not in self.leases and e.challenge not in self.challenges)
        require(not any(g.phase == "pending" and now < g.epoch_until and
                        m < g.mono_until for g in self.leases.values()))
        p = self.plans[e.scope]
        require(e.mode == p.mode and (p.device_id is None or e.device_id == p.device_id))
        require(e.scope not in self.one_shot_consumed)
        # Only the new fingerprint can enter the renewal lease. Historical
        # predecessor is an identity anchor, never an authorization.
        if p.mode=="renewal":require(e.certificate_sha256!=p.predecessor)
        require(not any(q.scope!=e.scope and q.device_id==e.device_id for q in self.plans.values()))
        require(digest(e.session_hash))
        require(not any(g.admission.device_id == e.device_id for g in self.leases.values()))
        public_ipv4(e.observed_ipv4)
        require(type(e.expires_at) is int and now + 8 < e.expires_at <=
                min(e.issued_at + 300, self.cutoff))
        # Consume BEFORE effect; failure never permits replay/reopen.
        self.events.add(e.event_id)
        self.challenges.add(e.challenge)
        if e.mode in ("initial","renewal"):self.one_shot_consumed.add(e.scope)
        self.leases[e.scope] = Lease(e, "pending", e.expires_at,
            min(self.cutoff_mono, m + e.expires_at - now))
        live=self._sync(*self._time())
        now,m=self._time()
        if e.scope not in self.leases or e.observed_ipv4 not in live or now>=e.expires_at:
            self._stop()
            raise Stopped("pending readback expired; no acknowledgement")
        return "pending"

    def confirm(self, e):
        require(type(e) is Confirmation and type(e.scope) is Scope)
        now,m = self._time()
        self._common(e, now)
        g = self.leases.get(e.scope)
        require(g is not None and g.phase == "pending" and
                now < g.epoch_until and m < g.mono_until)
        a = g.admission
        require((e.challenge,e.mode,e.device_id,e.certificate_sha256,e.session_hash) ==
                (a.challenge,a.mode,a.device_id,a.certificate_sha256,a.session_hash))
        require(e.issued_at >= a.issued_at)
        bounds = (e.credential_until,e.registry_until,e.ca_until)
        require(all(type(x) is int and now + 8 < x for x in bounds))
        until = min(self.cutoff,*bounds)
        self.events.add(e.event_id)
        self.leases[e.scope] = Lease(a,"active",until,
                                     min(self.cutoff_mono,m+until-now))
        live=self._sync(*self._time())
        now,m=self._time()
        if e.scope not in self.leases or a.observed_ipv4 not in live or now>=until:
            self._stop()
            raise Stopped("active readback expired; no acknowledgement")
        return "active"

    def retire(self, e):
        require(type(e) is Retirement and type(e.scope) is Scope)
        now,m = self._time()
        self._common(e, now)
        g = self.leases.get(e.scope)
        require(g is not None)
        a = g.admission
        require((e.challenge,e.device_id,e.certificate_sha256) ==
                (a.challenge,a.device_id,a.certificate_sha256) and
                e.issued_at >= a.issued_at)
        self.events.add(e.event_id)
        del self.leases[e.scope]
        self._sync(*self._time())
        return "retired"
