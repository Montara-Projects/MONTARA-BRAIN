"""QA-only H4.4 JM compartment boundary, source slices from Core 5895e883e21d3cb3e59f154c832cb8e6016428a1.
No live credentials, CA creation, login, TLS, systemd, host access or deployment.
Exact Core AuthenticationService source; peer lookup and identity methods sliced,
only fixture class bases changed. Transport, lifecycle clock and issuer are
separate already-accredited mechanisms, not claimed verified by this fixture.
"""
import sqlite3,hashlib,time
from dataclasses import dataclass,field
from uuid import uuid4
from contextlib import contextmanager
AUTH_SOURCE="\"\"\"OIDC browser ceremony and bounded opaque server-side sessions.\"\"\"\nfrom dataclasses import dataclass\nfrom collections import deque\nimport base64\nimport hashlib\nfrom pathlib import Path\nimport secrets\nimport threading\nimport time\nfrom typing import Protocol\n\n\nclass AuthError(RuntimeError):\n    \"\"\"Authentication rejected, without provider/token details.\"\"\"\n\n\n@dataclass(frozen=True)\nclass OIDCSettings:\n    issuer: str\n    authorization_endpoint: str\n    token_endpoint: str\n    jwks_uri: str\n    client_id: str\n    client_secret_file: Path\n    public_origin: str\n\n    @property\n    def redirect_uri(self):\n        return self.public_origin + \"/auth/callback\"\n\n\nclass IdentityStore(Protocol):\n    def resolve_identity(self, issuer: str, subject: str) -> str: ...\n\n\nclass Provider(Protocol):\n    def authorization_url(self, state: str, nonce: str, challenge: str) -> str: ...\n    def exchange(self, code: str, verifier: str, nonce: str) -> tuple[str, str]: ...\n\n\n@dataclass(frozen=True)\nclass Pending:\n    state: str\n    nonce: str\n    verifier: str\n    expires: float\n\n\n@dataclass(frozen=True)\nclass Session:\n    account: str\n    expires: float\n    context: str\n\n\nclass AuthenticationService:\n    LOGIN_TTL = 300\n    SESSION_TTL = 3600\n    CAPACITY = 1024\n\n    def __init__(self, identities: IdentityStore, provider: Provider, *, admitted=None):\n        self._identities = identities\n        self._provider = provider\n        self._admitted = frozenset(admitted) if admitted is not None else None\n        self._pending = {}\n        self._sessions = {}\n        self._lock = threading.Lock()\n        self._login_events = deque()\n        self._mutation_events = {}\n\n    @staticmethod\n    def _token():\n        return secrets.token_urlsafe(32)\n\n    @staticmethod\n    def _key(token):\n        if not isinstance(token, str) or not 1 <= len(token) <= 128:\n            return \"\"\n        return hashlib.sha256(token.encode(\"utf-8\")).hexdigest()\n\n    def _prune(self):\n        now = time.monotonic()\n        for table in (self._pending, self._sessions):\n            for key in list(table):\n                if table[key].expires <= now:\n                    del table[key]\n\n    @staticmethod\n    def _rate(events, limit):\n        now = time.monotonic()\n        while events and events[0] <= now - 60:\n            events.popleft()\n        if len(events) >= limit:\n            raise AuthError(\"pilot rate limit reached\")\n        events.append(now)\n\n    def allow_mutation(self, actor):\n        if self._admitted is not None:\n            with self._lock:\n                self._rate(self._mutation_events.setdefault(actor, deque()), 30)\n\n    def begin(self, previous=None):\n        browser, state, nonce, verifier = (self._token() for _ in range(4))\n        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode(\"ascii\")).digest()).rstrip(b\"=\").decode(\"ascii\")\n        url = self._provider.authorization_url(state, nonce, challenge)\n        with self._lock:\n            self._prune()\n            self._pending.pop(self._key(previous), None)\n            if self._admitted is not None:\n                self._rate(self._login_events, 30)\n            if len(self._pending) >= self.CAPACITY:\n                raise AuthError(\"login capacity reached\")\n            self._pending[self._key(browser)] = Pending(state, nonce, verifier, time.monotonic()+self.LOGIN_TTL)\n        return browser, url\n\n    def complete(self, browser, state, code, old_session=None):\n        with self._lock:\n            self._prune()\n            pending = self._pending.pop(self._key(browser), None)\n        # Consume once, including a failed callback. No code exchange for bad state.\n        if (pending is None or not isinstance(state, str) or len(state) > 128\n                or not secrets.compare_digest(pending.state, state)\n                or not isinstance(code, str) or not 1 <= len(code) <= 4096):\n            raise AuthError(\"invalid login transaction\")\n        issuer, subject = self._provider.exchange(code, pending.verifier, pending.nonce)\n        if (not isinstance(issuer, str) or not issuer or len(issuer) > 2048\n                or not isinstance(subject, str) or not 1 <= len(subject) <= 255\n                or any(ord(c) < 33 or ord(c) > 126 for c in subject)):\n            raise AuthError(\"invalid verified identity\")\n        if self._admitted is not None and (issuer, subject) not in self._admitted:\n            raise AuthError(\"identity not admitted\")\n        account = self._identities.resolve_identity(issuer, subject)\n        token = self._token()\n        with self._lock:\n            self._prune()\n            self._sessions.pop(self._key(old_session), None)\n            if len(self._sessions) >= self.CAPACITY:\n                raise AuthError(\"session capacity reached\")\n            self._sessions[self._key(token)] = Session(account, time.monotonic()+self.SESSION_TTL, self._token())\n        return token\n\n    def session(self, token):\n        with self._lock:\n            self._prune()\n            session = self._sessions.get(self._key(token))\n            if session is None:\n                raise AuthError(\"authentication required\")\n            return session\n\n    def actor(self, token):\n        return self.session(token).account\n\n    def logout(self, token):\n        with self._lock:\n            self._sessions.pop(self._key(token), None)\n"
CHANNEL_DEFS="class ChannelDenied(RuntimeError):\n    \"\"\"No authenticated authority for the operation.\"\"\"\n\n\nclass ChannelReplay(ChannelDenied):\n    \"\"\"Nonce already consumed or credential capacity exhausted.\"\"\"\n\n\n@dataclass(frozen=True)\nclass Peer:\n    fingerprint: str\n    actor: str\n    device_id: str\n    project: str\n    origin: str\n    environment: str\n    # Negotiated by the trusted transport adapter for this request, not\n    # identity. Equality continues to compare the persistent peer binding.\n    capabilities: frozenset[str] = field(default_factory=frozenset, compare=False)\n\n    def scope(self):\n        return {\"owner\":self.actor,\"device\":self.device_id,\"project\":self.project,\n                \"origin\":self.origin,\"environment\":self.environment}\n\n"
PEER_LOOKUP="class FixturePeerLookup:\n    def _peer(self, db, fingerprint):\n        if self._lifecycle_enabled:\n            self._check_lifecycle_clock(db)\n        row=db.execute(\"SELECT d.owner_id,d.id,d.project_id,d.origin,d.environment \"\n            \"FROM channel_credentials c JOIN channel_devices d ON d.id=c.device_id \"\n            \"JOIN projects p ON p.id=d.project_id AND p.owner_id=d.owner_id \"\n            \"WHERE c.fingerprint=? AND c.revoked=0 AND d.revoked=0 AND c.expires>?\",\n            (fingerprint,int(time.time()))).fetchone()\n        if row is None:\n            raise ChannelDenied(\"peer denied\")\n        return Peer(fingerprint,*row)\n\n    @staticmethod\n    def _device(db, actor, device_id):\n        row=db.execute(\"SELECT d.project_id,d.revoked FROM channel_devices d JOIN projects p \"\n                       \"ON p.id=d.project_id AND p.owner_id=d.owner_id WHERE d.id=? AND d.owner_id=?\",\n                       (device_id,actor)).fetchone()\n        if row is None or row[1]:\n            raise ChannelDenied(\"device denied\")\n        return row[0]\n\n"
IDENTITY_LOOKUP="class FixtureIdentityStore:\n    def resolve_identity(self, issuer: str, subject: str) -> str:\n        with self._connection() as db:\n            db.execute(\"BEGIN IMMEDIATE\")\n            row = db.execute(\"SELECT account_id FROM oidc_identities WHERE issuer=? AND subject=?\",\n                             (issuer, subject)).fetchone()\n            if row:\n                return row[0]\n            account = str(uuid4())\n            db.execute(\"INSERT INTO accounts(id) VALUES (?)\", (account,))\n            db.execute(\"INSERT INTO oidc_identities VALUES (?,?,?)\", (issuer, subject, account))\n            return account\n"
exec(compile(AUTH_SOURCE,"core-auth-7b5f6c0734236d61da95d0162f42de66a07ce190","exec"))
exec(compile(CHANNEL_DEFS,"core-channel-e6866fd7e03851c0d696ad817692c970f6750bfc","exec"))
exec(compile(PEER_LOOKUP,"core-peer-83bd56f1629ef3e9091b9086a320d52ccdd94b8a","exec"))
exec(compile(IDENTITY_LOOKUP,"core-identity-4d221dfedb8ac34e9d9bf44b2cfa1f59d1b3a581","exec"))
# Minimal SQLite schema relevant only to this boundary, not a Core schema12 test.
DDL="""CREATE TABLE accounts(id TEXT PRIMARY KEY);
CREATE TABLE oidc_identities(issuer TEXT,subject TEXT,account_id TEXT,PRIMARY KEY(issuer,subject));
CREATE TABLE projects(id TEXT PRIMARY KEY,owner_id TEXT,name TEXT);
CREATE TABLE channel_devices(id TEXT PRIMARY KEY,owner_id TEXT,project_id TEXT,origin TEXT,environment TEXT,revoked INTEGER);
CREATE TABLE channel_credentials(fingerprint TEXT PRIMARY KEY,device_id TEXT,expires INTEGER,revoked INTEGER);"""
def db():
    c=sqlite3.connect(":memory:")
    c.executescript(DDL);return c
class IdStore(FixtureIdentityStore):
    def __init__(self,c):self.c=c
    @contextmanager
    def _connection(self):
        try:yield self.c;self.c.commit()
        except BaseException:self.c.rollback();raise
class Provider:
    # OIDC verification explicitly modeled, no real OAuth exchange.
    def __init__(self,sub):self.sub=sub
    def authorization_url(self,state,nonce,challenge):return "https://fixture.invalid/"+state
    def exchange(self,code,verifier,nonce):return "https://accounts.google.com",self.sub
def login(c,subject,admitted):
    service=AuthenticationService(IdStore(c),Provider(subject),admitted={("https://accounts.google.com",admitted)})
    browser,url=service.begin()
    token=service.complete(browser,url.rsplit("/",1)[1],"fixture-code")
    return service.actor(token)
def refused(fn,kind):
    try:fn()
    except kind:return
    raise AssertionError("unexpected admission")
def logical(c):return hashlib.sha256("\n".join(c.iterdump()).encode()).hexdigest()
def seed(c,owner,device,project,fp):
    c.execute("INSERT INTO projects VALUES(?,?,?)",(project,owner,"fixture"))
    c.execute("INSERT INTO channel_devices VALUES(?,?,?,?,?,0)",(device,owner,project,"https://fixture.invalid","h43-physical"))
    c.execute("INSERT INTO channel_credentials VALUES(?,?,?,0)",(fp,device,int(time.time())+86400));c.commit()
fer=db();jm=db()
f=login(fer,"fixture-fer","fixture-fer")
fd,fpj,ffp=str(uuid4()),str(uuid4()),"a"*64
seed(fer,f,fd,fpj,ffp);sealed=logical(fer)
# JM-only OIDC admission rejects FER before provisioning account.
empty=logical(jm)
refused(lambda:login(jm,"fixture-fer","fixture-jm"),AuthError)
refused(lambda:login(jm,"fixture-other","fixture-jm"),AuthError)
assert logical(jm)==empty
j=login(jm,"fixture-jm","fixture-jm")
assert j!=f and login(jm,"fixture-jm","fixture-jm")==j
jd,jpj,jfp=str(uuid4()),str(uuid4()),"b"*64
seed(jm,j,jd,jpj,jfp)
lookup=FixturePeerLookup()
# Clock verification isolated, not re-tested in this fixture.
lookup._lifecycle_enabled=False
assert lookup._peer(jm,jfp).scope()=={"owner":j,"device":jd,"project":jpj,"origin":"https://fixture.invalid","environment":"h43-physical"}
refused(lambda:lookup._peer(jm,ffp),ChannelDenied)
refused(lambda:lookup._peer(fer,jfp),ChannelDenied)
refused(lambda:lookup._device(jm,j,fd),ChannelDenied)
refused(lambda:lookup._device(jm,f,jd),ChannelDenied)
# Key finding: restricting browser allowlist in a shared authority does not
# remove FER peer authority. The old registry still accepts FER's peer.
shared=sqlite3.connect(":memory:");fer.backup(shared)
assert login(shared,"fixture-jm","fixture-jm")!=f
refused(lambda:login(shared,"fixture-fer","fixture-jm"),AuthError)
assert lookup._peer(shared,ffp).actor==f
# Revoked or expired fixture credential never admitted by peer lookup.
jm.execute("UPDATE channel_credentials SET expires=0 WHERE fingerprint=?",(jfp,))
refused(lambda:lookup._peer(jm,jfp),ChannelDenied);jm.rollback()
jm.execute("UPDATE channel_devices SET revoked=1 WHERE id=?",(jd,))
refused(lambda:lookup._peer(jm,jfp),ChannelDenied);jm.rollback()
assert logical(fer)==sealed
print("H44_JM_BOUNDARY=PASS OIDC_SINGLE_SUBJECT_FER_OTHER_DENIED NO_ACCOUNT_ON_DENIAL JM_STABLE_ACCOUNT INDEPENDENT_PEER_REGISTRY CROSS_OWNER_DENIED SHARED_REGISTRY_FER_STILL_VALID EXPIRED_REVOKED_DENIED FER_FIXTURE_DIGEST_UNCHANGED")
print("REAL_HOST=0 REAL_OIDC=0 REAL_TLS=0 REAL_CA=0 CORE_CHANGED=0 DEPLOYMENT=0 WAN=0 WINDOWS_REPEATED=0 AV=0")
