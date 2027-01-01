"""Fresh synthetic schema only; no migration or runtime changes."""
import tempfile, time, threading, ssl, json
from pathlib import Path
from uuid import uuid4
from http.client import HTTPSConnection
from montara_core.adapters.sqlite_product import SQLiteProductStore, _INGRESS_SCHEMA
from montara_core.adapters.sqlite_core import SQLiteCoreStore
from montara_core.adapters.sqlite_db import _SCHEMA_7
from montara_core.application.projects import ProjectService
from montara_core.application.jobs import JobService
from montara_core.application.channel import ChannelService
from montara_core.bootstrap.core import CoreServices
from montara_core.bootstrap.channel import create_channel_server
from montara_core.domain.projects import ProjectNotFound
from montara_core.domain.jobs import TransitionError
from test_companion_channel import make_ca, make_cert, CAPS

class ProbeStore(SQLiteProductStore):
    def __init__(self, path, source, output):
        self._sources, self._outputs = source, output
        self._product_policy = lambda *a: None
        self._storage_policy, self._remote = None, None
        self._clock = time.time
        SQLiteCoreStore.__init__(self,path,enable_companion=True,enable_channel=True)
    def _initialize(self):
        # The sole shared DDL difference is tasks; V9 product superset wins.
        ddl = _INGRESS_SCHEMA + tuple(s for s in _SCHEMA_7 if s not in _INGRESS_SCHEMA and not s.startswith("CREATE TABLE tasks ("))
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            assert db.execute("SELECT count(*) FROM sqlite_schema").fetchone()==(0,)
            for statement in ddl: db.execute(statement)
            self._validate_schema(db,ddl)
            assert db.execute("PRAGMA integrity_check").fetchone()==("ok",)
            assert db.execute("PRAGMA foreign_key_check").fetchall()==[]
        print("PASS fresh shared DDL",len(ddl))

with tempfile.TemporaryDirectory() as td:
    root=Path(td)
    source,output=root/"source",root/"output"
    source.mkdir();output.mkdir()
    store=ProbeStore(root/"probe.sqlite",source,output)
    p=ProjectService(store)
    channel=ChannelService(store)
    core=CoreServices(p,JobService(store),None,None,store,channel=channel)
    a=store.resolve_identity("https://fixture.invalid","A")
    b=store.resolve_identity("https://fixture.invalid","B")
    assert a!=b and store.resolve_identity("https://fixture.invalid","A")==a
    pa=p.create_project(a,"A").id
    pb=p.create_project(b,"B").id
    store.ensure_product_trial(a)
    store.set_product_entitlement(b,"pro","fixture")
    assert store.product_plan(a)=="free" and store.product_plan(b)=="pro"
    assert store.list_product_sources(a,pa)==[]
    try: store.list_product_sources(b,pa)
    except ProjectNotFound: pass
    else: raise AssertionError("cross-owner product read")
    print("PASS shared identity, project, entitlement and owner isolation")
    ca=make_ca(root,"ca")
    srv=make_cert(root,"server",ca,server=True)
    ac,bc,uc=(make_cert(root,name,ca) for name in ("a","b","unknown"))
    da,db=str(uuid4()),str(uuid4())
    for owner,project,device,cert in ((a,pa,da,ac),(b,pb,db,bc)):
        channel.enroll(owner,project,device,"https://editor.invalid","isolated",cert[2],int(time.time())+3600,consent=True)
    server=create_channel_server(core,*srv[:2],ca[2])
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    def hello(cert):
        ctx=ssl.create_default_context(cafile=str(ca[2]))
        ctx.load_cert_chain(*cert[:2])
        conn=HTTPSConnection("127.0.0.1",server.server_port,context=ctx,timeout=5)
        try:
            conn.request("POST","/companion/v1/hello",json.dumps({"nonce":str(uuid4()),"protocol_min":1,"protocol_max":2,"capabilities":CAPS}),{"Content-Type":"application/json"})
            res=conn.getresponse();return res.status,json.loads(res.read())
        finally: conn.close()
    try:
        for actor,project,device,cert in ((a,pa,da,ac),(b,pb,db,bc)):
            status,body=hello(cert)
            assert status==200 and body["scope"]["owner"]==actor and body["scope"]["project"]==project and body["scope"]["device"]==device, (status,body)
        assert hello(uc)[0]==403
        channel.revoke(a,da)
        assert hello(ac)[0]==403 and hello(bc)[0]==200
        print("PASS real loopback mTLS scopes, unregistered rejection and independent revocation")
    finally: server.shutdown();thread.join(5);server.server_close()
    for name in ("create","_claim","finish","retry"):
        try: getattr(store,name)()
        except TransitionError: pass
        else: raise AssertionError("legacy guard opened")
    print("PASS product legacy job guard remains closed; native lifecycle NOT integrated")
    with store._connection() as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone()==("ok",)
        assert conn.execute("PRAGMA foreign_key_check").fetchall()==[]
    print("PASS post-run integrity")
