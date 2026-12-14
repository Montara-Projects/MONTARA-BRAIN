"""B-only closed backup and continuity adapter to the exact H43 donor.
No restoration, SQL mutation, identity creation, secret export or pruning.
Root orchestrator calls these functions only with all H3/H43 units stopped.
"""
from collections import Counter
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import sqlite3
import ssl
import stat
import subprocess
import tempfile
import time
from uuid import UUID

D=Path("/var/lib/montara-h43")
BK=Path("/var/lib/montara-h43-backups")
C=Path("/etc/montara-h43")
USER="montara-wan-core"
UNITS=tuple("montara-"+p+"-"+n+".service" for p in ("h43","wan") for n in ("core","ingress","relay"))
MARKERS=tuple(Path("/run/"+n) for n in ("montara-h43-authorized","montara-h43-mtls-authorized"))
HERE=Path(__file__).resolve().parent
LIMIT=64*1024*1024

def need(ok):
    if not ok:raise RuntimeError("H44 backup review; preserve state")

def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def uuid4(v):
    try:return type(v) is str and UUID(v).version==4 and str(UUID(v))==v
    except (ValueError,TypeError,AttributeError):return False
def digest(v):return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None
def check(path,uid,mode,directory=False):
    s=path.lstat()
    need(path.resolve()==path and s.st_uid==uid and stat.S_IMODE(s.st_mode)==mode)
    need(stat.S_ISDIR(s.st_mode) if directory else
         stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=LIMIT)
    return s
def read_json(path,uid=0):
    s=check(path,uid,0o600);need(s.st_size<=65536)
    return json.loads(path.read_bytes())
def one(c,q,args=()):
    rows=c.execute(q,args).fetchall();need(len(rows)==1 and len(rows[0])==1)
    return rows[0][0]
def logical(c):
    h=hashlib.sha256()
    for line in c.iterdump():h.update(line.encode("utf-8")+b"\n")
    return h.hexdigest()
def database(path):
    db=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=3)
    db.execute("PRAGMA query_only=ON")
    return closing(db)
def healthy(c):
    need(one(c,"PRAGMA user_version")==12)
    need(c.execute("PRAGMA quick_check").fetchall()==[("ok",)])
    need(c.execute("PRAGMA foreign_key_check").fetchall()==[])
def closed_units():
    for u in UNITS:
        r=subprocess.check_output(["systemctl","show",u,"-p","MainPID","-p","ActiveState"],text=True,timeout=3)
        need(set(r.splitlines())=={"MainPID=0","ActiveState=inactive"})
    need(not any(os.path.lexists(p) for p in MARKERS))

def snapshot_path(name):
    need(name=="after-08" or (type(name) is str and
         name.startswith("after-h44-") and uuid4(name.removeprefix("after-h44-"))))
    return BK/name
def checked_snapshot(path,pin,identity,expected_manifest=None):
    check(BK,0,0o700,True);check(path,0,0o700,True)
    need(set(x.name for x in path.iterdir())=={"core.sqlite","authority","snapshot.json"})
    check(path/"authority",0,0o700,True)
    need(set(x.name for x in (path/"authority").iterdir())=={"authority.json"})
    for f in ("core.sqlite","authority/authority.json","snapshot.json"):check(path/f,0,0o600)
    if expected_manifest is not None:need(digest(expected_manifest) and sha(path/"snapshot.json")==expected_manifest)
    m=read_json(path/"snapshot.json")
    need(m["format"]==1 and m["phase"] in ("before","after") and
         m["source_identity"]==identity and m["ca_sha256"]==pin and digest(m["logical_sha256"]))
    with database(path/"core.sqlite") as db:
        healthy(db);need(logical(db)==m["logical_sha256"])
    return m

def prior(prior_plan,pin,identity):
    need(type(prior_plan) is dict and set(prior_plan)=={"name","manifest_sha256"})
    path=snapshot_path(prior_plan["name"])
    m=checked_snapshot(path,pin,identity,prior_plan["manifest_sha256"])
    need(m["phase"]=="after")
    # Same issuer bytes; no restore or CA/key recreation.
    u=pwd.getpwnam(USER).pw_uid
    check(D/"authority/authority.json",u,0o600)
    need(sha(path/"authority/authority.json")==sha(D/"authority/authority.json"))
    return m["logical_sha256"]

def cohort_and_plan(db,profile,plan,deadline,mode,origin):
    """Focal live preflight only. No credential refresh, no old AV checks.
    Existing credential must be valid past the full window plus margin.
    The actual TLS leaf and registry are revalidated by Core at admission.
    """
    healthy(db)
    identities=db.execute("SELECT issuer,subject,account_id FROM oidc_identities").fetchall()
    accounts={x[0] for x in db.execute("SELECT id FROM accounts")}
    need(len(identities)==len(accounts) and {x[2] for x in identities}==accounts)
    need(1<=len(accounts)<=2 and all(x[0]=="https://accounts.google.com" and
         x[1] in profile["allowed_subjects"] for x in identities))
    need(one(db,"SELECT count(*) FROM jobs WHERE state IN ('queued','running')")==0)
    need(one(db,"SELECT count(*) FROM attempts WHERE state='running'")==0)
    need(one(db,"SELECT count(*) FROM remote_invitations WHERE confirmed=0")==0)
    now=int(time.time())
    need(one(db,"SELECT count(*) FROM companion_grants WHERE revoked=0 AND expires>?",(now,))==0)
    need(one(db,"SELECT high_water FROM lifecycle_clock WHERE singleton=1")<=now)
    for name in ("media","work","artifacts"):
        check(D/name,pwd.getpwnam(USER).pw_uid,0o700,True)
        need(not any((D/name).iterdir()))
    if mode=="provision":
        need(plan is None)
        return
    need(mode in ("ordinary","renewal") and plan is not None)
    if mode=="renewal":need(len(plan["plans"])==1 and plan["plans"][0]["mode"]=="renewal")
    else:need(all(q["mode"] in ("initial","existing") for q in plan["plans"]))
    for q in plan["plans"]:
        owner,project,device=q["owner"],q["project"],q["device_id"]
        need(owner in accounts and db.execute("SELECT owner_id FROM projects WHERE id=?",(project,)).fetchall()==[(owner,)])
        if q["mode"] in ("existing","renewal"):
            # Exact confirmed current leaf/ledger join from admission-v1.
            rows=db.execute(
                "SELECT c.expires,c.fingerprint,i.certificate FROM channel_devices d JOIN channel_credentials c ON c.device_id=d.id "
                "JOIN remote_issued_keys k ON k.fingerprint=c.fingerprint "
                "JOIN remote_invitations i ON i.certificate_sha256=c.fingerprint "
                "WHERE d.owner_id=? AND d.project_id=? AND d.id=? AND d.revoked=0 AND c.revoked=0 "
                "AND d.environment='h43-physical' AND d.origin=? AND c.expires=k.expires "
                "AND i.owner_id=d.owner_id AND i.project_id=d.project_id AND i.device_id=d.id AND i.confirmed=1",
                (owner,project,device,origin)).fetchall()
            need(len(rows)==1)
            expiry,fp,pem=rows[0]
            need(hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()==fp)
            if q["mode"]=="renewal":
                # Historical predecessor exact, non-revoked, not an authorization.
                need(fp==q["predecessor"] and q["epoch_id"]==profile["trust_epoch"]["epoch_id"])
                continue
            need(expiry>deadline+300)
            # Effective certificate validity, not merely registry timestamp.
            subprocess.run(["/usr/bin/openssl","x509","-noout","-checkend",str(max(0,deadline+300-now))],
                input=pem.encode("ascii"),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                timeout=3,check=True)
        else:
            need(q["mode"]=="initial" and device is None)
            # First JM association only; no accidental re-enrolment or fallback.
            need(one(db,"SELECT count(*) FROM channel_devices WHERE owner_id=? AND revoked=0",(owner,))==0)

def donor_source(policy=None):
    """Only replace the historical monouser continuation predicate.
    All SQLite online-backup/CA copy/size/inode/fsync checks remain donor bytes.
    """
    text=(HERE/"h43_backup_donor.py").read_text()
    a="def continuation_guard(c,prior_digest,now):\n";z='target=stage/"core.sqlite"\n'
    need(text.count(a)==1 and text.count(z)==1)
    old=text.split(a,1)[1].split(z,1)[0]
    need('q["active_devices"]==q["active_credentials"]==1' in old and "after-07" in old)
    replacement="""def continuation_guard(c,prior_digest,now):
    assert logical(c)==prior_digest,"state differs from last root-sealed backup"
    q=counts(c)
    assert 0<=q["active_devices"]<=2 and 0<=q["active_credentials"]<=2
    assert all(q[k]==0 for k in ("unsettled_jobs","running_attempts","unconfirmed_invitations"))
    assert c.execute("SELECT count(*) FROM companion_grants WHERE revoked=0 AND expires>?",(now,)).fetchone()==(0,)
    assert c.execute("SELECT high_water FROM lifecycle_clock WHERE singleton=1").fetchone()[0]<=now
    assert all(not any((d/n).iterdir()) for n in ("media","work","artifacts"))
"""
    result=text.split(a,1)[0]+replacement+z+text.split(z,1)[1]
    if policy is not None:
        need(policy=="h44-180d-v1")
        old='copy_authority(d/"authority",stage/"authority",expected_ca_sha256=pin,now=int(time.time()))'
        need(result.count(old)==1)
        result=result.replace(old,'copy_authority(d/"authority",stage/"authority",expected_ca_sha256=pin,now=int(time.time()),policy="h44-180d-v1")')
    return result

def snapshot(workdir,slot,window_id,mode,pin,identity,prior_digest="-",*,policy=None):
    need(os.geteuid()==0 and uuid4(window_id) and mode in ("before","after"))
    closed_units()
    check(BK,0,0o700,True)
    need(shutil.disk_usage(D).free>=20736*1024**2)
    dest=BK/(mode+"-h44-"+window_id)
    need(not os.path.lexists(dest))
    u=pwd.getpwnam(USER);stage=Path(tempfile.mkdtemp(prefix=".h44-"+mode+"-",dir=D))
    os.chown(stage,u.pw_uid,u.pw_gid)
    code=donor_source(policy)
    cmd=["systemd-run","--quiet","--wait","--collect","--pipe",
         "-p","User="+USER,"-p","Group="+USER,"-p","UMask=0077",
         "-p","NoNewPrivileges=yes","-p","CapabilityBoundingSet=","-p","AmbientCapabilities=",
         "-p","ProtectSystem=strict","-p","ProtectHome=yes","-p","PrivateTmp=yes","-p","PrivateDevices=yes",
         "-p","PrivateNetwork=yes","-p","RuntimeMaxSec=45s",
         "-p","InaccessiblePaths=/opt/montara-pilot /etc/montara-pilot /var/lib/montara-pilot /var/lib/montara-v2-backups /etc/montara-wan /var/lib/montara-wan /var/lib/montara-wan-backups /opt/montara-wan/releases /opt/montara-wan/inputs /opt/montara-wan/stage /etc/montara-h43/pins /etc/montara-h43/relay",
         "-p","ReadWritePaths="+str(D),"/usr/bin/env","-i","PATH=/usr/bin:/bin","LC_ALL=C.UTF-8",
         "HOME=/nonexistent","PYTHONDONTWRITEBYTECODE=1",str(slot/"venv/bin/python"),"-I","-B","-",
         str(slot),str(D),str(stage),mode,pin,*map(str,identity),prior_digest]
    # No details exported; failure preserves root-private evidence and stage.
    with (workdir/"private.log").open("ab") as log:
        subprocess.run(cmd,input=code.encode(),stdout=log,stderr=log,timeout=60,check=True)
    closed_units()
    need(set(x.name for x in stage.iterdir())=={"core.sqlite","authority","snapshot.json"})
    need(set(x.name for x in (stage/"authority").iterdir())=={"authority.json"})
    for p in (stage,stage/"authority"):check(p,u.pw_uid,0o700,True)
    for p in (stage/"core.sqlite",stage/"snapshot.json",stage/"authority/authority.json"):check(p,u.pw_uid,0o600)
    m=read_json(stage/"snapshot.json",u.pw_uid)
    need(m["phase"]==mode and m["source_identity"]==identity and m["ca_sha256"]==pin)
    if mode=="before":need(m["logical_sha256"]==prior_digest)
    need(stage.stat().st_dev==BK.stat().st_dev and not os.path.lexists(dest))
    for p in (stage/"core.sqlite",stage/"snapshot.json",stage/"authority/authority.json",stage/"authority",stage):
        os.chown(p,0,0,follow_symlinks=False)
    os.rename(stage,dest)
    for p in (dest,BK,D):
        fd=os.open(p,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    checked_snapshot(dest,pin,identity)
    return dest

# Immutable evidence rows. Mutable registry/lease rows are reviewed separately
# by stable identity, not assumed byte-equal or silently restored.
IMMUTABLE=("accounts","projects","oidc_identities","remote_issued_keys",
           "recipe_revisions","recipe_inputs","mix_revisions","export_snapshots",
           "assets","representations","media_locations","lifecycle_originals",
           "jobs","tasks","attempts","companion_tasks","channel_assignments",
           "mix_tasks","artifact_publications")
def history(before,after,profile):
    """Conservative structural gate. REVIEW never triggers restore/retry.
    No proof of new audiovisual result or user acceptance is claimed.
    """
    with database(before/"core.sqlite") as old,database(after/"core.sqlite") as new:
        healthy(old);healthy(new)
        for t in IMMUTABLE:
            need(not (Counter(old.execute("SELECT * FROM "+t))-Counter(new.execute("SELECT * FROM "+t))))
        # Preserve every existing device ID and exact terminal receipt bytes.
        for table,cols,where in (
            ("channel_devices","id,owner_id,project_id,origin,environment",""),
            ("channel_credentials","fingerprint,device_id,expires",""),
            ("remote_invitations","certificate_sha256,owner_id,project_id,device_id,certificate"," WHERE confirmed=1"),
            ("companion_deliveries","attempt_id,receipt"," WHERE receipt IS NOT NULL")):
            q="SELECT "+cols+" FROM "+table+where
            need(not (Counter(old.execute(q))-Counter(new.execute(q))))
        # Historical revocations may never become active again.
        for table,key in (("channel_devices","id"),("channel_credentials","fingerprint")):
            q="SELECT "+key+" FROM "+table+" WHERE revoked=1"
            need(set(old.execute(q))<=set(new.execute(q)))
        ids=new.execute("SELECT issuer,subject,account_id FROM oidc_identities").fetchall()
        need(len(ids)<=2 and all(i[0]=="https://accounts.google.com" and i[1] in profile["allowed_subjects"] for i in ids))
        need(one(new,"SELECT count(*) FROM jobs WHERE state IN ('queued','running')")==0)
        need(one(new,"SELECT count(*) FROM attempts WHERE state='running'")==0)
        need(one(new,"SELECT count(*) FROM remote_invitations WHERE confirmed=0")==0)
        # Current grant residue can be legitimate until expiry; report review,
        # not false quiescence. Root has already closed network and services.
        need(one(new,"SELECT count(*) FROM companion_grants WHERE revoked=0 AND expires>?",(int(time.time()),))==0)
    return "PASS"

def renewal_history(before,after,profile,plan):
    """Exact rotation-only durable delta, additional to the historical guard.
    No successful renewal is inferred from this storage-only predicate;
    real hello and authenticated renewal-status are separate evidence.
    """
    need(type(plan) is dict and len(plan["plans"])==1)
    q=plan["plans"][0];need(q["mode"]=="renewal" and q["epoch_id"]==profile["trust_epoch"]["epoch_id"])
    need(history(before,after,profile)=="PASS")
    with database(before/"core.sqlite") as old,database(after/"core.sqlite") as new:
        for t in (*[t for t in IMMUTABLE if t!="remote_issued_keys"],"channel_devices","companion_deliveries"):
            need(Counter(old.execute("SELECT * FROM "+t))==Counter(new.execute("SELECT * FROM "+t)))
        device=q["device_id"];fp=q["predecessor"]
        need(old.execute("SELECT id,owner_id,project_id,revoked FROM channel_devices WHERE id=?",(device,)).fetchall()==
             [(device,q["owner"],q["project"],0)])
        cols="fingerprint,device_id,expires,revoked"
        previous=old.execute("SELECT "+cols+" FROM channel_credentials WHERE fingerprint=?",(fp,)).fetchall()
        need(len(previous)==1 and previous[0][1]==device and previous[0][3]==0)
        current=new.execute("SELECT "+cols+" FROM channel_credentials WHERE device_id=? AND revoked=0",(device,)).fetchall()
        need(len(current)==1 and current[0][0]!=fp and digest(current[0][0]))
        successor,_,expiry,_=current[0]
        a=Counter(old.execute("SELECT "+cols+" FROM channel_credentials"));z=Counter(new.execute("SELECT "+cols+" FROM channel_credentials"))
        a[previous[0]]-=1;a+=Counter();a[(fp,device,previous[0][2],1)]+=1;a[current[0]]+=1
        need(a==z)
        oldkeys=Counter(old.execute("SELECT * FROM remote_issued_keys"));newkeys=Counter(new.execute("SELECT * FROM remote_issued_keys"))
        delta=list((newkeys-oldkeys).elements())
        need(not(oldkeys-newkeys) and len(delta)==1 and delta[0][0]==successor and delta[0][2]==expiry)
        oldinv=Counter(old.execute("SELECT * FROM remote_invitations"));newinv=Counter(new.execute("SELECT * FROM remote_invitations"))
        need(not(oldinv-newinv) and sum((newinv-oldinv).values())==1)
        rows=new.execute("SELECT owner_id,project_id,device_id,previous_fingerprint,certificate,confirmed "
                         "FROM remote_invitations WHERE certificate_sha256=?",(successor,)).fetchall()
        need(len(rows)==1 and rows[0][:4]==(q["owner"],q["project"],device,fp) and rows[0][5]==1)
        need(hashlib.sha256(ssl.PEM_cert_to_DER_cert(rows[0][4])).hexdigest()==successor)
    return "PASS"
