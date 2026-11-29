"""Post-backup failure gate, root operator under existing maintenance lock.
Never create another archive, remove a partial, repair metadata or restore live state.
Only a fully verified existing archive can authorize continuation.
"""
import collections
import contextlib
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import sqlite3
import stat
import tarfile
import tempfile

class BackupRefused(RuntimeError): pass

def require(ok,code):
    if not ok: raise BackupRefused(code)

def sha(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()

def private(p,mode,directory=False):
    try: s=p.lstat()
    except OSError: raise BackupRefused("BACKUP_OBJECT_MISSING_OR_UNREADABLE") from None
    require(p.resolve()==p and s.st_uid==0 and stat.S_IMODE(s.st_mode)==mode and
            (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1),
            "BACKUP_OBJECT_METADATA")
    return s

def source_diagnostics(m,uid):
    # A bounded no-follow walk, with only aggregate categories; no identifiers.
    bad=collections.Counter(); modes=collections.Counter(); total=0; count=0
    device=m.STATE.stat().st_dev
    links={}
    for name in ("db","originals","attempts","artifacts"):
        stack=[m.STATE/name]
        while stack:
            p=stack.pop()
            count+=1
            require(count<=m.MAX_FILES,"BACKUP_FILE_LIMIT")
            try: s=p.lstat()
            except OSError:
                bad[name+":unreadable_or_missing"]+=1
                continue
            k="dir" if stat.S_ISDIR(s.st_mode) else "file" if stat.S_ISREG(s.st_mode) else "other"
            modes[name+":"+k+":"+format(stat.S_IMODE(s.st_mode),"04o")]+=1
            if s.st_uid!=uid: bad[name+":owner"]+=1
            if s.st_mode&0o077: bad[name+":group_or_other_mode"]+=1
            if s.st_dev!=device: bad[name+":device"]+=1
            if k=="other": bad[name+":unsupported_type"]+=1
            if p.resolve()!=p: bad[name+":noncanonical"]+=1
            if k=="dir" and s.st_dev==device and p.resolve()==p:
                stack.extend(p.iterdir())
            elif k=="file":
                total+=s.st_size
                links.setdefault((s.st_dev,s.st_ino),[s.st_nlink,0])[1]+=1
    if any(a!=b for a,b in links.values()): bad["external_hardlink"]+=1
    if total>m.MAX_BYTES: bad["size_limit"]+=1
    print("BACKUP_SOURCE_METADATA="+json.dumps({"entries":count,"bytes":total,"violations":dict(bad),"modes":dict(modes)},sort_keys=True),flush=True)
    require(not bad,"SOURCE_METADATA_REFUSED")

def verify_archive(m,backup,entries,total):
    private(backup,0o700,True)
    require({p.name for p in backup.iterdir()}=={"state.tar","manifest.json"},"BACKUP_CONTENT_SET")
    arc=backup/"state.tar"; mf=backup/"manifest.json"
    a=private(arc,0o600); info=private(mf,0o600)
    require(info.st_size<=32*1024**2 and a.st_size<=total+len(entries)*8192+1024**2,"BACKUP_OBJECT_SIZE")
    try: manifest=json.loads(mf.read_text())
    except (ValueError,OSError): raise BackupRefused("BACKUP_MANIFEST_INVALID") from None
    expected={"format":1,"scope":"quiescent data only; no credentials; not a restore authorization",
              "slot":m.SLOT.name,"bytes":total,"entries":len(entries),
              "archive_sha256":sha(arc),"inventory":{k:list(v) for k,v in entries.items()}}
    require(manifest==expected,"BACKUP_MANIFEST_OR_LIVE_INVENTORY_MISMATCH")
    # Scratch only for SQLite check; no extraction to data root, no extractall.
    db_names=("core.sqlite","core.sqlite-wal","core.sqlite-shm","core.sqlite-journal")
    db_bytes=sum(entries.get("db/"+n,("",0,None))[1] for n in db_names)
    require(shutil.disk_usage(tempfile.gettempdir()).free>=db_bytes+2*m.GIB,"BACKUP_CHECK_DISK_MARGIN")
    try:
        with tempfile.TemporaryDirectory(prefix="montara-backup-check-") as t:
            check=Path(t)
            with tarfile.open(arc,"r") as ar:
                seen=set()
                for member in ar:
                    name=member.name
                    require(name in entries and name not in seen,"BACKUP_ARCHIVE_MEMBER")
                    seen.add(name)
                    kind,size,digest=entries[name]
                    if kind=="dir":
                        require(member.isdir(),"BACKUP_ARCHIVE_TYPE")
                    else:
                        require(member.isfile() and member.size==size,"BACKUP_ARCHIVE_SIZE")
                        with ar.extractfile(member) as f:
                            require(hashlib.file_digest(f,"sha256").hexdigest()==digest,"BACKUP_ARCHIVE_DIGEST")
                        if name in {"db/"+n for n in db_names}:
                            with ar.extractfile(member) as f,(check/Path(name).name).open("xb") as out:
                                shutil.copyfileobj(f,out)
                require(seen==set(entries),"BACKUP_ARCHIVE_INCOMPLETE")
            with contextlib.closing(sqlite3.connect((check/"core.sqlite").as_uri()+"?mode=ro",uri=True)) as db:
                require(db.execute("PRAGMA user_version").fetchone()==(5,),"BACKUP_SCHEMA_MISMATCH")
                require(db.execute("PRAGMA quick_check").fetchall()==[("ok",)],"BACKUP_DB_CHECK_FAILED")
                require(db.execute("PRAGMA foreign_key_check").fetchone() is None,"BACKUP_DB_FK_FAILED")
    except BackupRefused: raise
    except (OSError,sqlite3.Error,tarfile.TarError):
        raise BackupRefused("BACKUP_ARCHIVE_OR_DB_READ_ERROR") from None
    require(sha(arc)==manifest["archive_sha256"] and json.loads(mf.read_text())==manifest,"BACKUP_CHANGED_DURING_CHECK")

def gate(m):
    # Called only after verified closure and logical receipt/queue snapshot,
    # with exclusive lock held by unchanged resume orchestration.
    try:
        st=m.BACKUPS.lstat()
        print("BACKUP_STORE_METADATA="+json.dumps({"root_owned":st.st_uid==0,"mode":format(stat.S_IMODE(st.st_mode),"04o"),"directory":stat.S_ISDIR(st.st_mode),"canonical":m.BACKUPS.resolve()==m.BACKUPS},sort_keys=True),flush=True)
    except OSError: raise BackupRefused("BACKUP_STORE_MISSING_OR_UNREADABLE") from None
    private(m.BACKUPS,0o700,True)
    items=list(m.BACKUPS.iterdir())
    types=collections.Counter()
    for p in items:
        s=p.lstat()
        kind="published" if re.fullmatch(r"backup-[0-9]+-[a-z0-9_]+",p.name) and stat.S_ISDIR(s.st_mode) else "partial" if p.name.startswith(".partial-") and stat.S_ISDIR(s.st_mode) else "unexpected"
        types[kind]+=1
    print("BACKUP_STORE_COUNTS="+json.dumps(dict(types),sort_keys=True),flush=True)
    uid=pwd.getpwnam("montara-pilot").pw_uid
    source_diagnostics(m,uid)
    try: entries,total=m.inventory(m.STATE,uid)
    except m.Refused as e:
        # All existing inventory refusal strings are fixed, not paths.
        codes={"NONCANONICAL_DATA_ROOT","UNEXPECTED_DATA_OWNER_MODE_OR_MOUNT","BACKUP_FILE_LIMIT","BACKUP_SIZE_LIMIT","UNSUPPORTED_DATA_TYPE","EXTERNAL_HARDLINK","DATABASE_MISSING"}
        raise BackupRefused(str(e) if str(e) in codes else "SOURCE_INVENTORY_REFUSED") from None
    except OSError: raise BackupRefused("SOURCE_INVENTORY_IO") from None
    db_bytes=sum(v[1] for k,v in entries.items() if k in ("db/core.sqlite","db/core.sqlite-wal","db/core.sqlite-shm","db/core.sqlite-journal"))
    enough=shutil.disk_usage(m.BACKUPS).free>=total+db_bytes+2*m.GIB+len(entries)*4096
    print("BACKUP_PRECONDITIONS="+json.dumps({"inventory":True,"disk_margin":enough,"retention_for_new":len(items)<m.MAX_BACKUPS},sort_keys=True),flush=True)
    require(not types["partial"] and not types["unexpected"],"PARTIAL_OR_UNEXPECTED_BACKUP_PRESERVED")
    if not items:
        require(enough,"BACKUP_DISK_MARGIN")
        # No original exception survived; no blind retry even if preconditions pass.
        raise BackupRefused("NO_REUSABLE_BACKUP_CAUSE_NOT_RETAINED")
    require(len(items)<=m.MAX_BACKUPS,"BACKUP_RETENTION_LIMIT")
    # Previous attempt was the first backup. More than one is unexpected drift.
    require(len(items)==1,"BACKUP_MULTIPLE_COPIES_REVIEW")
    verify_archive(m,items[0],entries,total)
    require(m.inventory(m.STATE,uid)==(entries,total),"LIVE_INVENTORY_CHANGED_DURING_CHECK")
    print("EXISTING_BACKUP_EXACT_ARCHIVE_AND_DB_VERIFIED=PASS",flush=True)
    return {"backup":"VERIFIED_LOCAL"}
