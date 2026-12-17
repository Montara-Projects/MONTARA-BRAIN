"""Future closed publication of the first full-song release, no CA/DB mutation.

Only the independently accepted integrated recipe may execute this. The old
epoch and renewal-complete records remain byte-for-byte unchanged.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import stat
import sys
import subprocess

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import h44_install as I
import h44_backup as B
import h44_release_continuity as C

J=I.C/"pins/h44-promotion"
SONG=I.C/"pins/h44-song-promotion"
PERSIST=I.C/"pins/h44-persistent"
APPROVAL="FER_JM_H44_SONG_CLOSED_PROMOTION_APPROVED"

def need(ok):
    if not ok:raise C.ContinuityError("song promotion review; preserve closed state")

def persistent_unit(ops):
    # No enable/start here. The exact ops path is part of the future release pin.
    need(ops.is_absolute() and re.fullmatch(r"/[A-Za-z0-9_./-]+",str(ops)) is not None)
    cmd="/usr/bin/python3 -I -B "+str(ops/"h44_persistent_host.py")
    cfg=str(PERSIST/"start.json")
    return ("[Unit]\nDescription=Montara private persistent supervisor (full-song-v1)\n"
            "After=network-online.target\nWants=network-online.target\n"
            "StartLimitIntervalSec=600\nStartLimitBurst=3\n"
            "[Service]\nType=notify\nNotifyAccess=main\n"
            "ExecStart="+cmd+" run --config "+cfg+"\n"
            "ExecStopPost="+cmd+" close --config "+cfg+"\n"
            "Restart=on-failure\nRestartSec=10s\nWatchdogSec=120s\n"
            "TimeoutStartSec=300s\nTimeoutStopSec=180s\nKillMode=control-group\n"
            "UMask=0077\nNoNewPrivileges=yes\n"
            "[Install]\nWantedBy=multi-user.target\n").encode("ascii")

def child_unit(raw,*,old_exec=None,new_exec=None):
    text=raw.decode("utf-8")
    need(text.count("RuntimeMaxSec=90min\n")==1 and text.count("[Service]\n")==1)
    need("Restart=no\n" in text and "NoNewPrivileges=yes\n" in text)
    need("montara-h44-persistent.service" not in text)
    text=text.replace("RuntimeMaxSec=90min\n","RuntimeMaxSec=infinity\n",1)
    if old_exec is not None:
        need(new_exec is not None and text.count(old_exec+"\n")==1)
        text=text.replace(old_exec+"\n",new_exec+"\n",1)
        # No After=supervisor: it starts children before announcing READY.
        # StopPropagatedFrom ties Core to its root owner without a start cycle.
        text=text.replace("[Service]\n","StopPropagatedFrom=montara-h44-persistent.service\n[Service]\n",1)
    return text.encode("utf-8")

def private_plan(path,expected):
    I.root_private(path.parent);I.root_file(path,0o600)
    need(C.digest(expected) and I.sha(path)==expected)
    p=C.document(path.read_bytes())
    need(type(p) is dict and set(p)=={"schema","candidate_path","candidate_sha256","prior",
        "old_profile_sha256","old_unit_pins_sha256","session_seconds","song_original_bytes","renewal_draft"}
        and p["schema"]==1 and all(C.digest(p[k]) for k in ("candidate_sha256","old_profile_sha256","old_unit_pins_sha256"))
        and type(p["session_seconds"]) is int and 300<p["session_seconds"]<=28800
        and type(p["song_original_bytes"]) is int and p["song_original_bytes"]>0)
    return p

def preserved_bytes(db,scope):
    # Exact current scope and four already accepted originals, no reset.
    owner,project,device=(scope[k] for k in ("owner","project","device_id"))
    need(db.execute("SELECT id,owner_id,project_id,revoked FROM channel_devices WHERE id=?",(device,)).fetchall()==[(device,owner,project,0)])
    count,total=db.execute("SELECT count(*),coalesce(sum(r.size_bytes),0) FROM lifecycle_originals l "
        "JOIN representations r ON r.id=l.representation_id WHERE l.device_id=?",(device,)).fetchone()
    need(count==4 and type(total) is int and total>0)
    need(B.one(db,"SELECT count(*) FROM jobs WHERE state IN ('queued','running')")==0)
    need(B.one(db,"SELECT count(*) FROM attempts WHERE state='running'")==0)
    need(B.one(db,"SELECT count(*) FROM remote_invitations WHERE confirmed=0")==0)
    return total

def promote(path,expected):
    need(I.song_recipe() and os.geteuid()==0 and __debug__)
    p=private_plan(path,expected)
    need(not os.path.lexists(SONG) and not os.path.lexists(PERSIST) and not os.path.lexists(I.PERSISTENT_UNIT))
    I.closed_guard()
    old=I.verify_predecessor()
    candidate=Path(p["candidate_path"])
    I.root_private(candidate);need(candidate/"ops"==HERE and candidate.is_relative_to(Path("/root")))
    new=I.verify_slot(candidate/"installed-record.json")
    need(new["candidate_sha256"]==p["candidate_sha256"])
    I.root_file(J/"complete",0o600);need((J/"complete").read_bytes()==b"PASS\n")
    for f in (J/"epoch.json",J/"renewal-complete.json"):I.root_file(f,0o600)
    epoch,done=(J/"epoch.json").read_bytes(),(J/"renewal-complete.json").read_bytes()
    u=pwd.getpwnam(I.CORE)
    B.check(I.PROFILE,u.pw_uid,0o600)
    old_profile_raw=I.PROFILE.read_bytes();old_profile=C.document(old_profile_raw)
    anchor=C.anchor(epoch,done,old,old_profile)
    need(p["prior"]==anchor["accepted_baseline"] and C.sha(old_profile_raw)==p["old_profile_sha256"]
         and I.sha(I.UNIT_PINS)==p["old_unit_pins_sha256"])
    draft=Path(p["renewal_draft"]);I.root_private(draft.parent);I.root_file(draft,0o600)
    need(draft.name=="draft.json" and draft.parent.parent==Path("/root") and
         I.sha(draft)=="db30e012dd9090b18eb10ae44ff61a1bfdea26b73571e4bc3fe74f2161c4fe42")
    prior_draft=C.document(draft.read_bytes())
    need(prior_draft["mode"]=="renewal" and prior_draft["candidate_sha256"]==old["candidate_sha256"] and
         prior_draft["admission"]["plans"]==[C.document(epoch)["renewal"]])
    destination=prior_draft["destination"]
    logical=B.prior(p["prior"],anchor["client_ca_sha256"],anchor["db_identity"])
    dbpath=I.D/"db/core.sqlite";s=B.check(dbpath,u.pw_uid,0o600)
    need([s.st_dev,s.st_ino]==anchor["db_identity"])
    with B.database(dbpath) as db:
        B.healthy(db);need(B.logical(db)==logical)
        historical=preserved_bytes(db,anchor["scope"])
    for q in ("media","work","artifacts"):
        B.check(I.D/q,u.pw_uid,0o700,True);need(not any((I.D/q).iterdir()))
    authority=I.D/"authority/authority.json"
    B.check(authority,u.pw_uid,0o600);authority_sha=I.sha(authority)
    leaf=I.C/"core/server-leaf.pem"
    B.check(leaf,u.pw_uid,0o600);leaf_sha=I.sha(leaf)
    q=anchor["scope"]
    new_profile={**old_profile,"service_mode":"persistent-v1","session_seconds":p["session_seconds"],
                 "leaf_policy":"leaf-7d-v1","song_scopes":[{"owner":q["owner"],"project":q["project"],
                 "device":q["device_id"],"historical_bytes":historical}],"song_original_bytes":p["song_original_bytes"]}
    new_profile_raw=I.enc(new_profile)
    old_slot=I.ROOT/"releases"/old["server_commit"]/"server"
    old_files={f:f.read_bytes() for f in I.FILES}
    new_files={}
    for f,raw in old_files.items():
        new_files[f]=(child_unit(raw,old_exec=I.exec_start(old_slot),new_exec=I.exec_start(I.SLOT))
                      if f==I.UNIT else child_unit(raw) if f.suffix==".service" else raw)
    new_files[I.PERSISTENT_UNIT]=persistent_unit(HERE)
    old_pin_raw=I.PIN.read_bytes();new_pin_raw=I.enc(new)
    old_units_raw=I.UNIT_PINS.read_bytes()
    new_units_raw="".join(C.sha(raw)+"  "+str(f)+"\n" for f,raw in sorted(new_files.items())).encode("ascii")
    receipt=C.receipt(epoch_raw=epoch,renewal_raw=done,old_release=old,new_release=new,
        old_profile=old_profile,new_profile=new_profile,
        old_unit_pins_sha256=C.sha(old_units_raw),new_unit_pins_sha256=C.sha(new_units_raw),
        old_profile_sha256=C.sha(old_profile_raw),new_profile_sha256=C.sha(new_profile_raw),
        baseline=p["prior"],logical_sha256=logical,authority_sha256=authority_sha,
        old_server_leaf_sha256=leaf_sha,new_server_leaf_sha256=leaf_sha,destination=destination)
    # Durable intent before publication. No automatic replay/rollback.
    SONG.mkdir(mode=0o700);I.fsync_dir(SONG.parent)
    for name in ("previous","next"):(SONG/name).mkdir(mode=0o700)
    def keep(side,name,raw):I.newfile(SONG/side/name,raw)
    for side,profile,pin,units,files in (("previous",old_profile_raw,old_pin_raw,old_units_raw,old_files),
                                        ("next",new_profile_raw,new_pin_raw,new_units_raw,new_files)):
        keep(side,"profile.json",profile);keep(side,"release.json",pin);keep(side,"units.sha256",units)
        for f,raw in files.items():keep(side,f.name,raw)
    raw_receipt=C.encode(receipt)
    I.newfile(SONG/"intent.json",I.enc({"schema":1,"plan_sha256":expected,"receipt_sha256":C.sha(raw_receipt)}))
    I.newfile(SONG/"receipt.json",raw_receipt)
    PERSIST.mkdir(mode=0o700);I.fsync_dir(PERSIST.parent)
    # Re-check all preimages immediately before publication.
    need(I.PROFILE.read_bytes()==old_profile_raw and I.PIN.read_bytes()==old_pin_raw
         and I.UNIT_PINS.read_bytes()==old_units_raw and all(f.read_bytes()==raw for f,raw in old_files.items()))
    for f,raw in new_files.items():
        if f==I.PERSISTENT_UNIT:I.newfile(f,raw,0o644)
        elif raw!=old_files[f]:
            I.atomic(f,raw,0,0,stat.S_IMODE(f.stat().st_mode))
    I.atomic(I.PROFILE,new_profile_raw,u.pw_uid,u.pw_gid,0o600)
    I.atomic(I.UNIT_PINS,new_units_raw)
    I.atomic(I.PIN,new_pin_raw)
    I.run("systemctl","daemon-reload",timeout=30)
    need(I.verify_slot()==new and I.PROFILE.read_bytes()==new_profile_raw and I.validate_units(persistent=True))
    B.closed_units();I.h2_guard()
    need((J/"epoch.json").read_bytes()==epoch and (J/"renewal-complete.json").read_bytes()==done
         and I.sha(authority)==authority_sha and I.sha(leaf)==leaf_sha)
    ss=B.check(dbpath,u.pw_uid,0o600);need([ss.st_dev,ss.st_ino]==anchor["db_identity"])
    with B.database(dbpath) as db:need(B.logical(db)==logical)
    I.newfile(SONG/"complete",b"PASS\n")
    print("H44_SONG_PROMOTION=PASS SAME_EPOCH_DB_SCOPE NEW_SEAL CLOSED NO_WAN",flush=True)
    print("RELEASE_CONTINUITY_SHA256="+C.sha(raw_receipt),flush=True)

def main():
    need(os.geteuid()==0 and __debug__)
    os.umask(0o077)
    ap=argparse.ArgumentParser(allow_abbrev=False);ap.add_argument("--plan",type=Path,required=True)
    ap.add_argument("--plan-sha",required=True);ap.add_argument("--approval",required=True)
    a=ap.parse_args();need(a.approval==APPROVAL)
    fd=os.open(I.LOCK,os.O_RDWR|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o022)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);promote(a.plan,a.plan_sha)
    finally:os.close(fd)

if __name__=="__main__":
    try:main()
    except Exception:
        print("H44_SONG_PROMOTION=STOP PRESERVE CLOSED NO_RETRY",flush=True)
        raise SystemExit(1) from None
