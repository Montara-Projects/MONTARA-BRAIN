"""Closed promotion continuity from accepted epoch, never a new trust epoch.

Pure validation and root-owned append-only receipt. No host action at import.
The future protected installer must supply independently verified candidate
and slot seal, exact closed DB baseline, and readback of its publication.
"""
import hashlib
import json
import re
from uuid import UUID
from ipaddress import IPv4Address

class ContinuityError(RuntimeError):
    pass

def need(ok):
    if not ok:
        raise ContinuityError("release continuity review; preserve closed state")

def digest(x):
    return type(x) is str and re.fullmatch(r"[a-f0-9]{64}",x) is not None

def identifier(x):
    try:return type(x) is str and UUID(x).version==4 and str(UUID(x))==x
    except (ValueError,TypeError,AttributeError):return False

def sha(raw):
    need(type(raw) is bytes)
    return hashlib.sha256(raw).hexdigest()

def encode(doc):
    return json.dumps(doc,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")+b"\n"

def document(raw):
    def unique(pairs):
        d={}
        for k,v in pairs:
            need(k not in d);d[k]=v
        return d
    def invalid(_):raise ContinuityError("invalid private document")
    need(type(raw) is bytes and 0<len(raw)<=65536)
    try:return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
    except (ValueError,TypeError,UnicodeError,RecursionError):raise ContinuityError("invalid private document") from None

def release_identity(record):
    keys=("candidate_sha256","slot_seal_sha256","manifest_sha256","wheel_sha256","server_commit","server_tree")
    need(type(record) is dict and record.get("format")==1)
    need(all(digest(record.get(k)) for k in keys[:4]))
    need(all(type(record.get(k)) is str and re.fullmatch("[a-f0-9]{40}",record[k]) for k in keys[4:]))
    need(type(record.get("ops")) is dict and bool(record["ops"]))
    # The complete independently checked record (including ops) is bound.
    return {**{k:record[k] for k in keys},"record_sha256":sha(encode(record))}

def baseline_shape(value):
    need(type(value) is dict and set(value)=={"name","manifest_sha256"})
    need(type(value["name"]) is str and value["name"].startswith("after-h44-")
         and identifier(value["name"].removeprefix("after-h44-")) and digest(value["manifest_sha256"]))
    return dict(value)

def anchor(epoch_raw,renewal_raw,old_record,profile):
    e,d=document(epoch_raw),document(renewal_raw)
    need(type(e) is dict and set(e)=={"schema","epoch_id","policy","candidate_sha256","slot_seal_sha256","previous","baseline","renewal"}
         and e["schema"]==1 and e["policy"]=="h44-180d-v1" and identifier(e["epoch_id"]))
    old=release_identity(old_record)
    need(e["candidate_sha256"]==old["candidate_sha256"] and e["slot_seal_sha256"]==old["slot_seal_sha256"])
    need(type(d) is dict and set(d)=={"schema","epoch_id","window_id","candidate_sha256","state","hello_verified","closed","status_sha256","baseline"}
         and d["schema"]==1 and identifier(d["window_id"]) and d["epoch_id"]==e["epoch_id"]
         and d["candidate_sha256"]==old["candidate_sha256"] and d["state"]=="confirmed"
         and d["hello_verified"] is True and d["closed"] is True and digest(d["status_sha256"]))
    base=baseline_shape(d["baseline"])
    need(base["name"]=="after-h44-"+d["window_id"])
    need(type(profile) is dict and profile.get("environment")=="h43-physical"
         and profile.get("authority_mode")=="private-beta-v1" and profile.get("close_at")==0
         and "admission" not in profile and digest(profile.get("ca_sha256")))
    t=profile["trust_epoch"]
    need(t["epoch_id"]==e["epoch_id"] and t["policy"]==e["policy"] and digest(t["server_ca_sha256"]))
    ident=profile["db_identity"]
    need(type(ident) is list and len(ident)==2 and all(type(x) is int and x>0 for x in ident))
    q=e["renewal"]
    need(type(q) is dict and set(q)=={"owner","project","association_id","mode","device_id","predecessor","epoch_id"}
         and q["mode"]=="renewal" and q["epoch_id"]==e["epoch_id"] and digest(q["predecessor"])
         and all(identifier(q[k]) for k in ("owner","project","association_id","device_id")))
    return {"epoch_sha256":sha(epoch_raw),"renewal_sha256":sha(renewal_raw),"epoch_id":e["epoch_id"],
            "client_ca_sha256":profile["ca_sha256"],"server_ca_sha256":t["server_ca_sha256"],
            "db_identity":list(ident),"scope":{k:q[k] for k in ("owner","project","association_id","device_id")},
            "accepted_baseline":base,"accepted_status_sha256":d["status_sha256"]}

def receipt(*,epoch_raw,renewal_raw,old_release,new_release,old_profile,new_profile,
            old_unit_pins_sha256,new_unit_pins_sha256,old_profile_sha256,new_profile_sha256,
            baseline,logical_sha256,authority_sha256,old_server_leaf_sha256,new_server_leaf_sha256,destination):
    a=anchor(epoch_raw,renewal_raw,old_release,old_profile)
    prev,nxt=release_identity(old_release),release_identity(new_release)
    need(prev["candidate_sha256"]!=nxt["candidate_sha256"] and prev["slot_seal_sha256"]!=nxt["slot_seal_sha256"]
         and prev["server_commit"]!=nxt["server_commit"])
    need(baseline_shape(baseline)==a["accepted_baseline"])
    # The first promotion starts from exactly the accepted renewal baseline.
    # No claims of future acceptance or inference of physical hello.
    for k in ("environment","allowed_subjects","authority_dir","ca_sha256","client_ca",
              "server_cert","server_key","service_name","service_port","remote_port","db_identity",
              "authority_mode","trust_epoch","close_at"):
        need(new_profile.get(k)==old_profile.get(k))
    additions={"service_mode","session_seconds","leaf_policy","song_scopes","song_original_bytes"}
    need(not (set(old_profile)&additions) and set(new_profile)==set(old_profile)|additions)
    need(new_profile.get("close_at")==0 and "admission" not in new_profile and "service_until" not in new_profile
         and new_profile["service_mode"]=="persistent-v1" and new_profile["leaf_policy"]=="leaf-7d-v1"
         and type(new_profile["session_seconds"]) is int and 300<new_profile["session_seconds"]<=28800
         and type(new_profile["song_original_bytes"]) is int and new_profile["song_original_bytes"]>0)
    scopes=new_profile["song_scopes"];q=a["scope"]
    need(type(scopes) is list and len(scopes)==1 and type(scopes[0]) is dict
         and set(scopes[0])=={"owner","project","device","historical_bytes"}
         and scopes[0]["owner"]==q["owner"] and scopes[0]["project"]==q["project"] and scopes[0]["device"]==q["device_id"]
         and type(scopes[0]["historical_bytes"]) is int and scopes[0]["historical_bytes"]>0)
    need(all(digest(v) for v in (old_unit_pins_sha256,new_unit_pins_sha256,
            old_profile_sha256,new_profile_sha256,logical_sha256,authority_sha256,
            old_server_leaf_sha256,new_server_leaf_sha256)))
    need(old_server_leaf_sha256==new_server_leaf_sha256)
    need(type(destination) is dict and set(destination)=={"ipv4","interface"} and
         type(destination["ipv4"]) is str and type(destination["interface"]) is str and
         re.fullmatch(r"[A-Za-z0-9_.-]{1,15}",destination["interface"]) and destination["interface"]!="lo")
    try:ip=IPv4Address(destination["ipv4"])
    except ValueError:raise ContinuityError("destination refused") from None
    need(str(ip)==destination["ipv4"] and ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_loopback))
    return {"schema":1,"kind":"release-continuity-v1","anchor":a,"previous":prev,"current":nxt,
            "baseline":dict(baseline),"destination":dict(destination),"logical_sha256":logical_sha256,"authority_sha256":authority_sha256,
            "server_leaf_sha256":old_server_leaf_sha256,
            "previous_profile_sha256":old_profile_sha256,"current_profile_sha256":new_profile_sha256,
            "previous_unit_pins_sha256":old_unit_pins_sha256,"current_unit_pins_sha256":new_unit_pins_sha256}

def verify_receipt(raw,expected_sha256,**inputs):
    # Caller independently verifies old/new slots and publication readback.
    # Do not make a self-generated digest an authorization.
    need(digest(expected_sha256) and sha(raw)==expected_sha256)
    want=receipt(**inputs)
    need(document(raw)==want and raw==encode(want))
    return want
