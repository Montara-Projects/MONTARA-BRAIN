#!/usr/bin/env python3
"""Focal recipe fixture only: memory tar/metadata, no real wheel or build."""
import copy
import io
import json
from pathlib import Path
import sys
import tarfile
import unittest
import zipfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import prepare as P
import verify_input as V
import accept_candidate as A

def enc(x):return json.dumps(x,sort_keys=True,separators=(",",":")).encode()+b"\n"
def row(b):return {"size":len(b),"sha256":V.sha(b)}
def blobrow(b):return {"size":len(b),"blob":V.git_blob(b)}
def tar(data):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w:",format=tarfile.USTAR_FORMAT) as t:
        for name,b in sorted(data.items()):
            m=tarfile.TarInfo(name);m.size=len(b);m.mode=0o600
            t.addfile(m,io.BytesIO(b))
    return out.getvalue()
def fixture():
    # Entirely synthetic trusted pins and placeholder bytes, never persisted.
    p=copy.deepcopy(P.P)
    p["status"]=V.SONG_READY
    p["source_approval"]["main_commit"]=p["server"]["commit"]
    p["continuity"]["previous_record_sha256"]="1"*64
    data={}
    for path in V.BUNDLE_NAMES:data["bundle/"+path]=("fixture "+path).encode()
    for path in set(p["supervisor"]["files"])|set(p["recipe_ops"]):
        name=Path(path).name;b=("fixture "+name).encode()
        data["ops/"+name]=b
        (p["supervisor"]["files"] if path in p["supervisor"]["files"] else p["recipe_ops"])[path]=blobrow(b)
    data["ops/h43_backup_donor.py"]=b"fixture donor"
    p["donor_window"]["extracted"]=row(data["ops/h43_backup_donor.py"])
    for path in p["server"]["files"]:
        if path.startswith("experiments/"):p["server"]["files"][path]=blobrow(data["bundle/"+path])
    for r in p["wheelhouse"]:
        if r["filename"].startswith(("setuptools-","wheel-")):continue
        r.update(row(data["bundle/wheels/"+r["filename"]]))
    data["install.sh"]=b"fixture installer"
    p["installer"].update(blobrow(data["install.sh"]))
    pins=enc(p);data["ops/pins.json"]=pins
    s=p["server"];c=p["client"]
    bm={"format":1,"scope":"h43-physical-synthetic-attended","core_commit":s["commit"],
        "core_tree":s["tree"],"python":p["python"],"files":{path:row(data["bundle/"+path]) for path in V.BUNDLE_NAMES}}
    data["bundle/manifest.json"]=enc(bm)
    w=p["distribution"]["wheel_file"];wr=bm["files"]["wheels/"+w]
    m={"format":1,"role":"server-private-beta-v1","server_commit":s["commit"],"server_tree":s["tree"],
       "source_date_epoch":s["epoch"],"client_recipe":c["recipe_commit"],"client_core":c["core_commit"],
       "supervisor_commit":p["supervisor"]["commit"],"recipe_commit":"2"*40,"recipe_tree":"3"*40,
       "manifest_sha256":V.sha(data["bundle/manifest.json"]),"wheel_sha256":wr["sha256"],"wheel_size":wr["size"],
       "install_sha256":V.sha(data["install.sh"]),"ops":{name:row(data["ops/"+name]) for name in V.SONG_OP_NAMES},
       "activation":"NOT_AUTHORIZED","shared_core":{"commit":s["commit"],"tree":s["tree"],"src_tree":s["src_tree"],
           "wheel_file":w,"wheel_sha256":wr["sha256"],"wheel_size":wr["size"]}}
    return p,pins,data,m
def transfer(data,m):
    d=dict(data);d["candidate.json"]=enc(m)
    return tar(d),V.sha(d["candidate.json"]),d

class TestSongDistribution(unittest.TestCase):
    def test_pins_pending_and_inventory(self):
        raw=(HERE/"pins.json").read_bytes()
        p=V.song_pins(raw,ready=False)
        self.assertEqual(len(V.SONG_OP_NAMES),17)
        self.assertEqual(V.SONG_MEMBERS,35)
        self.assertEqual(set(P.OPS),{Path(n).name for n in p["recipe_ops"]})
        # Test pending independently of whether real pins are later finalized.
        p=copy.deepcopy(p);p["status"]="SOURCE_RECIPE_SONG_PENDING_MAIN"
        p["server"]["commit"]=p["source_approval"]["approved_head"]
        p["source_approval"]["main_commit"]=None;p["continuity"]["previous_record_sha256"]=None
        V.song_pins(enc(p),ready=False)
        with self.assertRaises(RuntimeError):V.song_pins(enc(p))
        p["status"]=V.SONG_READY
        with self.assertRaises(RuntimeError):V.song_pins(enc(p))
        p["source_approval"]["main_commit"]=p["server"]["commit"]
        with self.assertRaises(RuntimeError):V.song_pins(enc(p))  # predecessor missing
        p["continuity"]["previous_record_sha256"]="1"*64
        V.song_pins(enc(p))
        p["server"]["tree"]="4"*40
        with self.assertRaises(RuntimeError):V.song_pins(enc(p))

    def test_transfer_requires_external_pin_and_complete_exact_ops(self):
        p,pins,data,m=fixture()
        raw,external,expected=transfer(data,m)
        self.assertEqual(V.verify_song(raw,external,pins),expected)
        with self.assertRaises(RuntimeError):V.verify_song(raw,"0"*64,pins)
        # Rehash the candidate after changing a module: trusted Git blob still denies.
        altered=dict(data);changed=copy.deepcopy(m)
        name="h44_first_renewal.py";altered["ops/"+name]=b"substitution"
        changed["ops"][name]=row(altered["ops/"+name])
        raw,external,_=transfer(altered,changed)
        with self.assertRaises(RuntimeError):V.verify_song(raw,external,pins)
        altered=dict(data);changed=copy.deepcopy(m)
        del altered["ops/h44_persistent_window.py"];del changed["ops"]["h44_persistent_window.py"]
        raw,external,_=transfer(altered,changed)
        with self.assertRaises(RuntimeError):V.verify_song(raw,external,pins)
        altered=dict(data);changed=copy.deepcopy(m)
        altered["ops/pins.json"]=pins+b" "
        changed["ops"]["pins.json"]=row(altered["ops/pins.json"])
        raw,external,_=transfer(altered,changed)
        with self.assertRaises(RuntimeError):V.verify_song(raw,external,pins)
        changed=copy.deepcopy(m);changed["shared_core"]["commit"]=p["client"]["core_commit"]
        raw,external,_=transfer(data,changed)
        with self.assertRaises(RuntimeError):V.verify_song(raw,external,pins)

    def test_pure_wheel_metadata_shape(self):
        # Metadata-only test ZIP, not a built or installable wheel.
        prefix="montara_core-0.1.0.dist-info/"
        wheel=b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        metadata=b'Name: montara-core\nVersion: 0.1.0\nRequires-Python: >=3.11\nProvides-Extra: oidc\nRequires-Dist: PyJWT[crypto]==2.15.1; extra == "oidc"\n'
        def archive(w,m):
            b=io.BytesIO()
            with zipfile.ZipFile(b,"w") as z:
                z.writestr(prefix+"WHEEL",w);z.writestr(prefix+"METADATA",m)
            return b.getvalue()
        A.shared_metadata(archive(wheel,metadata))
        with self.assertRaises(RuntimeError):A.shared_metadata(archive(wheel.replace(b"py3-none-any",b"cp312-cp312-win_amd64"),metadata))
        with self.assertRaises(RuntimeError):A.shared_metadata(archive(wheel,metadata.replace(b'; extra == "oidc"',b"")))

if __name__=="__main__":unittest.main(verbosity=2)
