"""Generate one new epoch in an isolated, empty scratch directory only.
Called via the sealed server interpreter, non-root, with no live state mounted.
No listener, DB initialization, key export, or old-epoch modification.
"""
import os,stat,sys,time,json
from pathlib import Path
from datetime import datetime,timezone,timedelta
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID

POLICY="h44-180d-v1"
SERVICE="montara-wan-pilot.invalid"
def need(ok):
    if not ok:raise RuntimeError("epoch material refused")
def put(p,b):
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def keybytes(k):return k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
def pem(c):return c.public_bytes(serialization.Encoding.PEM)
def name(v):return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,v)])
def pin(c):return c.fingerprint(hashes.SHA256()).hex()
def make_service(now):
    """Same historical certificate roles, explicit agreed duration version."""
    dt=datetime.fromtimestamp(now,timezone.utc);ca_key=ec.generate_private_key(ec.SECP256R1())
    ca_name=name("Montara H4.4 server CA")
    ca=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(dt-timedelta(seconds=60)).not_valid_after(dt+timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False)
        .sign(ca_key,hashes.SHA256()))
    leaf_key=ec.generate_private_key(ec.SECP256R1())
    leaf=(x509.CertificateBuilder().subject_name(name(SERVICE)).issuer_name(ca.subject)
        .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(dt-timedelta(seconds=60)).not_valid_after(dt+timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
        .add_extension(x509.KeyUsage(True,False,False,False,False,False,False,False,False),critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(SERVICE)]),critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
        .sign(ca_key,hashes.SHA256()))
    ca.verify_directly_issued_by(ca);leaf.verify_directly_issued_by(ca)
    return ca,ca_key,leaf,leaf_key
def main():
    need(os.geteuid()!=0 and __debug__ and sys.flags.isolated and sys.flags.dont_write_bytecode)
    need(len(sys.argv)==4 and sys.argv[3]==POLICY)
    slot,stage=map(Path,sys.argv[1:3])
    s=stage.lstat();need(stage.is_absolute() and stage.resolve()==stage and stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700 and not any(stage.iterdir()))
    sys.path[:0]=[str(slot/"experiments/remote_h39_pilot"),str(slot/"experiments/remote_h39_credentials")]
    from persistent_issuer import PersistentIssuer,EPOCH_POLICY
    from core_start_h43 import verify_epoch_service
    need(EPOCH_POLICY==POLICY)
    now=int(time.time())
    issuer=PersistentIssuer.initialize(stage/"authority",now=now,policy=POLICY)
    put(stage/"client-ca.pem",issuer.ca_pem.encode("ascii"))
    ca,ca_key,leaf,leaf_key=make_service(now)
    need(pin(ca)!=issuer.ca_sha256)
    put(stage/"server-ca.pem",pem(ca));put(stage/"server-ca.key",keybytes(ca_key))
    put(stage/"server-leaf.pem",pem(leaf));put(stage/"server-leaf.key",keybytes(leaf_key))
    profile={"service_name":SERVICE,"trust_epoch":{"server_ca":str(stage/"server-ca.pem"),"server_ca_sha256":pin(ca)}}
    issuer=PersistentIssuer.load(stage/"authority",expected_ca_sha256=issuer.ca_sha256,now=now,policy=POLICY)
    verify_epoch_service(profile,issuer,stage/"server-leaf.pem",stage/"server-leaf.key",now,now+3000)
    pins={"client_ca_sha256":issuer.ca_sha256,"server_ca_sha256":pin(ca),"server_leaf_sha256":pin(leaf)}
    put(stage/"pins.json",json.dumps(pins,sort_keys=True,separators=(",",":")).encode()+b"\n")
    for d in (stage/"authority",stage):
        fd=os.open(d,os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    print("H44_NEW_EPOCH_MATERIAL=PASS CORE_POLICY_EXACT NO_STATE NO_LISTENER",flush=True)
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("H44_NEW_EPOCH_MATERIAL=STOP "+type(e).__name__,file=sys.stderr)
        raise SystemExit(1) from None
