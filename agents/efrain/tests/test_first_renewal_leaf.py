"""Differential real X.509 readback of rotation receipt, disposable keys only."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID

HERE=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(HERE/"h44-release"),str(HERE)]
import h44_first_renewal as R
import h44_release_continuity as C

def name(label):return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,label)])
def authority(at):
    key=ec.generate_private_key(ec.SECP256R1());subject=name("fixture CA")
    cert=(x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(at-timedelta(days=1)).not_valid_after(at+timedelta(days=180))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),critical=True)
        .sign(key,hashes.SHA256()))
    return key,cert
def leaf(key,ca,at,seconds):
    pem=(x509.CertificateBuilder().subject_name(name("fixture client")).issuer_name(ca.subject)
        .public_key(ec.generate_private_key(ec.SECP256R1()).public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(at-timedelta(seconds=60)).not_valid_after(at+timedelta(seconds=seconds))
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=False)
        .sign(key,hashes.SHA256()))
    return pem.public_bytes(serialization.Encoding.PEM).decode("ascii"),pem.fingerprint(hashes.SHA256()).hex(),int(pem.not_valid_after_utc.timestamp())

class Delta(unittest.TestCase):
    def test_receipt_requires_week_and_actual_same_ca(self):
        at=datetime.now(timezone.utc).replace(microsecond=0)
        now=int(at.timestamp());deadline=now+120
        key,ca=authority(at)
        rogue,rogue_ca=authority(at)
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"ca.pem";p.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
            good=leaf(key,ca,at,604800)
            R.verify_leaf(*good,deadline,p,at=now+30)
            short=leaf(key,ca,at,86400)
            with self.assertRaises(C.ContinuityError):R.verify_leaf(*short,deadline,p,at=now+30)
            other=leaf(rogue,rogue_ca,at,604800)
            with self.assertRaises(subprocess.CalledProcessError):R.verify_leaf(*other,deadline,p,at=now+30)
            with self.assertRaises(C.ContinuityError):R.verify_leaf(good[0],"0"*64,good[2],deadline,p,at=now+30)

if __name__=="__main__":unittest.main(verbosity=2)
