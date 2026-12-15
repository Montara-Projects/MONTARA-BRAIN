"""Only the new transient-unit delta on disposable Ubuntu CI. No product, network or credentials."""
import importlib.util
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

spec=importlib.util.spec_from_file_location("diag",Path(__file__).with_name("diagnostic.py"))
D=importlib.util.module_from_spec(spec);spec.loader.exec_module(D)
def run(*a,check=True):
    return subprocess.run(a,check=check,timeout=15,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
def show(unit,key):
    return run("systemctl","show",unit,"-p",key,"--value").stdout.strip()
def active(unit):
    return run("systemctl","is-active","--quiet",unit,check=False).returncode==0
def need(ok):
    if not ok:raise RuntimeError("SYSTEMD_DELTA_REVIEW")
def main():
    need(os.geteuid()==0)
    nonce=secrets.token_hex(16)
    receiver,connector,_=D.diag_names(nonce)
    r=receiver+".service";c=connector+".service"
    with tempfile.TemporaryDirectory(prefix="h44-ci-delta-") as tmp:
        marker=Path(tmp)/"marker";token=Path(tmp)/"synthetic-token"
        marker.touch();token.touch()
        try:
            run("systemd-run","--unit="+receiver,"--property=Type=exec",
                "--property=PrivateNetwork=yes","--property=RuntimeMaxSec=45s","--",
                "/usr/bin/sleep","45")
            original=D.ingress_args(D.ING_DONOR.encode(),nonce,30)
            args=[]
            for x in original[:original.index("--")]:
                if x=="--property=User=montara-wan-ingress":x="--property=User=nobody"
                elif x=="--property=Group=montara-wan-ingress":x="--property=Group=nogroup"
                elif x.startswith("--property=InaccessiblePaths="):x="--property=InaccessiblePaths=/root /home"
                elif x=="--property=ConditionPathExists="+str(D.diag_marker(nonce)):x="--property=ConditionPathExists="+str(marker)
                elif x=="--property=ConditionPathExists="+str(D.TOKEN_PATH):x="--property=ConditionPathExists="+str(token)
                args.append(x)
            run(*args,"--property=PrivateNetwork=yes","--","/usr/bin/sleep","30")
            need(active(r) and active(c))
            need(show(c,"Transient")=="yes" and show(c,"Requisite")==r and show(c,"StopPropagatedFrom")==r)
            need(r in show(c,"After").split())
            need(show(c,"RuntimeMaxUSec")=="30s")
            need(show(c,"Type")=="exec" and show(c,"NoNewPrivileges")=="yes" and show(c,"PrivateNetwork")=="yes")
            need(set(show(c,"InaccessiblePaths").split())=={"/root","/home"})
            conditions=D.conditions(c)
            print("CONDITION_COUNT="+str(len(conditions))+" MARKER="+str(any(x[3]==str(marker) for x in conditions))+" TOKEN="+str(any(x[3]==str(token) for x in conditions)),flush=True)
            need(D.conditions_match(c,marker,token))
            run("systemctl","stop",r)
            end=time.monotonic()+8
            while active(c) and time.monotonic()<end:time.sleep(.1)
            need(not active(r) and not active(c))
            print("DIAG_SYSTEMD_DELTA=PASS REAL_TRANSIENT_PROPERTIES BOTH_CONDITIONS STOP_PROPAGATION NO_NETWORK NO_PRODUCT")
        finally:
            run("systemctl","stop",c,r,check=False)
if __name__=="__main__":main()
