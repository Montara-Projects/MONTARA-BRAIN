"""Only #105 input-permission delta. Real transient systemd, scratch bytes.
No wheel/build/install, no Montara services, network or host paths.
"""
import ast
import errno
import grp
import json
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import h44_install as I
import prepare as P

PREVIOUS="8fec18774ead133ec8272604367358b3096746bb"
DIR="agents/efrain/h44-release/"
EXPECTED={DIR+"h44_install.py",DIR+"test_install_input.py",".github/workflows/h44-protected-release.yml"}

def need(ok):
    if not ok:raise RuntimeError("H44 input permission gate refused")
def mode(p):return stat.S_IMODE(p.lstat().st_mode)
def identity(p):
    s=p.lstat()
    return s.st_dev,s.st_ino,s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode)
def mkdir(path,permissions,gid=0,uid=0):
    path.mkdir();os.chown(path,uid,gid);os.chmod(path,permissions)

def scoped_prefix(slot,private,account):
    # Use the actual sandbox property list, with fixture identities and
    # inaccessible scratch paths instead of any real Montara paths.
    prefix=I.install_sandbox(slot)
    prefix=[("User="+account.pw_name if v.startswith("User=") else
             "Group="+grp.getgrgid(account.pw_gid).gr_name if v.startswith("Group=") else
             "InaccessiblePaths="+str(private) if v.startswith("InaccessiblePaths=") else v)
             for v in prefix]
    return prefix

DENIED=r"""
import errno,os,sys
from pathlib import Path
uid,gid=map(int,sys.argv[2:])
assert os.getresuid()==(uid,uid,uid) and os.getresgid()==(gid,gid,gid) and uid>0
status=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
assert status["NoNewPrivs"].strip()=="1"
assert all(int(status[k].strip(),16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
try:fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW)
except OSError as e:assert e.errno in (errno.EACCES,errno.EPERM)
else:
    os.close(fd);raise RuntimeError("unexpected read access")
print("READ_DENIED=PASS",flush=True)
"""
def denied(prefix,path,account):
    result=I.run(*prefix,"/usr/bin/python3","-I","-B","-c",DENIED,str(path),
                 str(account.pw_uid),str(account.pw_gid),timeout=30,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    need("READ_DENIED=PASS" in result.stdout)

def main(brain):
    need(os.geteuid()==0 and __debug__)
    os.umask(0o077)
    need(set(P.gitstr(brain,"diff","--name-only",PREVIOUS,"HEAD").splitlines())==EXPECTED)
    old=P.obj(brain,PREVIOUS,DIR+"h44_install.py")
    # Prove the unchanged installer sandbox prefix and all non-install functions
    # (verify/promote/seal and historical guards are not part of this fix).
    tree=ast.parse(old)
    old_install=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="install")
    old_cmd=next(n.value for n in old_install.body if isinstance(n,ast.Assign) and
                 any(isinstance(t,ast.Name) and t.id=="cmd" for t in n.targets))
    new_tree=ast.parse((HERE/"h44_install.py").read_bytes())
    sandbox=next(n for n in new_tree.body if isinstance(n,ast.FunctionDef) and n.name=="install_sandbox")
    values=next(n.value for n in sandbox.body if isinstance(n,ast.Return))
    cutoff=next(i for i,v in enumerate(old_cmd.elts) if isinstance(v,ast.Constant) and v.value=="/bin/bash")
    old_prefix=ast.unparse(ast.List(elts=old_cmd.elts[:cutoff],ctx=ast.Load())).replace("str(SLOT_PARENT)","str(slot_parent)")
    need(old_prefix==ast.unparse(values))
    old_funcs={n.name:ast.dump(n) for n in tree.body if isinstance(n,ast.FunctionDef) and n.name!="install"}
    new_funcs={n.name:ast.dump(n) for n in new_tree.body if isinstance(n,ast.FunctionDef) and n.name in old_funcs}
    need(old_funcs==new_funcs)
    print("H44_INSTALL_PERMISSION_SCOPE=PASS THREE_PATHS SAME_SANDBOX PRIOR_GUARDS_UNCHANGED",flush=True)

    core=pwd.getpwnam("daemon");other=pwd.getpwnam("nobody")
    need(core.pw_uid>0 and other.pw_uid>0 and core.pw_uid!=other.pw_uid and core.pw_gid!=other.pw_gid)
    # Hosted /opt can have group-writable ACL/mode. Use /var/lib only if
    # all of its ancestors satisfy the unchanged production custody guard.
    fixture_base=Path("/var/lib")
    I.input_ancestors(fixture_base/"h44-scratch-probe")
    with tempfile.TemporaryDirectory(prefix="h44-input-qa-",dir=fixture_base) as temp:
        t=Path(temp)
        # Hosted runners may inherit a default ACL from its parent; reproduce the
        # ordinary POSIX umask case on this NEW scratch root only.
        acl={"system.posix_acl_access","system.posix_acl_default"}&set(os.listxattr(t))
        print("H44_FIXTURE_INHERITED_ACL="+str(int(bool(acl))),flush=True)
        for name in sorted(acl):os.removexattr(t,name)
        os.chmod(t,0o755)
        need(not {"system.posix_acl_access","system.posix_acl_default"}&set(os.listxattr(t)))
        inpdir=t/"inputs";mkdir(inpdir,0o755)
        historical=t/"historical";mkdir(historical,0o750,core.pw_gid)
        (historical/"sentinel").write_bytes(b"untouched");os.chmod(historical/"sentinel",0o400)
        candidate=t/"candidate";mkdir(candidate,0o700)
        bundle=candidate/"bundle";mkdir(bundle,0o700)
        (bundle/"manifest.json").write_bytes(b'{"fixture":true}\n')
        (candidate/"install.sh").write_bytes(b"#!/bin/bash\n# harmless fixture, never executed\n")
        private=t/"private";mkdir(private,0o700)
        slot=t/"new-slot";mkdir(slot,0o700,core.pw_gid,core.pw_uid)
        fixed=inpdir/"fixed"
        original=inpdir/"original"
        saved={p:identity(p) for p in (t,inpdir,historical,historical/"sentinel",candidate,bundle,candidate/"install.sh",bundle/"manifest.json")}
        # Original algorithm, actual umask/chown and descendant permissions.
        need(os.umask(0o077)==0o077)
        original.mkdir(mode=0o750);os.chown(original,0,core.pw_gid)
        print("H44_FIXTURE_ORIGINAL_MODE="+oct(mode(original)),flush=True)
        shutil.copytree(bundle,original/"bundle");shutil.copyfile(candidate/"install.sh",original/"install.sh")
        for p in original.rglob("*"):
            os.chown(p,0,core.pw_gid);os.chmod(p,0o750 if p.is_dir() else 0o440)
        need(mode(original)==0o700)
        prefix=scoped_prefix(slot,private,core)
        denied(prefix,original/"install.sh",core)
        denied(prefix,original/"bundle/manifest.json",core)
        print("H44_INSTALL_INPUT_ORIGINAL=REPRODUCED UMASK077 ROOT0700 REAL_SYSTEMD_READ_DENIED",flush=True)
        I.stage_input(candidate,fixed,core,{"install_sha256":I.sha(candidate/"install.sh")})
        need(mode(fixed)==0o750 and fixed.stat().st_uid==0 and fixed.stat().st_gid==core.pw_gid)
        with (t/"probe.log").open("xb") as log:I.probe_input(prefix,fixed,core,log)
        output=(t/"probe.log").read_text()
        need("H44_INSTALL_INPUT_ACCESS=PASS" in output)
        print(output.strip(),flush=True)
        # Actual bash opens the harmless script under the same prefix; -n
        # checks syntax only, never runs its commands or installs anything.
        I.run(*prefix,"/bin/bash","-n",str(fixed/"install.sh"),timeout=30,
              stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        outsider=scoped_prefix(slot,private,other)
        denied(outsider,fixed/"install.sh",other)
        denied(outsider,fixed/"bundle/manifest.json",other)
        # An inaccessible ancestor is not silently repaired or bypassed.
        blocked=t/"blocked";mkdir(blocked,0o700)
        inaccessible=blocked/"input"
        I.stage_input(candidate,inaccessible,core,{"install_sha256":I.sha(candidate/"install.sh")})
        denied(prefix,inaccessible/"install.sh",core)
        with (t/"blocked.log").open("xb") as log:
            try:I.probe_input(prefix,inaccessible,core,log)
            except subprocess.CalledProcessError:pass
            else:raise RuntimeError("ancestor accepted")
        need(mode(blocked)==0o700)
        alias=t/"alias";alias.symlink_to(inpdir,target_is_directory=True)
        try:I.stage_input(candidate,alias/"refused",core,{"install_sha256":I.sha(candidate/"install.sh")})
        except RuntimeError:pass
        else:raise RuntimeError("symlink ancestor accepted")
        need(not (inpdir/"refused").exists())
        need(all(identity(p)==v for p,v in saved.items()) and (historical/"sentinel").read_bytes()==b"untouched")
        need(list(slot.iterdir())==[] and I.file_inventory(fixed/"bundle")==I.file_inventory(bundle) and
             I.sha(fixed/"install.sh")==I.sha(candidate/"install.sh"))
        print("H44_INSTALL_INPUT_NEGATIVES=PASS OUTSIDER_DENIED BLOCKED_ANCESTOR_STOP SYMLINK_DENIED READ_ONLY HISTORICAL_CANDIDATE_UNCHANGED",flush=True)

    # The future candidate includes precisely the corrected ops bytes.
    # No release wheel/tar or candidate hash is produced.
    donor=P.obj(brain,P.P["donor_window"]["commit"],P.P["donor_window"]["path"])
    ops={path:P.obj(brain,P.SUP["commit"],path) for path in P.SUP["files"]}
    with tempfile.TemporaryDirectory(prefix="h44-ops-qa-") as temp:
        dest=Path(temp)/"ops";rows=P.materialize_ops(dest,ops,donor,HERE)
        new=(HERE/"h44_install.py").read_bytes()
        need((dest/"h44_install.py").read_bytes()==new and rows["h44_install.py"]==
             {"size":len(new),"sha256":P.hashbytes(new)} and P.hashbytes(new)!=P.hashbytes(old))
        print("H44_INSTALL_OPS_PIN=PASS CORRECTED_BYTES_IN_INVENTORY OLD_SHA_DISTINCT SHA256="+P.hashbytes(new),flush=True)
    print("H44_INSTALL_PERMISSION_DELTA=PASS REAL_SYSTEMD_SCRATCH_ONLY BUILD=0 INSTALL=0 CONTABO=0 WAN=0 AV=0 CLIENT_REBUILD=0 PRIOR_GATES_REPEATED=0",flush=True)

if __name__=="__main__":main(Path(sys.argv[1]).resolve())
