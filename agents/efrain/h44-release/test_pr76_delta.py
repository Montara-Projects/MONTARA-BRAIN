"""Differential repin only. Inherit PR104 5/5, PR76 parser/runtime CI.
No build, install, crypto test, IPC/UFW/mTLS/AV, or host effects.
"""
import ast
import copy
import json
from pathlib import Path
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import prepare as P
import verify_input as V
from test_release import fixture_inputs,tar

PREVIOUS="435479daca5cc5dd806b6e36386d0e4319d01901"
OLD_CORE="88f2f478053c48cb97f74510e0b6d5f4f16b0694"
OLD_TREE="82d05f609005cdc24753e046aef8d2650ec6f374"
DIR="agents/efrain/h44-release/"
LAUNCHER="experiments/remote_h39_pilot/core_start_h43.py"
APP="src/montara_core/application/network_admission.py"
EXPECTED_DELTA={LAUNCHER,APP,"experiments/remote_h39_pilot/test_h44_leaf_boundary.py",
                ".github/workflows/h44-admission-seam.yml"}

def need(ok):
    if not ok:raise RuntimeError("PR76 release delta refused")
def reject(data,expected):
    try:V.verify(tar(data),expected)
    except RuntimeError:return
    raise RuntimeError("obsolete server accepted")

def main():
    core,client,brain=map(lambda s:Path(s).resolve(),sys.argv[1:4])
    source,ops,donor=P.source_gate(core,client,brain)
    previous=json.loads(P.obj(brain,PREVIOUS,DIR+"pins.json"))
    need({k:v for k,v in previous.items() if k!="server"}==
         {k:v for k,v in P.P.items() if k!="server"})
    delta=set(P.gitstr(core,"diff","--name-only",OLD_CORE,P.SERVER["commit"]).splitlines())
    need(delta==EXPECTED_DELTA)
    # No repin of client, dependencies, assets, supervisor, wrapper or donor.
    old=previous["server"]["files"]
    new=P.SERVER["files"]
    need(set(new)-set(old)=={APP} and set(old)<=set(new))
    need({k for k in old if old[k]!=new[k]}=={LAUNCHER})
    for name in ("prepare.py","h44_install.py","h44_operation.py","h44_backup.py","test_release.py"):
        need((HERE/name).read_bytes()==P.obj(brain,PREVIOUS,DIR+name))
    prev_verifier=P.obj(brain,PREVIOUS,DIR+"verify_input.py")
    need((HERE/"verify_input.py").read_bytes()==prev_verifier.replace(OLD_CORE.encode(),P.SERVER["commit"].encode()).replace(OLD_TREE.encode(),P.SERVER["tree"].encode()))
    # Verify protected launcher injects exact parser and base application imports
    # no cryptography. No execution of the parser or repeated domain tests.
    launcher=ast.parse(source[LAUNCHER])
    app=ast.parse(source[APP])
    imports=[n.module or "" for n in ast.walk(app) if isinstance(n,ast.ImportFrom)]
    imports += [a.name for n in ast.walk(app) if isinstance(n,ast.Import) for a in n.names]
    need(not any(s=="cryptography" or s.startswith("cryptography.") for s in imports))
    parser=[n for n in launcher.body if isinstance(n,ast.FunctionDef) and n.name=="inspect_admission_leaf"]
    need(len(parser)==1)
    body=ast.unparse(parser[0])
    need(all(s in body for s in ("x509.load_pem_x509_certificate","hashes.SHA256()","not_valid_before_utc.timestamp()","not_valid_after_utc.timestamp()")))
    calls=[n for n in ast.walk(launcher) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=="NetworkAdmission"]
    need(len(calls)==1 and any(k.arg=="inspect_leaf" and isinstance(k.value,ast.Name) and k.value.id=="inspect_admission_leaf" for k in calls[0].keywords))
    recipe=source[P.PACKAGE+"/prepare.sh"].decode()
    need(LAUNCHER in recipe and "src/montara_core" in recipe and 'cp -- "$scratch/source/$p" "$out/$p"' in recipe)
    need('montara-core[oidc]==0.1.0 --hash=sha256:' in recipe)
    need(LAUNCHER in V.BUNDLE_NAMES and V.SERVER==P.SERVER["commit"] and V.TREE==P.SERVER["tree"])
    print("H44_PR76_RELEASE_PIN=PASS EXACT_FOUR_PATHS LAUNCHER_PARSER_INJECTED BASE_APP_NO_CRYPTO RECIPES_LOCKS_CLIENT_WINDOWS_SUPERVISOR_UNCHANGED",flush=True)
    # Only new pin acceptance/refusal. Synthetic tar, no wheel produced.
    with tempfile.TemporaryDirectory() as temp:
        dest=Path(temp)/"ops";P.materialize_ops(dest,ops,donor,HERE)
        data=fixture_inputs(source,dest)
        candidate=json.loads(data["candidate.json"])
        manifest=json.loads(data["bundle/manifest.json"])
        need(V.verify(tar(data),P.hashbytes(data["candidate.json"]))==data)
        old_candidate={**candidate,"server_commit":OLD_CORE,"server_tree":OLD_TREE}
        stale={**data,"candidate.json":P.canonical(old_candidate)}
        reject(stale,P.hashbytes(stale["candidate.json"]))
        # An old bundle cannot be relabeled as the new candidate.
        old_manifest={**manifest,"core_commit":OLD_CORE,"core_tree":OLD_TREE}
        raw=P.canonical(old_manifest)
        stale={**data,"bundle/manifest.json":raw,
               "candidate.json":P.canonical({**candidate,"manifest_sha256":P.hashbytes(raw)})}
        reject(stale,P.hashbytes(stale["candidate.json"]))
    print("H44_PR76_CANDIDATE_PIN=PASS NEW_FIXTURE_ACCEPTED OLD_CANDIDATE_DENIED OLD_BUNDLE_RELABEL_DENIED",flush=True)
    print("H44_PR76_DELTA=PASS PR104_GATE_INHERITED BUILD=0 INSTALL=0 CONTABO=0 WAN=0 AV=0 CLIENT_REBUILD=0 PRIOR_RUNTIME_GATES_REPEATED=0",flush=True)

if __name__=="__main__":main()
