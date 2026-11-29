#!/bin/bash
# Acquire public sources and managed Python only in authorized nonroot preparation.
set -Eeuo pipefail
umask 077
export LC_ALL=C.UTF-8 GIT_TERMINAL_PROMPT=0 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null PIP_CONFIG_FILE=/dev/null PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 UV_NO_CONFIG=1
unset PYTHONPATH PYTHONHOME PIP_EXTRA_INDEX_URL PIP_TRUSTED_HOST GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT
test "$(id -u)" != 0
test "$#" = 2
INPUT=$(realpath "$1")
OUT=$(realpath -m "$2")
test ! -e "$OUT"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cd "$T"
clone() {
    git init -q "$1"
    git -C "$1" -c credential.helper= fetch --quiet --depth=1 "$2" "$3"
    git -C "$1" checkout --quiet --detach FETCH_HEAD
    test "$(git -C "$1" rev-parse HEAD)" = "$3"
    test -z "$(git -C "$1" status --porcelain)"
}
echo PHASE=public_inputs
clone core-src https://github.com/Montara-Projects/Montara-Core.git a2cb21c9a9b4474c630c4b53a6f5d4783f87e877
test "$(git -C core-src rev-parse HEAD^{tree})" = e9a749d28dbd16345ad86b8422d86b151627f1bd
clone renderer-src https://github.com/Montara-Projects/Montara.git 1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d
clone engine-src https://github.com/amehcgracia-byte/zucker_videos.git 9af275b18535005e36bd289a68ceb4a1d2f6c506
python3 - "$INPUT" <<'PY'
import json,sys,hashlib
from pathlib import Path
inp=Path(sys.argv[1]); m=Path("core-src/release/manifests")
for folder,lock,key in [("efrain-release-wheels","h2.7-python-lock.json","wheel_files"),("efrain-release-debs","h2.6-ffmpeg-lock.json","debs")]:
    expected={x["filename"]:x for x in json.loads((m/lock).read_text())[key]}
    actual={p.name:p for p in (inp/folder).iterdir()}
    assert set(expected)==set(actual)
    for n,p in actual.items():
        assert p.is_file() and not p.is_symlink() and p.stat().st_size==expected[n]["size"]
        with p.open("rb") as f: assert hashlib.file_digest(f,"sha256").hexdigest()==expected[n]["sha256"]
print("CACHE_EXACT_22_WHEELS_148_DEBS=PASS")
PY
echo PHASE=managed_python
python3 -m venv boot
mkdir uv-wheels
boot/bin/python -m pip download -q --only-binary=:all: --no-deps -d uv-wheels uv==0.9.18
echo '3332188fd8d96a68e5001409a52156dced910bf1bc41ec3066534cffcd46eb68  uv-wheels/uv-0.9.18-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl' | sha256sum -c --status
boot/bin/python -m pip install -q --no-index --no-deps uv-wheels/*.whl
export UV_CACHE_DIR="$T/uv-cache" UV_PYTHON_INSTALL_DIR="$T/python" UV_PYTHON_BIN_DIR="$T/bin"
boot/bin/uv python install 3.12.12
PY=$(boot/bin/uv python find --managed-python 3.12.12)
test "$("$PY" -I -B -c 'import sys; print(sys.version.split()[0])')" = 3.12.12
# Build closure already checked by hash above. No downloads after this point.
export PIP_NO_INDEX=1 UV_OFFLINE=1
echo PHASE=offline_double_build
"$PY" -m venv build
python3 - <<'PY'
import json
from pathlib import Path
d=json.loads(Path("core-src/release/manifests/h2.7-python-lock.json").read_text())
Path("build.lock").write_text(d["build_lock"])
PY
build/bin/python -m pip install -q --no-index --find-links "$INPUT/efrain-release-wheels" --require-hashes -r build.lock
for i in a b; do
  mkdir "src-$i" "wheel-$i"
  git -C core-src archive HEAD | tar -x -C "src-$i"
  SOURCE_DATE_EPOCH="$(git -C core-src show -s --format=%ct HEAD)" PYTHONHASHSEED=0 build/bin/python -m pip wheel -q --no-build-isolation --no-index --no-deps -w "wheel-$i" "./src-$i"
done
cmp wheel-a/*.whl wheel-b/*.whl
# Archive only relocatable managed distribution and clean Git checkouts.
# Do not archive venv, caches, user configs, credentials, or test state.
umask 007
mkdir "$OUT"
cat wheel-a/*.whl > "$OUT/montara_core-0.1.0-py3-none-any.whl"
tar -C "$T" -cf "$OUT/sources.tar" core-src renderer-src engine-src
tar -C "$T" -cf "$OUT/python.tar" python
python3 - "$OUT" <<'PY'
import hashlib,json,sys,zipfile
from pathlib import Path
p=Path(sys.argv[1]); w=next(p.glob("*.whl"))
with zipfile.ZipFile(w) as z:
    files={n:hashlib.sha256(z.read(n)).hexdigest() for n in sorted(z.namelist()) if not n.endswith("/")}
for e in ("html","css","js"): assert "montara_core/api/pilot."+e in files
def info(f):
    with f.open("rb") as s: return {"sha256":hashlib.file_digest(s,"sha256").hexdigest(),"size":f.stat().st_size}
m={"format":1,"core":"a2cb21c9a9b4474c630c4b53a6f5d4783f87e877","tree":"e9a749d28dbd16345ad86b8422d86b151627f1bd","python":"3.12.12","schema":5,"renderer":"1fb15f87eb8df9e1ac08123fb7a8e79ffad1c24d","engine":"9af275b18535005e36bd289a68ceb4a1d2f6c506","double_build_equal":True,"artifacts":{f.name:info(f) for f in p.iterdir()},"wheel_files":files,"python_provenance":"uv pinned wheel, managed distribution acquired by version; archive pinned for subsequent offline install"}
(p/"manifest.json").write_text(json.dumps(m,sort_keys=True,indent=2)+"\n")
print("DOUBLE_BUILD=PASS",m["artifacts"][w.name]["sha256"],"files",len(files))
print("PREPARED_INPUTS=PASS")
PY
# Output created directly with shared test-queue umask; no chmod after publication.
