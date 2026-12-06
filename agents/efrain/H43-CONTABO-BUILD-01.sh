#!/bin/bash
# Authorized #10 nonroot job only. No host configuration or listeners.
set -Eeuo pipefail
umask 077
test "$(id -u)" != 0
test "$#" = 5
test "$1" = FER_JM_H43_BUILD_APPROVED
src=$(realpath -e "$2"); wh=$(realpath -e "$3"); pt=$(realpath -e "$4"); out=$(realpath -m "$5")
test ! -e "$out" && test ! -L "$out"
pin=5895e883e21d3cb3e59f154c832cb8e6016428a1
tree=94c8678e72a21401975fdcf080f8e67a0df61945
test "$(git -C "$src" rev-parse "$pin^{tree}")" = "$tree"
test "$(git -C "$src" rev-parse "$pin:release/wan-h4.3/core-package/prepare.sh")" = 3b9131fec778ce8c5bf7b922bc4c082de1cdd9a8
test "$(git -C "$src" rev-parse "$pin:release/wan-h4.3/core-package/install.sh")" = bf5584cfb23ca243e58c1733f7238c5757190fec
test "$(wc -c <"$pt")" = 102451200
printf '%s  %s\n' 0fc397877213e4016a1505d6b9069cb36fc2d83074eb3f96996b291bafd351d9 "$pt" | sha256sum -c --status
mkdir -m 0700 "$out"
mkdir -m 0700 "$out/runtime"
python3 -I -B - "$pt" "$out/runtime" <<'PY'
import tarfile,sys
from pathlib import PurePosixPath
with tarfile.open(sys.argv[1],"r:") as t:
    for m in t:
        p=PurePosixPath(m.name)
        assert p.parts and p.parts[0]=="python" and not p.is_absolute() and ".." not in p.parts
        assert m.isfile() or m.isdir() or m.issym() or m.islnk()
        t.extract(m,sys.argv[2],filter="data")
PY
shopt -s nullglob
pys=("$out"/runtime/python/*/bin/python3.12);test "${#pys[@]}" = 1
py="${pys[0]}"
git -C "$src" show "$pin:release/wan-h4.3/core-package/prepare.sh" >"$out/prepare.sh"
git -C "$src" show "$pin:release/wan-h4.3/core-package/install.sh" >"$out/install.sh"
export SOURCE_DATE_EPOCH=1796579379 PYTHONHASHSEED=0 TZ=UTC
bash "$out/prepare.sh" "$src" "$pin" "$tree" "$py" "$wh" "$out/bundle"
printf '%s  %s\n' 25ce2b486a9632622324ff0bf1e69c51d9d3b191bd972546bbe922aa46691a0f "$out/bundle/manifest.json" | sha256sum -c --status
printf '%s  %s\n' 4bf80e34cb3a97283dd86ddd121e3ad6189a6e779f3de5f8c12f3834c15ee79b "$out/bundle/wheels/montara_core-0.1.0-py3-none-any.whl" | sha256sum -c --status
test "$(wc -c <"$out/bundle/wheels/montara_core-0.1.0-py3-none-any.whl")" = 130142
# Only the seventeen regular files; no paths outside bundle/install, no secrets.
(cd "$out"; find bundle -type f -print0 | sort -z >members; printf 'install.sh\0' >>members; tar --no-recursion --null -T members -cf h43-protected-input-01.tar)
echo H43_DESTINATION_BUILD_EXACT=PASS
echo H43_PRIVATE_TRANSFER_PENDING=YES
