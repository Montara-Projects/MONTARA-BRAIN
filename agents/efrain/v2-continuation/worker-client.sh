#!/bin/bash
set -euo pipefail
test "$#" = 0
test "$(/usr/bin/id -un)" = sentinelx
exec /usr/bin/python3 -I -B /usr/local/libexec/montara-v2-ops-client.py worker
