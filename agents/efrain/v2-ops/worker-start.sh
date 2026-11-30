#!/bin/bash
# Preserve existing SentinelX command; only the root helper acquires the lock.
set -euo pipefail
test "$#" = 0
test "$(/usr/bin/id -un)" = sentinelx
exec /usr/bin/sudo -n -- /usr/local/sbin/montara-v2-ops-root worker
