#!/bin/bash
set -euo pipefail
test "$#" = 1
test "$(/usr/bin/id -un)" = sentinelx
case "$1" in status|start|stop|restart|backup) ;; *) exit 2 ;; esac
exec /usr/bin/python3 -I -B /usr/local/libexec/montara-v2-ops-client.py "$1"
