#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT_DIR/config/honeypot.conf"

# socat supplies SOCAT_PEERADDR and SOCAT_PEERPORT to each EXEC child.
exec socat "TCP-LISTEN:${LISTEN_PORT},fork,reuseaddr" "EXEC:${ROOT_DIR}/bin/session_handler.sh,stderr"
