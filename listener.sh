cat << 'EOF' > bin/listener.sh
#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT_DIR/config/honeypot.conf"

MAX_CHILDREN="${MAX_CHILDREN:-50}"

# socat supplies SOCAT_PEERADDR and SOCAT_PEERPORT to each EXEC child.
exec socat "TCP-LISTEN:${LISTEN_PORT},fork,reuseaddr,max-children=${MAX_CHILDREN}" "EXEC:${ROOT_DIR}/bin/session_handler.sh,stderr"
EOF
chmod +x bin/listener.sh
