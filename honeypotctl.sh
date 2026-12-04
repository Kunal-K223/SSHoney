#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$ROOT_DIR/config/honeypot.conf"
umask 077

FIFO_PATH_VALUE=$FIFO_PATH
LOG_FILE_VALUE=$LOG_FILE
CONTROLLER_LOG_FILE_VALUE=$CONTROLLER_LOG_FILE
PID_FILE_VALUE=$PID_FILE
if [[ $FIFO_PATH_VALUE != /* ]]; then
    FIFO_PATH_VALUE="$ROOT_DIR/$FIFO_PATH_VALUE"
fi
if [[ $LOG_FILE_VALUE != /* ]]; then
    LOG_FILE_VALUE="$ROOT_DIR/$LOG_FILE_VALUE"
fi
if [[ $CONTROLLER_LOG_FILE_VALUE != /* ]]; then
    CONTROLLER_LOG_FILE_VALUE="$ROOT_DIR/$CONTROLLER_LOG_FILE_VALUE"
fi
if [[ $PID_FILE_VALUE != /* ]]; then
    PID_FILE_VALUE="$ROOT_DIR/$PID_FILE_VALUE"
fi

require_root() {
    if ((EUID != 0)); then
        printf 'This operation requires root privileges.\n' >&2
        exit 1
    fi
}

require_tools() {
    local tool
    for tool in socat nft awk tput pkill; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            printf 'Required tool not found: %s\n' "$tool" >&2
            exit 1
        fi
    done
}

create_firewall_table() {
    nft -f - <<NFT_RULES
add table inet honeypot
add set inet honeypot blacklist { type ipv4_addr; flags timeout; timeout $BAN_TIMEOUT; }
add chain inet honeypot input { type filter hook input priority -10; policy accept; }
add rule inet honeypot input tcp dport $LISTEN_PORT ip saddr @blacklist drop
NFT_RULES
}

remove_firewall_table() {
    if nft list table inet honeypot >/dev/null 2>&1; then
        nft delete table inet honeypot
    fi
}

run_supervisor() {
    local analyzer_pid
    local listener_pid

    cleanup() {
        trap - EXIT INT TERM
        [[ -n ${listener_pid:-} ]] && pkill -P "$listener_pid" 2>/dev/null || true
        [[ -n ${listener_pid:-} ]] && kill "$listener_pid" 2>/dev/null || true
        [[ -n ${analyzer_pid:-} ]] && kill "$analyzer_pid" 2>/dev/null || true
        [[ -n ${listener_pid:-} ]] && wait "$listener_pid" 2>/dev/null || true
        [[ -n ${analyzer_pid:-} ]] && wait "$analyzer_pid" 2>/dev/null || true
        [[ -p $FIFO_PATH_VALUE ]] && rm -f -- "$FIFO_PATH_VALUE"
        remove_firewall_table || printf 'Could not remove honeypot nftables table.\n' >&2
        if [[ -r $PID_FILE_VALUE ]] && [[ $(<"$PID_FILE_VALUE") == "$$" ]]; then
            rm -f -- "$PID_FILE_VALUE"
        fi
    }

    trap cleanup EXIT
    trap 'exit 0' INT TERM

    "$ROOT_DIR/bin/analyzer.sh" &
    analyzer_pid=$!
    "$ROOT_DIR/bin/listener.sh" &
    listener_pid=$!
    wait "$listener_pid"
}

start_service() {
    local old_pid

    require_root
    require_tools
    mkdir -p -- "$(dirname -- "$LOG_FILE_VALUE")" \
        "$(dirname -- "$CONTROLLER_LOG_FILE_VALUE")" "$(dirname -- "$PID_FILE_VALUE")"

    if [[ -r $PID_FILE_VALUE ]]; then
        old_pid=$(<"$PID_FILE_VALUE")
        if [[ $old_pid =~ ^[0-9]+$ ]] && kill -0 "$old_pid" 2>/dev/null; then
            printf 'Honeypot is already running (PID %s).\n' "$old_pid"
            return 0
        fi
        rm -f -- "$PID_FILE_VALUE"
    fi

    if [[ -e $FIFO_PATH_VALUE ]]; then
        if [[ ! -p $FIFO_PATH_VALUE ]]; then
            printf 'FIFO path exists and is not a named pipe: %s\n' "$FIFO_PATH_VALUE" >&2
            return 1
        fi
        printf 'FIFO already exists; refusing to reuse it: %s\n' "$FIFO_PATH_VALUE" >&2
        return 1
    fi

    if nft list table inet honeypot >/dev/null 2>&1; then
        printf 'nftables table inet honeypot already exists; refusing to modify it.\n' >&2
        return 1
    fi

    mkfifo -- "$FIFO_PATH_VALUE"
    if ! create_firewall_table; then
        rm -f -- "$FIFO_PATH_VALUE"
        printf 'Could not initialize the dedicated nftables table.\n' >&2
        return 1
    fi

    "$ROOT_DIR/honeypotctl.sh" __supervise </dev/null >> "$CONTROLLER_LOG_FILE_VALUE" 2>&1 &
    supervisor_pid=$!
    disown "$supervisor_pid" 2>/dev/null || true
    printf '%s\n' "$supervisor_pid" > "$PID_FILE_VALUE"
    sleep 1
    if ! kill -0 "$supervisor_pid" 2>/dev/null; then
        rm -f -- "$PID_FILE_VALUE"
        rm -f -- "$FIFO_PATH_VALUE"
        remove_firewall_table || true
        printf 'Honeypot supervisor failed to start.\n' >&2
        return 1
    fi
    printf 'Honeypot started (PID %s), listening on TCP port %s.\n' "$supervisor_pid" "$LISTEN_PORT"
}

stop_service() {
    local pid
    require_root
    if [[ ! -r $PID_FILE_VALUE ]]; then
        printf 'Honeypot is not running.\n'
        return 0
    fi
    pid=$(<"$PID_FILE_VALUE")
    if [[ ! $pid =~ ^[0-9]+$ ]]; then
        printf 'Invalid PID file: %s\n' "$PID_FILE_VALUE" >&2
        return 1
    fi
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid"
        for ((attempt = 0; attempt < 10; attempt++)); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 1
        done
        if kill -0 "$pid" 2>/dev/null; then
            printf 'Supervisor did not stop cleanly; not force-killing it.\n' >&2
            return 1
        fi
    fi
    printf 'Stop signal sent to honeypot supervisor.\n'
}

show_status() {
    local pid
    if [[ -r $PID_FILE_VALUE ]]; then
        pid=$(<"$PID_FILE_VALUE")
        if [[ $pid =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
            printf 'Honeypot is running (PID %s), TCP port %s.\n' "$pid" "$LISTEN_PORT"
            return 0
        fi
    fi
    printf 'Honeypot is stopped.\n'
}

case "${1:-}" in
    start)
        start_service
        ;;
    stop)
        stop_service
        ;;
    status)
        show_status
        ;;
    dashboard)
        require_root
        require_tools
        exec "$ROOT_DIR/bin/dashboard.sh"
        ;;
    __supervise)
        run_supervisor
        ;;
    *)
        printf 'Usage: %s {start|stop|status|dashboard}\n' "$0" >&2
        exit 2
        ;;
esac
