#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT_DIR/config/honeypot.conf"

FIFO_PATH_VALUE=$FIFO_PATH
LOG_FILE_VALUE=$LOG_FILE
if [[ $FIFO_PATH_VALUE != /* ]]; then
    FIFO_PATH_VALUE="$ROOT_DIR/$FIFO_PATH_VALUE"
fi
if [[ $LOG_FILE_VALUE != /* ]]; then
    LOG_FILE_VALUE="$ROOT_DIR/$LOG_FILE_VALUE"
fi

declare -A scores=()
declare -A banned=()

is_whitelisted() {
    local address=$1
    local allowed
    for allowed in "${WHITELIST_IPS[@]}"; do
        [[ $address == "$allowed" ]] && return 0
    done
    return 1
}

is_ipv4_address() {
    local address=$1
    local octet
    local -a parts

    [[ $address =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
    IFS='.' read -r -a parts <<< "$address"
    ((${#parts[@]} == 4)) || return 1
    for octet in "${parts[@]}"; do
        ((${#octet} <= 3)) || return 1
        ((10#$octet <= 255)) || return 1
    done
}

mkdir -p -- "$(dirname -- "$LOG_FILE_VALUE")"
exec 3<> "$FIFO_PATH_VALUE"

while IFS='|' read -r timestamp ip event_type payload <&3; do
    printf '%s|%s|%s|%s\n' "$timestamp" "$ip" "$event_type" "$payload" >> "$LOG_FILE_VALUE"

    case "$event_type" in
        CONNECT)     points=5 ;;
        AUTH_FAIL)   points=10 ;;
        RECON_CMD)   points=15 ;;
        MALWARE_DROP) points=50 ;;
        *)           points=0 ;;
    esac
    ((points == 0)) && continue

    scores["$ip"]=$((${scores["$ip"]:-0} + points))
    if ((${scores["$ip"]} >= BAN_THRESHOLD)) && [[ -z ${banned["$ip"]:-} ]] &&
        ! is_whitelisted "$ip" && is_ipv4_address "$ip"; then
        if nft add element inet honeypot blacklist "{ $ip timeout $BAN_TIMEOUT }"; then
            banned["$ip"]=1
            printf '%s|%s|%s|threshold=%s score=%s\n' \
                "$timestamp" "$ip" BANNED "$BAN_THRESHOLD" "${scores["$ip"]}" >> "$LOG_FILE_VALUE"
        else
            printf '%s|%s|%s|nft add element failed\n' \
                "$timestamp" "$ip" BAN_ERROR >> "$LOG_FILE_VALUE"
        fi
    fi
done
