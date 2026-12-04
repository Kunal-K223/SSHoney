#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT_DIR/config/honeypot.conf"

LOG_FILE_VALUE=$LOG_FILE
PID_FILE_VALUE=$PID_FILE
if [[ $LOG_FILE_VALUE != /* ]]; then
    LOG_FILE_VALUE="$ROOT_DIR/$LOG_FILE_VALUE"
fi
if [[ $PID_FILE_VALUE != /* ]]; then
    PID_FILE_VALUE="$ROOT_DIR/$PID_FILE_VALUE"
fi

restore_terminal() {
    tput cnorm 2>/dev/null || true
    tput sgr0 2>/dev/null || true
}
trap restore_terminal EXIT INT TERM

color_green=$(tput setaf 2 2>/dev/null || true)
color_red=$(tput setaf 1 2>/dev/null || true)
color_cyan=$(tput setaf 6 2>/dev/null || true)
color_reset=$(tput sgr0 2>/dev/null || true)
tput civis 2>/dev/null || true

while :; do
    if [[ -r $PID_FILE_VALUE ]] && kill -0 "$(cat "$PID_FILE_VALUE")" 2>/dev/null; then
        status="${color_green}RUNNING${color_reset}"
    else
        status="${color_red}STOPPED${color_reset}"
    fi

    tput clear
    tput cup 0 0
    printf '%s\n' "${color_cyan}=== SSH Honeypot Threat Profiler ===${color_reset}"
    printf 'Status: %b    Listen port: %s\n' "$status" "$LISTEN_PORT"
    if [[ -r $LOG_FILE_VALUE ]]; then
        sessions=$(awk -F'|' '$3 ~ /CONNECT/ { count++ } END { print count+0 }' "$LOG_FILE_VALUE")
    else
        sessions=0
    fi
    printf 'Trapped sessions: %s\n\n' "$sessions"

    printf '%sTop attacking IPs and threat scores:%s\n' "$color_cyan" "$color_reset"
    if [[ -r $LOG_FILE_VALUE ]]; then
        awk -F'|' '
            $3 ~ /CONNECT/ { score[$2] += 5 }
            $3 ~ /AUTH_FAIL/ { score[$2] += 10 }
            $3 ~ /RECON_CMD/ { score[$2] += 15 }
            $3 ~ /MALWARE_DROP/ { score[$2] += 50 }
            END { for (ip in score) printf "%d %s\n", score[ip], ip }
        ' "$LOG_FILE_VALUE" | sort -rn | head -5
    fi

    printf '\n%sTop attempted usernames:%s\n' "$color_cyan" "$color_reset"
    if [[ -r $LOG_FILE_VALUE ]]; then
        awk -F'|' '$3 ~ /AUTH_FAIL/ {
            n = split($4, fields, ";")
            for (i = 1; i <= n; i++) {
                if (fields[i] ~ /^username=/) {
                    sub(/^username=/, "", fields[i])
                    count[fields[i]]++
                }
            }
        } END { for (name in count) printf "%d %s\n", count[name], name }' "$LOG_FILE_VALUE" |
            sort -rn | head -5
    fi
    if [[ -r $LOG_FILE_VALUE ]]; then
        password_attempts=$(awk -F'|' '$3 ~ /AUTH_FAIL/ { count++ } END { print count+0 }' "$LOG_FILE_VALUE")
    else
        password_attempts=0
    fi
    printf 'Password attempts (plaintext not retained): [REDACTED] %s\n' "$password_attempts"

    printf '\n%sMost frequent decoy-shell commands:%s\n' "$color_cyan" "$color_reset"
    if [[ -r $LOG_FILE_VALUE ]]; then
        awk -F'|' '$3 ~ /COMMAND/ && $4 != "" { count[$4]++ }
            END { for (cmd in count) printf "%d %s\n", count[cmd], cmd }' "$LOG_FILE_VALUE" |
            sort -rn | head -5
    fi

    printf '\n%sCurrently banned IPs:%s\n' "$color_cyan" "$color_reset"
    if command -v nft >/dev/null 2>&1; then
        nft list set inet honeypot blacklist 2>/dev/null |
            awk '/elements = \{/ {
                inside = 1
                sub(/^.*elements = \{/, "")
            }
            inside {
                closes = ($0 ~ /\}/)
                gsub(/[{},]/, " ")
                for (i = 1; i <= NF; i++) {
                    if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) print $i
                }
                if (closes) inside = 0
            }'
    fi

    printf '\nRefresh: 2 seconds | Ctrl-C to exit\n'
    sleep 2
done
