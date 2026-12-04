#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source "$ROOT_DIR/config/honeypot.conf"

FIFO_PATH_VALUE=$FIFO_PATH
if [[ $FIFO_PATH_VALUE != /* ]]; then
    FIFO_PATH_VALUE="$ROOT_DIR/$FIFO_PATH_VALUE"
fi

peer_ip=${SOCAT_PEERADDR:-unknown}

clean_field() {
    local input=$1
    input=${input//[|;]/ }
    input=${input//[[:cntrl:]]/ }
    printf '%s' "$input"
}

emit_event() {
    local event_type=$1
    local payload=$2
    local timestamp

    [[ -p $FIFO_PATH_VALUE ]] || return 0
    timestamp=$(date '+%Y-%m-%dT%H:%M:%S%z')
    printf '%s|%s|%s|%s\n' "$timestamp" "$(clean_field "$peer_ip")" \
        "$event_type" "$(clean_field "$payload")" > "$FIFO_PATH_VALUE"
}

show_prompt() {
    sleep "$TARPIT_DELAY"
    printf 'root@prod-db-01:~# '
}

sleep "$TARPIT_DELAY"
printf 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n'
emit_event CONNECT "peer_port=${SOCAT_PEERPORT:-unknown}"

sleep "$TARPIT_DELAY"
printf 'login: '
if ! IFS= read -r -t 60 username; then
    exit 0
fi

sleep "$TARPIT_DELAY"
printf 'Password: '
if ! IFS= read -r -t 60 password; then
    exit 0
fi
unset password

username=$(clean_field "$username")
emit_event AUTH_FAIL "username=${username};password=[REDACTED]"
sleep "$TARPIT_DELAY"
printf '\r\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n'

show_prompt
while IFS= read -r -t 300 cmd; do
    if ((${#cmd} > 256)); then
        cmd=${cmd:0:256}
    fi
    cmd=$(clean_field "$cmd")
    emit_event COMMAND "$cmd"

    case "$cmd" in
        whoami)
            emit_event RECON_CMD "$cmd"
            printf 'root\r\n'
            ;;
        id)
            emit_event RECON_CMD "$cmd"
            printf 'uid=0(root) gid=0(root) groups=0(root)\r\n'
            ;;
        'uname -a')
            emit_event RECON_CMD "$cmd"
            printf 'Linux prod-db-01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\r\n'
            ;;
        pwd)
            emit_event RECON_CMD "$cmd"
            printf '/root\r\n'
            ;;
        ls)
            emit_event RECON_CMD "$cmd"
            printf 'backup  config  deploy.sh  logs  .ssh\r\n'
            ;;
        'cat /etc/passwd')
            emit_event RECON_CMD "$cmd"
            printf 'root:x:0:0:root:/root:/bin/bash\r\n'
            printf 'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\r\n'
            printf 'mysql:x:112:119:MySQL Server,,,:/nonexistent:/bin/false\r\n'
            ;;
        'ps aux')
            emit_event RECON_CMD "$cmd"
            printf 'USER       PID %%CPU %%MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\r\n'
            printf 'root         1  0.0  0.1 168000 12000 ?        Ss   10:02   0:01 /sbin/init\r\n'
            printf 'mysql      642  0.2  4.1 980000 84000 ?        Ssl  10:03   0:14 mysqld\r\n'
            ;;
        w)
            emit_event RECON_CMD "$cmd"
            printf ' 10:04:12 up 18 days,  3:21,  1 user,  load average: 0.12, 0.18, 0.21\r\n'
            printf 'USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\r\n'
            printf 'root     pts/0    192.0.2.45       10:04    0.00s  0.01s  0.00s w\r\n'
            ;;
        exit|logout)
            printf 'logout\r\n'
            exit 0
            ;;
        *wget*|*curl*)
            emit_event MALWARE_DROP "$cmd"
            printf 'Connecting... failed: Connection timed out.\r\n'
            ;;
        *chmod*|*nc*|*rm*|*sudo*)
            emit_event RECON_CMD "$cmd"
            printf 'bash: operation not permitted\r\n'
            ;;
        '')
            ;;
        *)
            printf 'bash: %s: command not found\r\n' "$cmd"
            ;;
    esac
    show_prompt
done
printf '\r\n'
