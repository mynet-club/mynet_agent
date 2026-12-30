# Executed by ash on the managed router. Arguments are supplied by the agent,
# never by the model. Only the two program files may be replaced.
set -eu
umask 077
export MYNET_HOME=/etc/mynet LC_ALL=C
bin=/usr/sbin
service=/etc/init.d/mynetd
lock=$bin/.mynet-upgrade-lock
action=$1
dir=$bin/.mynet-upgrade-$2
expected=$3
old_cli=$4
old_daemon=$5
new_cli=$6
new_daemon=$7
version=$8
worker_digest=$9

digest() { sha256sum "$1" | awk '{print $1}'; }

identity() {
    mode=$MYNET_HOME/conf/mode.json
    [ "$(jsonfilter -i "$mode" -e '@.mode')" = online ] || return 1
    node=$(jsonfilter -i "$mode" -e '@.active.node_id') || return 1
    case "$node" in ''|*[!0-9]*) return 1;; esac
    key=$MYNET_HOME/conf/online/$node/security/$node
    for file in "$key.private" "$key.public"; do
        [ -f "$file" ] && [ ! -L "$file" ] || return 1
    done
    # Metadata only. Do not open, copy or hash private key bytes.
    meta=$(ls -in "$key.private") || return 1
    [ "$(echo "$meta" | awk '{print $2,$3,$4,$6}')" = "-rw------- 1 0 128" ] || return 1
    storage=$(echo "$meta" | sha256sum | awk '{print $1}')
    [ "$(wc -c < "$key.public")" -eq 64 ] || return 1
    grep -Eq '^[0-9a-fA-F]{64}$' "$key.public" || return 1
    public=$(digest "$key.public")
    [ "${#public}" = 64 ] && [ "${#storage}" = 64 ] || return 1
    actual=$node:$public:$storage
    [ -z "$expected" ] || [ "$actual" = "$expected" ]
}

healthy() {
    "$service" running >/dev/null 2>&1 || return 1
    pid=$(pidof mynetd) || return 1
    [ "$(readlink "/proc/$pid/exe")" = "$bin/mynetd" ] || return 1
    pidof gnb >/dev/null || return 1
    status=$("$bin/mynet" node-status --json 2>/dev/null) || return 1
    [ "$(echo "$status" | jsonfilter -e '@.node_id')" = "$node" ] || return 1
    [ "$(echo "$status" | jsonfilter -e '@.state')" = RUNNING ] || return 1
    [ "$(echo "$status" | jsonfilter -e '@.config_mismatch')" != true ] || return 1
    [ "$(curl -fsS -m 3 http://127.0.0.1:8096/api/v1/status | jsonfilter -e '@.data.gateway.connected')" = true ]
}

pair() {
    [ "$(digest "$1/mynet")" = "$2" ] && [ "$(digest "$1/mynetd")" = "$3" ]
}

preflight() {
    [ -f /etc/openwrt_release ] && [ "$(uname -m)" = x86_64 ] || return 1
    # Refuse to modify files adopted by a package manager since preview.
    [ ! -e /usr/lib/mynet/active ] && [ ! -e /usr/lib/mynet/receipt.json ] || return 1
    if command -v opkg >/dev/null; then
        installed=$(opkg list-installed) || return 1
        [ -n "$installed" ] || return 1
        if printf '%s\n' "$installed" | grep -Eq '^(luci-app-mynet|mynet-agent|mynet) '; then return 1; fi
    fi
    [ -x "$service" ] && [ ! -e "$MYNET_HOME/state/upgrade_pending.json" ] || return 1
    [ -w "$bin" ] && [ "$(df -Pk "$bin" | awk 'END{print $4}')" -ge 98304 ] || return 1
    for cmd in setsid tar sha256sum jsonfilter curl sync; do command -v "$cmd" >/dev/null || return 1; done
    for file in "$bin/mynet" "$bin/mynetd"; do
        [ -f "$file" ] && [ -x "$file" ] && [ ! -L "$file" ] || return 1
    done
    identity && healthy
}

report() {
    identity || exit 1
    ready=0
    pending=0
    backup=0
    if healthy; then ready=1; fi
    if [ -d "$lock" ]; then pending=1; fi
    if [ -d "$dir/old" ] && pair "$dir/old" "$old_cli" "$old_daemon"; then backup=1; fi
    result=none
    if [ -f "$dir/result" ]; then result=$(cat "$dir/result"); fi
    current=$("$bin/mynet" version | head -n1)
    printf '%s %s %s %s %s %s %s %s %s %s\n' "$node" "$public" "$storage" "$current" \
        "$(digest "$bin/mynet")" "$(digest "$bin/mynetd")" "$ready" "$pending" "$backup" "$result"
}

verify() {
    tries=0
    while [ "$tries" -lt 30 ]; do
        identity || return 1
        if healthy && pair "$bin" "$1" "$2"; then
            if [ "$1" != "$new_cli" ] || [ "$("$bin/mynet" version | head -n1)" = "$version" ]; then
                return 0
            fi
        fi
        tries=$((tries + 1))
        sleep 2
    done
    return 1
}

restore() {
    pair "$dir/old" "$old_cli" "$old_daemon" || return 1
    for name in mynet mynetd; do
        cp -p "$dir/old/$name" "$dir/$name.restore" || return 1
        mv -f "$dir/$name.restore" "$bin/$name" || return 1
    done
    sync
    "$service" restart || return 1
    verify "$old_cli" "$old_daemon"
}

finish() {
    trap - EXIT HUP TERM INT
    if [ "$changed" = 1 ]; then
        if restore; then echo restored > "$dir/result"; else echo recovery_failed > "$dir/result"; fi
    fi
    rmdir "$lock"
}

case "$action" in
    preview) preflight && report; exit $?;;
    inspect) report; exit $?;;
    apply|rollback) ;;
    *) exit 1;;
esac

# Parent writes the staged files before starting a detached worker. Failure
# during upload cannot change a running executable.
if [ "${10:-}" != worker ]; then
    preflight || exit 1
    mkdir "$lock"
    trap 'rmdir "$lock"' EXIT
    if [ "$action" = apply ]; then
        pair "$bin" "$old_cli" "$old_daemon" || exit 1
        mkdir "$dir"
        mkdir "$dir/new" "$dir/old"
        tar -xzf - -C "$dir/new"
        chmod 755 "$dir/new/mynet" "$dir/new/mynetd"
        pair "$dir/new" "$new_cli" "$new_daemon" || exit 1
        [ "$("$dir/new/mynet" version | head -n1)" = "$version" ] || exit 1
        for name in mynet mynetd; do cp -p "$bin/$name" "$dir/old/$name"; done
        pair "$dir/old" "$old_cli" "$old_daemon" || exit 1
        sync
    else
        pair "$bin" "$new_cli" "$new_daemon" && pair "$dir/old" "$old_cli" "$old_daemon" || exit 1
    fi
    [ "$(digest "$dir/new/worker.sh")" = "$worker_digest" ] || exit 1
    echo pending > "$dir/result"
    trap - EXIT
    # BusyBox often omits nohup. Ignore HUP before detaching from SSH.
    (trap '' HUP; exec setsid sh "$dir/new/worker.sh" "$@" worker) </dev/null >"$dir/worker.log" 2>&1 &
    echo queued
    exit 0
fi

changed=0
trap finish EXIT
trap 'exit 1' HUP TERM INT
preflight || exit 1
pair "$dir/old" "$old_cli" "$old_daemon" || exit 1
if [ "$action" = rollback ]; then
    pair "$bin" "$new_cli" "$new_daemon" || exit 1
    changed=1
    exit 0
fi
pair "$bin" "$old_cli" "$old_daemon" && pair "$dir/new" "$new_cli" "$new_daemon" || exit 1
changed=1
mv -f "$dir/new/mynet" "$bin/mynet"
mv -f "$dir/new/mynetd" "$bin/mynetd"
sync
"$service" restart
verify "$new_cli" "$new_daemon" || exit 1
changed=0
echo verified > "$dir/result"
