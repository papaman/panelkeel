# Read by webdisk.sh, calendars.sh and team.sh: starts the panel with its web server on 127.0.0.1, and holds what they share.
# shellcheck shell=bash
# Needs $users, the accounts to be made, and $bin. Call panel_start, and panel_stop at the end.
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
(exec 3<>/dev/tcp/127.0.0.1/80) 2>/dev/null || { echo "Apache is not running" >&2; exit 1; }
for u in $users; do ! getent passwd "$u" >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
pids=()
# shellcheck source=tests/gate.sh
. "$(dirname "${BASH_SOURCE[0]}")/gate.sh"
panel_stop() {
    for u in $users; do "$bin/whmapi1" removeacct username="$u" >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || { kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; }
    # If the panel could not remove an account: a PHP pool of a missing user would stop PHP for the whole machine.
    for u in $users; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-"$u".conf /etc/apache2/panelkeel-sites/"$u".conf /var/lib/panelkeel/ssl/accounts/"$u"
        ! getent passwd "$u" >/dev/null || userdel -r "$u" 2>/dev/null || true
    done
    stop_gate
}
panel_start() {
    local nobody; nobody=$(id -u nobody)
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
    chown nobody "$dir/key.pem"
    # Outside the build folder, which other users may not be able to open.
    install -m 755 "$bin"/{panelkeel-broker,panelkeel-function,panelkeel-files,panelkeel-web,whmapi1,uapi} "$dir/"
    bin=$dir
    export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json
    export PANELKEEL_WEB_UID=$nobody PANELKEEL_SHARED_IP=127.0.0.1
    "$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
    for _ in $(seq 50); do [ -S "$PANELKEEL_USER_SOCKET" ] && break; sleep 0.1; done
    env PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
        PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20834 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20874 \
        PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20824 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20864 \
        PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20854 PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20964 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20954 \
        PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20784 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20774 \
        PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20804 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20794 \
        setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & pids+=($!)
    for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/20794) 2>/dev/null && break; sleep 0.1; done
}
disk=https://127.0.0.1:20784 plain=http://127.0.0.1:20774 calendars=https://127.0.0.1:20804 customer=https://127.0.0.1:20834
# For the scripts that read this one.
export disk plain calendars customer
failed=0
ok() { echo "ok   $1"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:600}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3] in [$2]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
# Prints the data or the error of an answer.
answer() { python3 -c 'import json,sys
a=json.load(sys.stdin); a=a.get("result", a); m=a.get("metadata") or {}
good=m["result"] if "result" in m else a["status"]
print(json.dumps(a["data"], ensure_ascii=False) if good and "data" in a else m.get("reason") or (a.get("errors") or [""])[0]); sys.exit(1-good)'; }
whm() { "$bin/whmapi1" --output=json "$@" | answer; }
# uapi ACCOUNT MODULE/FUNCTION key=value...
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --output=json --user="$u" "${f%/*}" "${f#*/}" "$@" | answer; }
as() { local u=$1; shift; HOME=/home/$u setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }
# The same as a program of the account, which has no password.
from() { local u=$1 f=$2; shift 2; as "$u" "$bin/uapi" --output=json "${f%/*}" "${f#*/}" "$@" | answer; }
# req LOGIN METHOD ADDRESS [curl options]: prints the status, and leaves the body in $dir/body and the headers in $dir/head.
req() { local l=$1 m=$2 a=$3; shift 3; : >"$dir/body"; curl -sk -m 20 --path-as-is -o "$dir/body" -D "$dir/head" -w '%{http_code}' -u "$l" -X "$m" "$@" "$a" || true; }
# code NAME STATUS LOGIN METHOD ADDRESS [curl options]
code() { local n=$1 want=$2; shift 2; is "$n" "$(req "$@")" "$want"; }
body() { cat "$dir/body"; }
