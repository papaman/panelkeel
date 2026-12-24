#!/bin/bash
# Creates, suspends and removes a REAL system user over HTTPS.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/end-to-end.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
user=e2eacct
! getent passwd $user >/dev/null || { echo "user $user already exists" >&2; exit 1; }
dir=$(mktemp -d); chmod 755 "$dir"
pids=()
finish() {
    [ ${#pids[@]} = 0 ] || kill "${pids[@]}" 2>/dev/null || true
    getent passwd $user >/dev/null && userdel -r $user 2>/dev/null || true
    rm -rf "$dir"
}
trap finish EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
nobody=$(id -u nobody); chown nobody "$dir/key.pem"
install -m 755 "$bin/panelkeel-web" "$bin/whmapi1" "$dir/"
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_WEB_UID=$nobody PANELKEEL_SHARED_IP=192.0.2.10
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
env PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20870 PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20860 PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20830 PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20820 \
    PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20960 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20950 PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20850 \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20780 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20770 PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20800 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20790 \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & pids+=($!)
for _ in $(seq 50); do [ -S "$PANELKEEL_SOCKET" ] && (exec 3<>/dev/tcp/127.0.0.1/20870) 2>/dev/null && break; sleep 0.1; done

pass() { echo "ok   $1"; }
fail() { echo "FAIL $1"; cat "$dir/broker.log" "$dir/web.log"; exit 1; }
check() { local name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
api() { local f=$1; shift; local a=(); for p in "$@"; do a+=(--data-urlencode "$p"); done
        curl -s --noproxy '*' --cacert "$dir/cert.pem" --resolve localhost:20870:127.0.0.1 -H "Authorization: whm root:$token" "${a[@]}" --data api.version=1 "https://localhost:20870/json-api/$f"; }
result() { api "$@" | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["result"], m["reason"])'; }
good() { [[ "$(result "$@")" == 1\ * ]]; }
bad() { [[ "$(result "$@")" == 0\ * ]]; }
verify() { python3 - "$1" "$2" <<'P'
import ctypes, sys
c = ctypes.CDLL("libcrypt.so.1"); c.crypt.restype = ctypes.c_char_p
h = [l.split(":")[1] for l in open("/etc/shadow") if l.startswith(sys.argv[1] + ":")][0]
sys.exit(0 if h.startswith("$6$") and c.crypt(sys.argv[2].encode(), h.encode()).decode() == h else 1)
P
}
field() { getent passwd $user | cut -d: -f"$1"; }

token=$("$bin/whmapi1" --output=json api_token_create token_name=billing | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["token"])')
check "token works over HTTPS" good listaccts
check "web service is not root" [ "$(stat -c %u "/proc/${pids[1]}")" = "$nobody" ]
real=$token; token=WRONG
check "wrong token is refused" [ "$(api listaccts -o /dev/null | grep -c 'Access denied')" = 1 ]
token=$real
check "other users cannot reach the broker" bash -c "! setpriv --reuid 12345 --regid 12345 --clear-groups python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect(\"$PANELKEEL_SOCKET\")' 2>/dev/null"
check "web user cannot claim to be root" bash -c "! setpriv --reuid $nobody --regid $nobody --clear-groups '$dir/whmapi1' version >/dev/null 2>&1"
check "create account" good createacct username=$user domain=e2e.example 'password=p:ss wörd&1' plan=default
check "password was set, as SHA-512" verify $user 'p:ss wörd&1'
check "home directory mode" [ "$(stat -c '%a %U' /home/$user)" = "710 $user" ]
check "public_html belongs to the user" [ "$(stat -c '%a %U' /home/$user/public_html)" = "750 $user" ]
check "no login shell by default" [ "$(field 7)" = /usr/sbin/nologin ]
check "duplicate is refused" bad createacct username=$user domain=two.example
check "root cannot be removed" bad removeacct username=root
check "injected password is refused" bad passwd user=$user $'password=abcdef\nroot:abcdef'
setpriv --reuid "$(id -u $user)" --regid "$(id -g $user)" --clear-groups sleep 300 & sleeper=$!
check "suspend" good suspendacct user=$user reason=Overdue
check "suspension stops processes" bash -c "! kill -0 $sleeper 2>/dev/null || [ \"\$(cut -d' ' -f3 /proc/$sleeper/stat)\" = Z ]"
check "suspension locks the password" bash -c "getent shadow $user | grep -q '^$user:!'"
check "suspension expires the login" [ "$(getent shadow $user | cut -d: -f8)" = 1 ]
check "password change while suspended" good passwd user=$user password=second-pass
check "still locked afterwards" bash -c "getent shadow $user | grep -q '^$user:!'"
check "unsuspend" good unsuspendacct user=$user
check "new password works after that" verify $user second-pass
check "add package with shell" good addpkg name=gold hasshell=1 quota=500
check "change package" good changepackage user=$user pkg=gold
check "shell follows the package" [ "$(field 7)" = /usr/libexec/panelkeel/jailshell ]
old=$(field 3)
check "user and group have the same number" [ "$old" = "$(field 4)" ]
check "remove account" good removeacct username=$user
check "user and home are gone" bash -c "! getent passwd $user >/dev/null && [ ! -e /home/$user ]"
good createacct username=$user domain=e2e.example password=third-pass-9 >/dev/null
check "the number of a removed account is not used again" [ "$(field 3)" -gt "$old" ]
check "remove it again" good removeacct username=$user
check "secrets are not in the log" bash -c "! grep -qE 'second-pass|third-pass|$real' '$dir/broker.log'"
echo "all checks passed"
