#!/bin/bash
# Lets a device move a name through the REAL panel and Apache, and asks PowerDNS on 127.0.0.1 port 5300 for it.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/dynamic-dns.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
users="dynone dyntwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
for f in /etc/powerdns/pdns.d/panelkeel.conf /var/named; do [ ! -e $f ] || { echo "$f already exists" >&2; exit 1; }; done
for port in 5300 2082; do ! (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null || { echo "port $port is in use" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"; pids=() enabled=() lines=()
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=192.0.2.10
whm() { "$bin/whmapi1" --output=json "$@"; }
finish() {
    [ $? = 0 ] || tail -n 30 "$dir"/*.log >&2 || true
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started and added.
    [ ${#pids[@]} = 0 ] || { kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; }
    for a in "${lines[@]}"; do ip addr del "$a" dev lo || true; done
    [ ${#enabled[@]} = 0 ] || { a2dismod -q -f "${enabled[@]}" >/dev/null; apache2ctl graceful 9>&- || true; }
    stop_gate
    [ ! -d /run/systemd/system ] || systemctl stop pdns || true
    rm -rf "$dir" /var/named /etc/powerdns/pdns.d/panelkeel.conf
    [ -d /run/systemd/system ] || rm -rf /run/pdns
}
# shellcheck source=tests/gate.sh
. tests/gate.sh
trap finish EXIT
a2query -q -m proxy_http >/dev/null 2>&1 || { a2enmod -q proxy_http >/dev/null; enabled+=(proxy_http); }
apache2ctl graceful 9>&-; sleep 1
# The connections that the device calls from.
for a in 198.51.100.21/32 198.51.100.22/32; do ip addr add $a dev lo; lines+=($a); done
address=127.0.0.1 port=5300 sh -eu deploy/setup/20-dns.sh
if [ ! -d /run/systemd/system ]; then
    install -d -o pdns -g pdns /run/pdns
    setpriv --reuid pdns --regid pdns --clear-groups pdns_server --guardian=no --daemon=no --write-pid=no 9>&- >"$dir/pdns.log" 2>&1 & pids+=($!)
    for _ in $(seq 50); do pdns_control rping >/dev/null 2>&1 && break; sleep 0.1; done
fi
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
nobody=$(id -u nobody); chown nobody "$dir/key.pem"; install -m 755 "$bin/panelkeel-web" "$dir/"
mkdir "$dir/notes" "$dir/web"; chown nobody "$dir/web"
PANELKEEL_WEB_UID=$nobody PANELKEEL_LOG_DIR=$dir/notes "$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
env PANELKEEL_LOG_DIR="$dir/web" PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_CUSTOMER_ADDRESS=0.0.0.0:20833 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20873 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=0.0.0.0:2082 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20863 PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20853 \
    PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20963 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20953 \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & pids+=($!)
for _ in $(seq 100); do [ -S "$PANELKEEL_USER_SOCKET" ] && (exec 3<>/dev/tcp/127.0.0.1/20863) 2>/dev/null && break; sleep 0.1; done

failed=0
is() { if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2], wanted [$3]"; failed=1; fi; }
has() { if [[ "$2" == *"$3"* ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2], wanted [$3]"; failed=1; fi; }
ask() { dig +short +norecurse +tries=1 +time=3 -p 5300 @127.0.0.1 "$@"; }
# The data of a customer's function, or its error.
own() { local u=$1; shift; "$bin/uapi" --user="$u" --output=json "$@" | python3 -c 'import json,sys
r=json.load(sys.stdin)["result"]; print(json.dumps(r["data"]) if r["status"] else "refused: "+r["errors"][0])'; }
field() { python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
curl() { command curl -s --noproxy '*' --max-time 10 "$@"; }
# A call at the panel from one of the connections, and one through a website.
call() { local from=$1 id=$2; shift 2; curl -k --interface "$from" -w ' %{http_code}' "$@" "https://$from:20833/cpanelwebcall/$id"; }
site() { local from=$1 id=$2; shift 2; curl --interface "$from" -w ' %{http_code}' -H "Host: dynone.example" "$@" "http://$from/cpanelwebcall/$id"; }

for u in $users; do whm createacct username=$u domain=$u.example >/dev/null; done; sleep 1
one=198.51.100.21 two=198.51.100.22
id=$(own dynone DynamicDNS create domain=home.dynone.example description=Router | field id)
is "no address before the first call" "$(ask home.dynone.example A)" ""
has "a call at the panel" "$(call $one "$id")" "home.dynone.example now has the address $one"
is "the name is there" "$(ask home.dynone.example A)" $one
has "the same again changes nothing" "$(call $one "$id")" "still has"
has "two changes at once are too many" "$(call $two "$id")" " 503"; sleep 6
has "a call through a website" "$(site $two "$id")" "now has the address $two"
is "the name moved" "$(ask home.dynone.example A)" $two
is "for a minute only" "$(dig +noall +answer +norecurse -p 5300 @127.0.0.1 home.dynone.example A | awk '{print $2}')" 60; sleep 6
has "POST works too" "$(site $one "$id" -d x=y)" "now has the address $one"

# ---- attacks ----
sleep 6
has "a sender cannot claim another address at the panel" "$(call $one "$id" -H "X-Forwarded-For: 203.0.113.9")" "still has the address $one"
has "nor at a website" "$(site $one "$id" -H "X-Forwarded-For: 203.0.113.9")" "still has the address $one"
has "nor at the plain port" "$(curl --interface $one -w ' %{http_code}' -H "X-Forwarded-For: 203.0.113.9" "http://$one:2082/cpanelwebcall/$id")" " 30"
is "the name stayed" "$(ask home.dynone.example A)" $one
for bad in "" x "${id}x" "${id%?}" "$id/" "$id/../$id" "%00" "..%2f$id" "$(printf 'a%.0s' $(seq 5000))"; do
    got=$(call $two "$bad" --path-as-is); [[ "$got" != *" 200" ]] && echo "ok   a wrong secret: ${bad:0:20}" || { echo "FAIL ${bad:0:20}: $got"; failed=1; }
done
has "the secret is no sign-in" "$(curl -k -o /dev/null -w '%{http_code}' -b "__Secure-panelkeel_session=$id" "https://127.0.0.1:20833/execute/DynamicDNS/list")" 40
has "another account cannot take the name" "$(own dyntwo DynamicDNS create domain=home.dynone.example)" refused
has "nor one below the domain" "$(own dyntwo DynamicDNS create domain=x.dynone.example)" refused
has "nor renew the secret" "$(own dyntwo DynamicDNS recreate id="$id")" refused
has "nor describe it" "$(own dyntwo DynamicDNS set_description id="$id" description=x)" refused
is "nor delete it" "$(own dyntwo DynamicDNS delete id="$id" | field deleted)" 0
is "nor see it" "$(own dyntwo DynamicDNS list)" "[]"
has "a website keeps its name" "$(own dynone DynamicDNS create domain=www.dynone.example)" refused
printf 'RewriteEngine On\nRewriteRule .* - [F]\n' | setpriv --reuid dynone --regid dynone --clear-groups tee /home/dynone/public_html/.htaccess >/dev/null
has "a website's own rules do not stop the call" "$(site $one "$id")" "still has"
grep -rqF "$id" "$dir/notes" "$dir/web" "$dir/web.log" "$dir/broker.log" && { echo "FAIL the secret is in a log"; failed=1; } || echo "ok   the secret is in no log of the panel"
! grep -qF "$id" /etc/apache2/panelkeel-sites/*.conf /var/named/* && echo "ok   and in no public file" || { echo "FAIL the secret is in a file"; failed=1; }

# ---- the end of a secret ----
new=$(own dynone DynamicDNS recreate id="$id" | field id)
has "the old secret is worth nothing" "$(call $two "$id")" " 404"
whm suspendacct user=dynone >/dev/null; has "a suspended account's names rest" "$(call $two "$new")" " 404"; whm unsuspendacct user=dynone >/dev/null
has "and go on afterwards" "$(call $two "$new")" "now has the address $two"
is "delete" "$(own dynone DynamicDNS delete id="$new" | field deleted)" 1
is "the address is gone" "$(ask home.dynone.example A)" ""
has "and the secret" "$(call $two "$new")" " 404"
is "the domain itself was never touched" "$(ask dynone.example A)" 192.0.2.10
[ $failed = 0 ] && echo "all passed"; exit $failed
