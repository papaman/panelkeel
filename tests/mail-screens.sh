#!/bin/bash
# Uses the screens about deliveries, archives, statistics and the mail server's settings in a real browser, with a REAL Exim and Dovecot on 127.0.0.1.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/mail-screens.sh [target/debug]
# Nothing leaves the machine: mail for other servers goes to a small server of this script.
# Needs Chrome and Node. PUPPETEER and SHOTS are as in screens.sh.
# Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
# Before the machine's own DNS is out of sight.
export PUPPETEER=${PUPPETEER:-/tmp/panelkeel-test-tools}
[ -d "$PUPPETEER/node_modules/axe-core" ] || (mkdir -p "$PUPPETEER"; cd "$PUPPETEER"; npm init -y >/dev/null; npm install --silent puppeteer-core axe-core)
own_dns "$0" "$@"
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/uapi" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
users="msone mstwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
mail_is_free
dir=$(mktemp -d); chmod 755 "$dir"; started=(); broker=
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
# uapi ACCOUNT MODULE/FUNCTION key=value...: prints the data or the error.
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"],ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
one() { local f=$1; shift; uapi msone "$f" "$@"; }
two() { local f=$1; shift; uapi mstwo "$f" "$@"; }
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 25 "$dir"/*.log /var/log/exim4/mainlog /var/log/exim4/paniclog >&2 || true
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    for pid in "$broker" "${started[@]}"; do [ -z "$pid" ] || { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; done
    rm -f /run/panelkeel-mailroute.sock; mail_stop
    for u in $users; do
        rm -f /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    rm -rf "$dir"
}
trap finish EXIT

failed=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1: ${2:0:400}"; failed=1; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
as() { local u=$1; shift; HOME=/home/$u setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }

# ---- the servers ----
# shellcheck source=tests/mail-tools.sh
. tests/mail-tools.sh
nobody=$(id -u nobody)
export PANELKEEL_WEB_UID=$nobody
# The rule about port 25 goes into a network that only this test has.
unshare --net sleep 600 9>&- & started+=($!)
export PANELKEEL_NETWORK=/proc/$!/ns/net
mail_start; start_broker; start_mailroute
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
chown nobody "$dir/key.pem"; install -m 755 "$bin/panelkeel-web" "$dir/"
env PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20833 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20873 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20823 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20863 PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20853 \
    PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20963 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20953 \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & started+=($!)
host=$(cat /etc/panelkeel-mail/hostname) pass=main-secret-1
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=$pass; done
good "a mailbox" one Email/add_pop email=info password=box-secret-1
good "one of the other account" two Email/add_pop email=ann password=box-secret-1
good "a forwarder" one Email/add_forwarder domain=msone.example email=fw fwdopt=fwd fwdemail=ann@mstwo.example,x@far.example
sleep 1.1
# Subjects and names are never shown as markup.
send -a info@msone.example -f info@msone.example refused@far.example later@far.example fine@far.example "<img/src=x/onerror=window.pwned=1>@far.example" >/dev/null || true
send -a info@msone.example -f info@msone.example refused@far.example later@far.example fine@far.example >/dev/null
send -a ann@mstwo.example -f ann@mstwo.example secret@far.example >/dev/null
send info@msone.example >/dev/null; send nobody@elsewhere.example >/dev/null || true
soon "mail has left" secret@far.example world; sleep 0.5

BIN=$bin DIR=$dir SHOTS=${SHOTS:-} timeout 300 node tests/mail-screens.mjs 9>&- || failed=1
[ $failed = 0 ] && echo "all tests of the mail screens passed" || exit 1
