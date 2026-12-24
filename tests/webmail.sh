#!/bin/bash
# Reads and writes mail in a REAL browser with the real webmail program and mail servers, and attacks it from outside and from another account.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/webmail.sh [target/debug]
# Needs Chrome, Node and what deploy/setup/50-mail.sh and 60-webmail.sh install. PUPPETEER as in screens.sh. WEBMAIL_ARCHIVE names the program's
# archive, or it is downloaded. SHOTS=folder also saves pictures.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
# Before the machine's own DNS is out of sight. The setup checks what came.
if [ -z "${WEBMAIL_ARCHIVE:-}" ]; then
    version=$(sed -n 's/^version=//p' "$(dirname "$0")/../deploy/setup/60-webmail.sh")
    export WEBMAIL_ARCHIVE=/tmp/panelkeel-webmail-$version.tar.gz
    [ -e "$WEBMAIL_ARCHIVE" ] || curl -fsSL -o "$WEBMAIL_ARCHIVE" "https://github.com/roundcube/roundcubemail/releases/download/$version/roundcubemail-$version-complete.tar.gz"
fi
export PUPPETEER=${PUPPETEER:-/tmp/panelkeel-test-tools}
[ -d "$PUPPETEER/node_modules/puppeteer-core" ] || (mkdir -p "$PUPPETEER"; cd "$PUPPETEER"; npm init -y >/dev/null; npm install --silent puppeteer-core)
own_dns "$0" "$@"
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
here=$(realpath "$(dirname "$0")")
users="wmone wmtwo"
for u in $users panelkeel-webmail; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
made="/usr/share/panelkeel /etc/panelkeel-webmail /var/lib/panelkeel-webmail /var/log/panelkeel-webmail /run/panelkeel-webmail
    /etc/logrotate.d/panelkeel-webmail"
for f in $made; do [ ! -e "$f" ] || { echo "$f already exists" >&2; exit 1; }; done
mail_is_free
dir=$(mktemp -d); chmod 755 "$dir"
pids=()
finish() {
    local status=$?
    [ $status = 0 ] || grep -v 'queue run' /var/log/exim4/mainlog >&2 || true
    [ $status = 0 ] || tail -n 20 /var/log/panelkeel-webmail/*.log "$dir"/*.log >&2 || true
    for u in $users; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || { kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; }
    if systemd; then systemctl disable -q --now panelkeel-webmail || true; rm -f /etc/systemd/system/panelkeel-webmail.service; systemctl daemon-reload || true; fi
    mail_stop
    for u in $users; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    ! getent passwd panelkeel-webmail >/dev/null || userdel panelkeel-webmail
    # shellcheck disable=SC2086
    rm -rf $made "$dir"
}
trap finish EXIT
failed=0
ok() { echo "ok   $1"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:400}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "[$3] is not in [$2]"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "[$3] is in [$2]"; fi; }
get() { python3 -c 'import json,sys
v=json.load(sys.stdin)
for k in sys.argv[1].split("."): v=v[int(k)] if isinstance(v,list) else v[k]
print(v if not isinstance(v,(dict,list)) else json.dumps(v))' "$1"; }

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
nobody=$(id -u nobody); chown nobody "$dir/key.pem"
install -m 755 "$bin/panelkeel-web" "$dir/"
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_WEB_UID=$nobody PANELKEEL_SHARED_IP=192.0.2.10
mail_start
cd "$here/.."
webmail_archive=${WEBMAIL_ARCHIVE:-} smtp_ports="$smtp $smtps $submission" imap_ports="$imap $imaps $pop3 $pop3s" sh -eu deploy/setup/60-webmail.sh
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
group=$(id -g panelkeel-webmail)
if ! systemd; then
    install -d -o panelkeel-webmail -g panelkeel-webmail -m 0750 /run/panelkeel-webmail
    setpriv --reuid panelkeel-webmail --regid "$group" --clear-groups --no-new-privs --bounding-set -all \
        /etc/panelkeel-webmail/php-fpm --nodaemonize --fpm-config /etc/panelkeel-webmail/php-fpm.conf 2>"$dir/php.log" 9>&- & pids+=($!)
fi
env PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20833 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20873 PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20963 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20823 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20863 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20953 PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20853 \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20783 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20773 PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20803 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20793 \
    setpriv --reuid "$nobody" --regid "$nobody" --groups "$group" "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & pids+=($!)
for _ in $(seq 100); do [ -S "$PANELKEEL_USER_SOCKET" ] && [ -S /run/panelkeel-webmail/php.sock ] && (exec 3<>/dev/tcp/127.0.0.1/20953) 2>/dev/null && break; sleep 0.2; done

web() { curl -s --noproxy '*' --cacert "$dir/cert.pem" --path-as-is --connect-to localhost:2083:127.0.0.1:20833 --connect-to localhost:2096:127.0.0.1:20963 "$@"; }
code() { web -o /dev/null -w '%{http_code}' "$@"; }
whm() { "$bin/whmapi1" --output=json "$@"; }
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | get result; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }
M=https://localhost:2096
# sign_in JAR LOGIN PASSWORD: prints the address of the session, which is that of the program. Signing in leads to the panel's overview.
sign_in() { echo "$M$(web -c "$1" -D - -o /dev/null --data-urlencode "user=$2" --data-urlencode "pass=$3" "$M/login/" | sed -n 's/\r$//; s/^location: \(\/cpsess[0-9]*\/\)home$/\1/p')"; }
# open_inbox 0|1: sets where signing in leads, and prints 1 if that is the program.
open_inbox() {
    web -o /dev/null -b "$dir/one" -d "enabled=$1" "${one}execute/PanelKeelWebmail/set_open_inbox"
    web -D - -o /dev/null --data-urlencode user=info@wmone.example --data-urlencode pass=one-Secret-1 "$M/login/" | tr -d '\r' | grep -c '^location: /cpsess[0-9]*/$' || true
}
for u in $users; do whm createacct username=$u domain=$u.example password=$u-Secret-1 | get metadata.result >/dev/null; done
uapi wmone Email/add_pop email=info password=one-Secret-1 >/dev/null
uapi wmone Email/add_pop email=other password=one-Secret-2 >/dev/null
uapi wmtwo Email/add_pop email=info password=two-Secret-1 >/dev/null

echo "== who gets in"
is "PHP runs, but strangers see only the panel's form" "$(web "$M/login/" | grep -c '<h1>Sign in to your mailbox')" 1
is "the first page leads to the form" "$(web -D - -o /dev/null "$M/" | tr -d '\r' | sed -n 's/^location: //p')" /login/
is "port 2095 leads to 2096" "$(curl -s --noproxy '*' -o /dev/null -w '%{redirect_url}' http://127.0.0.1:20953/x)" https://127.0.0.1:20963/x
for path in /index.php /static.php/skins/elastic/images/logo.svg /?_task=login /cpsess0123456789/ "/cpsess0123456789/?_task=mail" /cpsess0123456789/static.php/skins/elastic/images/logo.svg; do
    case $(code "$M$path") in 303|404) ok "no way in without a session: $path" ;; *) no "no way in without a session: $path" "$(code "$M$path")" ;; esac
done
is "nor was PHP asked" "$(ls -A /var/lib/panelkeel-webmail/data)" ""
is "a wrong password" "$(code --data-urlencode user=info@wmone.example --data-urlencode pass=wrong "$M/login/")" 403
is "the account's password for its mailbox" "$(code --data-urlencode user=info@wmone.example --data-urlencode pass=wmone-Secret-1 "$M/login/")" 403
is "the mailbox's password for the account" "$(code --data-urlencode user=info@wmone.example --data-urlencode pass=one-Secret-1 https://localhost:2083/login/)" 403
one=$(sign_in "$dir/one" " Info@WMone.example" one-Secret-1)
has "the right one, in any case" "$one" /cpsess
page=$(web -L -b "$dir/one" -c "$dir/one" "$one")
has "opens the mailbox" "$page" "info@wmone.example"
has "with the program's list of messages" "$page" messagelist
lacks "and without the session in the page" "$page" "$(awk '/panelkeel_session/ {print $7}' "$dir/one")"
sid=$(awk '/panelkeel_session/ {print $7}' "$dir/one"); token=$(cut -d/ -f4 <<<"$one")
cookies=$(web -D - -o /dev/null -H "Cookie: __Secure-panelkeel_session=$sid" "$one" | grep -i '^set-cookie: roundcube')
for part in "path=/$token/" secure HttpOnly SameSite=Strict; do has "the program's cookies have $part" "$cookies" "$part"; done
asset=$(grep -o 'static.php/[a-z/.]*jquery[a-z.]*js' <<<"$page" | head -n 1)
is "its files are served" "$(code -b "$dir/one" "$one$asset")" 200
is "an address without the slash still works" "$(code -b "$dir/one" -L "${one%/}")" 200

echo "== attacks from outside"
H="Cookie: __Secure-panelkeel_session=$sid"
is "another security token" "$(code -H "$H" "$M/cpsess0000000000/")" 303
is "from another address" "$(code --interface 127.0.0.3 -H "$H" "$one")" 303
is "the session is no session of the account" "$(code -H "$H" "https://localhost:2083/$token/execute/Email/list_pops")" 403
for path in installer.php static.php static.php/../config/config.inc.php static.php/config/config.inc.php static.php/program/include/iniset.php static.php/%2e%2e/config/defaults.inc.php ../bin/updatedb.sh index.php/ config/config.inc.php; do
    is "not reachable: $path" "$(code -b "$dir/one" "$one$path")" 404
done
is "a body without a length" "$(code -b "$dir/one" -H 'Transfer-Encoding: chunked' --http1.1 -d x=1 "$one")" 411
is "a body that is too long" "$(code -b "$dir/one" --http1.1 -H 'Content-Length: 99999999999' -H 'Expect:' -d x "$one" --max-time 5)" 413
is "PUT" "$(code -b "$dir/one" -X PUT -d x "$one")" 405
# The values that say who is there come from the panel only.
web -L -b "$dir/one" -c "$dir/one" -H 'PANELKEEL-LOGIN: info@wmtwo.example' -H 'PANELKEEL_LOGIN: info@wmtwo.example' -H 'Proxy: http://127.0.0.1:1' "$one?_task=mail&PANELKEEL_LOGIN=info@wmtwo.example" > "$dir/page"
has "no header changes the mailbox" "$(cat "$dir/page")" "info@wmone.example"
lacks "to another one" "$(cat "$dir/page")" "info@wmtwo.example"
is "for the program's scripts, an ended session is an answer they know" "$(web -H 'X-Roundcube-Request: x' "$M/cpsess0123456789/?_task=mail&_action=refresh" | get exec)" "this.session_error('/login/');"
policy=$(web -D - -o /dev/null -b "$dir/one" "$one" | grep -i '^content-security-policy:')
for part in "connect-src 'self'" "form-action 'self'" "object-src 'none'" "frame-ancestors 'self'"; do has "the policy has $part" "$policy" "$part"; done

echo "== sessions made by the panel"
made_by() { uapi "$@" | get data; }
s=$(made_by wmone Session/create_webmail_session_for_mail_user login=info domain=wmone.example)
address="$M$(get token <<<"$s")/login/"
is "the documented form signs in" "$(web -c "$dir/two" -D - -o /dev/null --data-urlencode "session=$(get session <<<"$s")" "$address" | grep -c '^location: /cpsess')" 1
has "to the mailbox" "$(web -L -b "$dir/two" -c "$dir/two" "${address%login/}")" "info@wmone.example"
is "once" "$(code --data-urlencode "session=$(get session <<<"$s")" "$address")" 403
s=$(made_by wmone Session/create_webmail_session_for_mail_user login=info domain=wmone.example remote_address=127.0.0.9)
is "only from the address that was named" "$(code --data-urlencode "session=$(get session <<<"$s")" "$M$(get token <<<"$s")/login/")" 403
is "another account cannot open it" "$(uapi wmtwo Session/create_webmail_session_for_mail_user login=info domain=wmone.example | get status)" 0
is "nor by saying it is somebody else" "$(as wmtwo python3 -I -c 'import json,socket,sys
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall(json.dumps({"auth":"local_user","op":{"session":{"create_mail_address":{"account":"wmone","login":"info@wmone.example","password":None,"ip":None,"security_token":None}}}}).encode()+b"\n")
print("err" in s.makefile().readline().lower())' "$PANELKEEL_USER_SOCKET")" True
url=$(whm create_user_session user=wmone service=webmaild preferred_domain=localhost | get data.url)
main=$(web -L -c "$dir/main" -b "$dir/main" -o /dev/null -w '%{url_effective}' "$url")
has "the administrator opens the account's own mailbox" "$(web -L -c "$dir/main" -b "$dir/main" "${main%home}")" "wmone@wmone.example"
is "whoever wants gets the messages at once" "$(open_inbox 1)" 1
is "or the overview again" "$(open_inbox 0)" 0

echo "== other accounts on the server"
is "nobody else talks to PHP" "$(as wmtwo python3 -I -c 'import socket
s=socket.socket(socket.AF_UNIX)
try: s.connect("/run/panelkeel-webmail/php.sock"); print("open")
except PermissionError: print("closed")')" closed
for f in /etc/panelkeel-webmail/key /etc/panelkeel-webmail/local.php /var/lib/panelkeel-webmail/data /etc/panelkeel-mail/webmail; do
    is "nobody else reads $f" "$(as wmtwo head -c 1 "$f" 2>&1 | grep -c 'Permission denied')" 1
done
is "the web service has no use for the mailboxes' files" "$(setpriv --reuid "$nobody" --regid "$nobody" --groups "$group" ls /var/lib/panelkeel-webmail/ 2>&1 9>&- | grep -c 'Permission denied')" 1
is "Dovecot has only hashes" "$(grep -c '^[^:]*:{SHA256.HEX}[0-9a-f]\{64\}::::::allow_nets=127.0.0.0/8,::1/128$' /etc/panelkeel-mail/webmail)" "$(wc -l < /etc/panelkeel-mail/webmail)"
files=$(find /var/lib/panelkeel-webmail/data -name '*.db' | wc -l)
is "each mailbox has a file of its own" "$files" 2
is "for the program alone" "$(find /var/lib/panelkeel-webmail/data -name '*.db' -printf '%m %u\n' | sort -u)" "600 panelkeel-webmail"

echo "== in a browser"
BIN=$bin DIR=$dir SHOTS=${SHOTS:-} timeout 300 node "$here/webmail.mjs" 9>&- || failed=1

echo "== the end of a session"
ends() { is "$1 ends the session" "$(code -b "$dir/$2" "$3")" 303; }
again() { sign_in "$dir/$1" info@wmone.example "$2"; }
out=$(sign_in "$dir/out" info@wmone.example one-Secret-1)
page=$(web -L -b "$dir/out" -c "$dir/out" "$out"); request=$(grep -o '"request_token":"[^"]*"' <<<"$page" | cut -d'"' -f4)
is "the program's own sign-out leads to the panel's" "$(web -b "$dir/out" -c "$dir/out" -o /dev/null -w '%{redirect_url}' "$out?_task=logout&_token=$request")" "${out}logout/"
code -b "$dir/out" -c "$dir/out" "${out}logout/" >/dev/null
ends "signing out" out "$out"
is "and not the others" "$(code -b "$dir/one" "$one")" 200
uapi wmone Email/terminate_mailbox_sessions >/dev/null; ends "the owner of the account" one "$one"
sleep 1.1; a=$(again a one-Secret-1); uapi wmone Email/suspend_login email=info@wmone.example >/dev/null; ends "suspending the login" a "$a"
is "and it cannot be opened again" "$(code --data-urlencode user=info@wmone.example --data-urlencode pass=one-Secret-1 "$M/login/")" 403
uapi wmone Email/unsuspend_login email=info@wmone.example >/dev/null
b=$(again b one-Secret-1); uapi wmone Email/passwd_pop email=info@wmone.example password=one-Secret-3 >/dev/null; ends "a new password" b "$b"
d=$(again d one-Secret-3)
has "the new one opens the mailbox" "$(web -L -b "$dir/d" -c "$dir/d" "$d")" messagelist
whm suspendacct user=wmone >/dev/null; ends "suspending the account" d "$d"
whm unsuspendacct user=wmone >/dev/null
e=$(again e one-Secret-3); web -L -b "$dir/e" -c "$dir/e" "$e" >/dev/null
before=$(find /var/lib/panelkeel-webmail/data -name '*.db' | wc -l)
uapi wmone Email/delete_pop email=info@wmone.example >/dev/null; ends "deleting the mailbox" e "$e"
is "and takes its contacts and settings along" "$(find /var/lib/panelkeel-webmail/data -name '*.db' | wc -l)" $((before - 1))
whm removeacct username=wmone >/dev/null; whm removeacct username=wmtwo >/dev/null
is "nothing is left of removed accounts" "$(ls -A /var/lib/panelkeel-webmail/data)$(cat /etc/panelkeel-mail/webmail)" ""
is "the program had nothing to complain about" "$(cat /var/log/panelkeel-webmail/errors.log /var/log/panelkeel-webmail/php.log 2>/dev/null)" ""
[ $failed = 0 ] && echo "all passed"
exit $failed
