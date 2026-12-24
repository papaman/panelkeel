#!/bin/bash
# Changes the server's settings and looks at what a REAL Exim, the web service and the files do. Then others try to change them.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/settings.sh [target/debug]
# Nothing leaves the machine: mail for other servers goes to a small server of this script.
# Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
own_dns "$0" "$@"
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/uapi" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
users="setone settwo setthree setsell"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
common=/var/cpanel/commondomains
[ ! -e $common ] || { echo "$common already exists" >&2; exit 1; }
mail_is_free
dir=$(mktemp -d); chmod 755 "$dir"; started=(); broker=
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
# uapi ACCOUNT MODULE/FUNCTION key=value...: prints the data or the error.
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"],ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
one() { local f=$1; shift; uapi setone "$f" "$@"; }
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 25 "$dir"/*.log /var/log/exim4/mainlog /var/log/exim4/paniclog >&2 || true
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    for pid in "$broker" "${started[@]}"; do [ -z "$pid" ] || { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; done
    mail_stop
    for u in $users; do
        rm -f /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    rm -rf "$dir" $common
}
trap finish EXIT

failed=0
ok() { echo "ok   $1"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:400}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3] in [$2]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
as() { local u=$1; shift; HOME=/home/$u setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }
set_to() { good "$1 = $2" whm set_tweaksetting module=Main key="$1" value="$2"; }

# ---- the servers ----
# shellcheck source=tests/mail-tools.sh
. tests/mail-tools.sh
mail_start
host=$(cat /etc/panelkeel-mail/hostname) pass=main-secret-1
# Often enough for a test.
export PANELKEEL_SENDERS_SECONDS=1 PANELKEEL_TRASH_SECONDS=1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
nobody=$(id -u nobody); chown nobody "$dir/key.pem"
export PANELKEEL_WEB_UID=$nobody
# Outside the build folder, which other users may not be able to open.
install -m 755 "$bin"/{panelkeel-broker,panelkeel-function,panelkeel-files,panelkeel-web,whmapi1,uapi} "$dir/"; bin=$dir
start_broker
env PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20834 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20874 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20824 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20864 \
    PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20854 PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20964 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20954 \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20784 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20774 PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20804 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20794 \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & started+=($!)
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/20864) 2>/dev/null && break; sleep 0.1; done
good "an account" whm createacct username=setone domain=setone.example password=$pass
good "a second one" whm createacct username=settwo domain=settwo.example password=$pass
[ $failed = 0 ] || exit 1

echo "== who may change them"
good "a reseller" whm createacct username=setsell domain=setsell.example password=sell-secret-1 reseller=1
C=https://localhost:20834 W=https://localhost:20874
web() { curl -s --noproxy '*' --cacert "$dir/cert.pem" --path-as-is "$@"; }
api() { web -u "$1" "$W/json-api/$2"; }
for who in setsell:sell-secret-1 setone:$pass; do
    hasnt "${who%:*} cannot read them" "$(api $who 'get_tweaksetting?api.version=1&key=maxemailsperhour')" '"tweaksetting"'
    hasnt "${who%:*} cannot change them" "$(api $who 'set_tweaksetting?api.version=1&key=maxemailsperhour&value=1')" '"result":1'
done
bad "one that has no effect here" whm set_tweaksetting module=Main key=maxmem value=512
bad "one that is always the same" whm set_tweaksetting module=Main key=requiressl value=0
hasnt "nothing changed" "$(cat "$PANELKEEL_STATE")" '"Main/maxemailsperhour"'

echo "== how much an account sends"
log() { cat /var/log/exim4/mainlog; }
out() { send -a setone:$pass -f setone@"$host" -s "$1" "${@:2}"; }
set_to maxemailsperhour 4
set_to email_send_limits_defer_cutoff 200
for n in 1 2 3; do good "message $n" out "limit-$n" limit$n@out.example; done
hasnt "nothing waited so far" "$(log)" "queued by ACL"
for n in 4 5 6 7; do good "message $n" out "limit-$n" limit$n@out.example; done
# At the limit itself the time between the messages decides.
out limit-8 limit8@out.example >/dev/null || true
has "those above the limit wait in the queue" "$(log)" "queued by ACL"
has "and above twice the limit one is refused" "$(out limit-9 limit9@out.example || true)" "limit of messages per hour"
exim4 -q
for n in 1 7; do soon "message $n arrives" "Subject: limit-$n" world; done
hasnt "the refused one does not" "$(world)" "Subject: limit-9"
set_to maxemailsperhour undef
good "no limit again" out free free@out.example

echo "== much that cannot be delivered"
set_to email_send_limits_min_defer_fail_to_trigger_protection 3
set_to email_send_limits_max_defer_fail_percentage 20
# Enough of them, because every try below that still gets through lowers their share.
for n in 1 2 3 4 5 6 7 8; do out wrong refused@out.example >/dev/null || true; done
soon "the account pauses" "Sending is off" out paused paused@out.example
as setone sh -c "printf 'Subject: stopped\n\nx\n' | /usr/sbin/sendmail stopped@out.example" >/dev/null 2>&1 || true
good "another account goes on" send -a settwo:$pass -f settwo@"$host" -s other other@out.example
hasnt "nothing of it left" "$(world)" "stopped"
good "mail inside the server goes on" out inside settwo@settwo.example
set_to email_send_limits_max_defer_fail_percentage undef
soon "it can send again" sent out again again@out.example

echo "== who writes to very many"
set_to email_outbound_spam_detect_threshold 20
set_to email_outbound_spam_detect_action block
good "a mailbox" uapi settwo Email/add_pop email=many password=box-secret-1
# shellcheck disable=SC2046
# The mail server has to notice the new mailbox.
soon "the mailbox works" sent send -a many@settwo.example -f many@settwo.example first@out.example
good "one message to many" send -a many@settwo.example -f many@settwo.example -s many $(seq -f 'r%g@out.example' 21)
soon "stops the mailbox" "cannot send mail" send -a many@settwo.example -f many@settwo.example more@out.example
good "the account's other mailboxes go on" send -a settwo:$pass -f settwo@"$host" fine@out.example
good "somebody allows it again" uapi settwo Email/unsuspend_outgoing email=many@settwo.example
sleep 2.5
good "and it stays allowed" send -a many@settwo.example -f many@settwo.example more@out.example
set_to email_outbound_spam_detect_action noaction

echo "== other settings of the mail server"
set_to exim-retrytime 40
has "Exim tries again after so many minutes" "$(exim4 -brt out.example)" "F,2h,40m"
bad "not sooner than it looks" whm set_tweaksetting module=Main key=exim-retrytime value=1
set_to defaultmailaction fail
good "a new account" whm createacct username=setthree domain=setthree.example password=$pass
has "refuses mail for unknown addresses" "$(send nobody@setthree.example || true)" "Nobody has this address"
good "an older one takes it" send nobody@setone.example
set_to skipspamassassin 1
before=$(grep -c spam_score= /var/log/exim4/mainlog || true)
good "mail comes in without the spam filter" send -s unfiltered setone@setone.example
soon "and arrives" unfiltered inbox setone $pass
is "nothing judged it" "$(grep -c spam_score= /var/log/exim4/mainlog || true)" "$before"
set_to skipspamassassin 0

echo "== signing in and uploads"
has "browsers may fill in the password" "$(web $C/login/)" 'autocomplete="current-password"'
set_to allow_login_autocomplete 0
hasnt "or not" "$(web $C/login/)" 'autocomplete="current-password"'
token=$(one Tokens/create_full_access name=t | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
up() { web -H "Authorization: cpanel setone:$token" -F dir=/ -F "file-0=@$1;filename=$2" "$C/execute/Fileman/upload_files"; }
head -c 1500000 /dev/urandom > "$dir/large"; head -c 900000 /dev/urandom > "$dir/small"
set_to file_upload_max_bytes 1
has "a file that is too large" "$(up "$dir/large" large)" "more than the administrator"
[ ! -e /home/setone/large ] && ok "is not kept" || no "is not kept"
has "a smaller one" "$(up "$dir/small" small)" '"succeeded":1'
set_to logout_redirect_url https://shop.example/bye
session() {
    local url; url=$(whm create_user_session user=setone service=cpaneld preferred_domain=localhost | python3 -c 'import json,sys; print(json.load(sys.stdin)["url"])')
    [ -n "$url" ] || return 1; url=$C/${url#*://*/}
    rm -f "$dir/jar"; web -o /dev/null -c "$dir/jar" "$url"; echo "${url%%/login/*}"
}
base=$(session)
has "signing out leads to the chosen page" "$(web -b "$dir/jar" -X POST -D - -o /dev/null "$base/logout/")" "location: https://shop.example/bye"
set_to account_login_access user
bad "nobody opens an account without its password" whm create_user_session user=setone service=cpaneld
set_to account_login_access owner_root

echo "== domains and files"
# As the customer. What root does with uapi counts as an administrator's wish.
self() { as setone "$bin/uapi" --output=json "$@"; }
good "room for aliases" whm modifyacct user=setone MAXPARK=5
echo 'mine.example' > $common
has "a well-known domain" "$(self Park park domain=gmail.com || true)" "well-known"
has "a name from the administrator's list" "$(self Park park domain=mine.example || true)" "well-known"
set_to blockcommondomains 0
hasnt "without the list" "$(self Park park domain=mine.example || true)" "well-known"
good "a folder outside of public_html" one SubDomain/addsubdomain domain=sub rootdomain=setone.example dir=/elsewhere/sub
[ -d /home/setone/public_html/elsewhere/sub ] && [ ! -e /home/setone/elsewhere ] && ok "is made inside" || no "is made inside" "$(ls /home/setone /home/setone/public_html)"
as settwo sh -c 'mkdir -p ~/own/files ~/own/info; echo keep > ~/own/files/letter'
as setone sh -c 'echo x > ~/thrown'
good "something in the trash" one Fileman/trash_file path=thrown
sleep 1.5
[ -n "$(find /home/setone/.trash -type f ! -name .panelkeel.json)" ] && ok "stays by default" || no "stays by default"
# The second account puts a link to the first one's trash in the place of its own.
as settwo ln -s /home/setone/.trash /home/settwo/.trash 2>/dev/null || true
chmod 711 /home/setone; as setone chmod 755 /home/setone/.trash
good "a third account's trash is a link too" as setthree ln -s /home/settwo/own /home/setthree/.trash
set_to empty_trash_days 0
sleep 3
[ -z "$(find /home/setone/.trash -type f ! -name .panelkeel.json)" ] && ok "is deleted when the administrator wants it" || no "is deleted when the administrator wants it" "$(find /home/setone/.trash)"
is "a link does not lead to other files" "$(cat /home/settwo/own/files/letter)" keep

[ $failed = 0 ] && echo "all checks passed" || { echo "SOME CHECKS FAILED"; exit 1; }
