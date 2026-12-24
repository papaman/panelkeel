#!/bin/bash
# Uses the pages of webmail in a real browser as the owner of a mailbox, with REAL mail servers, Mailman and calendars on 127.0.0.1,
# and attacks from there the other mailboxes of the account, the account itself and other accounts.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/webmail-pages.sh [target/debug]
# Nothing leaves the machine. Needs Chrome and Node. PUPPETEER and SHOTS are as in screens.sh. The program for reading mail is in webmail.sh.
# PART=attacks or PART=browser runs only that half.
# Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
# Before the machine's own DNS is out of sight.
export PUPPETEER=${PUPPETEER:-/tmp/panelkeel-test-tools}
[ -d "$PUPPETEER/node_modules/axe-core" ] || (mkdir -p "$PUPPETEER"; cd "$PUPPETEER"; npm init -y >/dev/null; npm install --silent puppeteer-core axe-core)
own_dns "$0" "$@"
# Only for this script. Lists need a server name with a domain.
hostname server.example
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/uapi" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
users="wpone wptwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
mail_is_free; lists_are_free
dir=$(mktemp -d); chmod 755 "$dir"; started=(); broker=
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
# Accounts run it, so it must lie where they can reach it.
install -m 755 "$bin/panelkeel-verify" "$dir/"; verify=$dir/panelkeel-verify; export PANELKEEL_VERIFY=$verify
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 25 "$dir"/*.log /var/log/exim4/mainlog /var/log/exim4/paniclog >&2 || true
    for u in $users; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    for pid in "$broker" "${started[@]}"; do [ -z "$pid" ] || { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; done
    rm -f /run/panelkeel-mailroute.sock; lists_stop; mail_stop
    for u in $users; do
        rm -f /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    rm -rf "$dir"
}
trap finish EXIT

failed=0
ok() { echo "ok   $1"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:400}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3] in [$2]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
answer() { python3 -I -c 'import json,sys
text=sys.stdin.read()
try: a=json.loads(text)
except ValueError: print("no JSON:", text[:200]); sys.exit(1)
a=a.get("result", a); m=a.get("metadata") or {}
good=m["result"] if "result" in m else a["status"]
print(json.dumps(a.get("data"), ensure_ascii=False) if good else m.get("reason") or (a.get("errors") or ["no reason"])[0]); sys.exit(1-good)'; }
whm() { "$bin/whmapi1" --output=json "$@" | answer; }
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | answer; }
one() { local f=$1; shift; uapi wpone "$f" "$@"; }
two() { local f=$1; shift; uapi wptwo "$f" "$@"; }
pick() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

# ---- the servers ----
# shellcheck source=tests/mail-tools.sh
. tests/mail-tools.sh
nobody=$(id -u nobody)
export PANELKEEL_WEB_UID=$nobody
mail_start; start_broker; start_mailroute; lists_start
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
chown nobody "$dir/key.pem"; install -m 755 "$bin/panelkeel-web" "$dir/"
env PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20833 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20873 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20823 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20863 PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20853 \
    PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20963 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20953 \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20783 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20773 PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20803 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20793 \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & started+=($!)
main=main-Secret-1 pass=box-Secret-1
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=$main; done
good "a mailbox" one Email/add_pop email=info password=$pass quota=50
good "its neighbour" one Email/add_pop email=other password=other-Secret-1
good "one of the other account" two Email/add_pop email=ann password=ann-Secret-1
for l in news team; do good "list $l" one Email/add_list list=$l domain=wpone.example password=list-Secret-1; done
good "the account hands one over" one Email/add_mailman_delegates list=news@wpone.example delegates=info@wpone.example
good "what the account has for the neighbour" one Email/add_auto_responder email=other domain=wpone.example from=Other subject=neighbour-subject body=neighbour-body interval=0 start=0 stop=0 is_html=0
good "and for the mailbox" one Email/store_filter account=other@wpone.example filtername=neighbour-filter part1='$header_from:' match1=contains val1=nobody-at-all action1=fail dest1=
good "and where its mail goes" one Email/add_forwarder domain=wpone.example email=other fwdopt=fwd fwdemail=ann@wptwo.example
sleep 1.1
send -T info@wpone.example -s first-letter info@wpone.example >/dev/null
send -T other@wpone.example -s neighbour-letter other@wpone.example >/dev/null
soon "mail has arrived" first-letter inbox info@wpone.example $pass

web() { curl -s --noproxy '*' --cacert "$dir/cert.pem" --path-as-is --connect-to localhost:2083:127.0.0.1:20833 --connect-to localhost:2096:127.0.0.1:20963 "$@"; }
code() { web -o /dev/null -w '%{http_code}' "$@"; }
M=https://localhost:2096
# sign_in JAR LOGIN PASSWORD: prints where the session begins.
sign_in() { web -c "$dir/$1" -D - -o /dev/null --data-urlencode "user=$2" --data-urlencode "pass=$3" "$M/login/" | sed -n 's/\r$//; s/^location: \(\/cpsess[0-9]*\).*/\1/p'; }
# box JAR MODULE/FUNCTION key=value...: as the page in the browser calls it. The place of each session is in $at.
declare -A at
box() { local j=$1 f=$2 p; shift 2; local data=(); for p in "$@"; do data+=(--data-urlencode "$p"); done; web -b "$dir/$j" -X POST "${data[@]}" "$M${at[$j]}/execute/$f" | answer; }
refused() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; elif [[ "$out" == "no JSON"* ]]; then no "$n" "$out"; else ok "$n"; fi; }

if [ "${PART:-attacks}" = attacks ]; then
echo "== who gets in"
at[info]=$(sign_in info info@wpone.example $pass)
at[main]=$(sign_in main wpone $main)
at[ann]=$(sign_in ann ann@wptwo.example ann-Secret-1)
is "signing in leads to the overview" "$(web -D - -o /dev/null --data-urlencode user=info@wpone.example --data-urlencode pass=$pass "$M/login/" | grep -c '^location: /cpsess[0-9]*/home')" 1
is "which opens" "$(code -b "$dir/info" "$M${at[info]}/home")" 200
is "but not without the session" "$(code "$M${at[info]}/home")" 303
is "nor with another security token" "$(code -b "$dir/info" "$M/cpsess0000000000/home")" 303
call=/execute/Email/list_auto_responders?domain=wpone.example
is "a function works from the page" "$(code -b "$dir/info" "$M${at[info]}$call")" 200
for how in "without the security token:-b $dir/info $M$call" "without the session:$M${at[info]}$call" "with a wrong security token:-b $dir/info $M/cpsess0000000000$call" \
    "with only the password:-u info@wpone.example:$pass $M$call" "with the account's password:-u wpone:$main $M$call"; do
    # shellcheck disable=SC2086
    case $(code ${how#*:}) in 303|401|403|404) ok "not ${how%%:*}" ;; *) no "not ${how%%:*}" "$(code ${how#*:})" ;; esac
done
token=$(one Tokens/create_full_access name=webmail | pick 'd["token"]')
case $(code -H "Authorization: cpanel wpone:$token" "$M$call") in 401|403|404) ok "nor with a token of the account" ;; *) no "nor with a token of the account" ;; esac
is "the session opens nothing on the customer's port" "$(code -b "$dir/info" "https://localhost:2083${at[info]}$call")" 403
for path in mailboxes files tokens ftp domains team databases cron json-api/cpanel execute/Email; do is "no page $path" "$(code -b "$dir/info" "$M${at[info]}/$path")" 404; done

echo "== what a mailbox learns about its account"
is "itself, where the mailboxes are listed" "$(box info Email/list_pops | pick '[b["login"] for b in d]')" "['info@wpone.example']"
is "and with sizes" "$(box info Email/list_pops_with_disk | pick '[b["login"] for b in d]')" "['info@wpone.example']"
is "no answer of the neighbour" "$(box info Email/list_auto_responders domain=wpone.example)" "[]"
is "no forwarder of the neighbour" "$(box info Email/list_forwarders domain=wpone.example)" "[]"
is "only the list that was handed over" "$(box info Email/list_lists | pick '[l["list"] for l in d]')" "['news@wpone.example']"
is "no delivery of the neighbour" "$(box info EmailTrack/search | grep -c 'other@wpone.example' || true)" 0
all=$(for f in Email/list_pops Email/list_pops_with_disk Email/list_forwarders Email/list_lists Email/list_mail_domains EmailTrack/search BoxTrapper/list_email_templates CPDAVD/list_users CCS/list_users Variables/get_user_information \
    Variables/get_session_information DomainInfo/list_domains Features/list_features Quota/get_quota_info ResourceUsage/get_usages Team/list_team Tokens/list; do box info $f domain=wpone.example email=info@wpone.example template=forced 2>&1 || true; done)
hasnt "nothing names the neighbour" "$(grep -v 'Mail::\|only' <<<"$all")" neighbour
hasnt "nor another account" "$all" wptwo

echo "== attacks from a mailbox"
other=other@wpone.example ann=ann@wptwo.example
attack() { local who=$1; shift; refused "$who cannot call $*" box "$who" "$@"; }
for to in $other $ann wpone; do
    d=${to#*@}; [ "$d" != "$to" ] || d=wpone.example
    attack info Email/passwd_pop email=$to domain=$d password=new-Secret-9
    attack info Email/edit_pop_quota email=$to domain=$d quota=0
    attack info Email/delete_pop email=$to domain=$d
    attack info Email/suspend_login email=$to
    attack info Email/get_auto_responder email=$to
    attack info Email/add_auto_responder email=$to domain=$d from=x subject=x body=x interval=1 start=0 stop=0 is_html=0
    attack info Email/delete_auto_responder email=$to
    attack info Email/add_forwarder domain=$d email=$to fwdopt=fwd fwdemail=thief@far.example
    attack info Email/list_filters account=$to
    attack info Email/store_filter account=$to filtername=x part1='$header_from:' match1=contains val1=a action1=deliver dest1=thief@far.example
    attack info Email/get_spam_settings account=$to
    attack info Email/add_spam_filter account=$to required_score=1
    attack info Email/dispatch_client_settings account=$to to=thief@far.example
    attack info Email/enable_mailbox_autocreate email=$to
    attack info Mailboxes/get_mailbox_status_list account=$to
    attack info Mailboxes/expunge_messages_for_mailbox_guid account=$to mailbox_guid=0123456789abcdef0123456789abcdef query=all
    attack info BoxTrapper/set_status email=$to enabled=1
    attack info BoxTrapper/list_queued_messages email=$to
    attack info BoxTrapper/get_configuration email=$to
    attack info CPDAVD/add_delegate delegator=$to delegatee=info@wpone.example calendar=calendar calname=x readonly=0
    attack info PanelKeelWebmail/forget_two_factor email=$to
done
attack info Email/delete_forwarder address=$other forwarder=$ann
attack info Email/add_forwarder domain=wpone.example email=info fwdopt=pipe pipefwd=/bin/sh
attack info Email/add_forwarder domain=wpone.example email=info fwdopt=system system=root
attack info Email/add_forwarder domain=wpone.example email=info fwdopt=blackhole
attack info Email/add_domain_forwarder domain=wpone.example destdomain=far.example
attack info Email/set_default_address domain=wpone.example fwdopt=fwd fwdemail=info@wpone.example
attack info Email/add_pop email=more password=more-Secret-1
attack info Email/add_list list=mine domain=wpone.example password=list-Secret-1
attack info Email/edit_pop_quota email=info domain=wpone.example quota=0
attack info Email/enable_spam_assassin
attack info Email/disable_spam_assassin
attack info Email/store_filter account=info@wpone.example filtername=x part1='$header_from:' match1=contains val1=a action1=pipe dest1=/bin/sh
for dest in /home/wpone/mail/wpone.example/other/ /home/wpone/public_html/x /home/wptwo/mail/ ../other/ /home/wpone/mail/wpone.example/info/../other/ /etc/passwd; do
    attack info Email/store_filter account=info@wpone.example filtername=x part1='$header_from:' match1=contains val1=a action1=save dest1=$dest
done
for f in "Fileman/list_files dir=/" "Fileman/get_file_content dir=/home/wpone file=.bash_profile" "Fileman/save_file_content dir=/home/wpone/public_html file=x.php content=x" \
    "Mysql/create_database name=wpone_x" "Ftp/add_ftp user=x pass=x-Secret-1" "Tokens/create_full_access name=x" "Tokens/list" "SSH/get_port" \
    "SubDomain/addsubdomain domain=x rootdomain=wpone.example" "DNS/parse_zone zone=wpone.example" "Team/add_team_user user=x password=x-Secret-1" \
    "ContactInformation/set_email_addresses address=thief@far.example password=$main" "UserManager/list_users" "Session/create_webmail_session_for_mail_user login=other domain=wpone.example" \
    "Session/create_webmail_session_for_self" "TwoFactorAuth/generate_user_configuration" "SSL/list_keys" "Backup/fullbackup_to_homedir" "Batch/strict command=[\"Tokens\",\"list\"]"; do
    # shellcheck disable=SC2086
    attack info $f
done
# The functions of the other modules may answer about the caller only.
hasnt "the lists of a stranger" "$(box info PanelKeelLists/list_members list=team@wpone.example 2>&1 || true)" '"members"'
attack info PanelKeelLists/add_members list=team@wpone.example address=x@far.example how=silent
attack info Email/delete_list list=news@wpone.example
attack info Email/passwd_list list=news@wpone.example password=thief-Secret-1
attack info Email/add_mailman_delegates list=news@wpone.example delegates=$other
attack info Email/export_lists
attack ann PanelKeelLists/list_members list=news@wpone.example
attack ann Email/get_auto_responder email=info@wpone.example
good "the list that was handed over takes members" box info PanelKeelLists/add_members list=news@wpone.example address=joe@far.example how=silent
# The main mailbox has the password of the account, but its pages are not the account's.
attack main Email/list_filters account=wpone
attack main Email/add_forwarder domain=wpone.example email=wpone fwdopt=fwd fwdemail=thief@far.example
attack main Email/passwd_pop email=other domain=wpone.example password=new-Secret-9
attack main Fileman/list_files dir=/
attack main PanelKeelWebmail/change_password password=$main new_password=new-Secret-9
is "it sees itself only" "$(box main Email/list_pops_with_disk email=wpone | pick '[b["login"] for b in d]')" "['wpone']"
is "nothing of the neighbour changed" "$(one Email/list_forwarders domain=wpone.example | pick '[(f["dest"], f["forward"]) for f in d]')" "[('other@wpone.example', 'ann@wptwo.example')]"
is "nor its filters" "$(one Email/list_filters account=$other | pick '[f["filtername"] for f in d]')" "['neighbour-filter']"
has "nor its password" "$(inbox $other other-Secret-1)" neighbour-letter

fi
if [ "${PART:-browser}" = browser ]; then
echo "== in a browser"
BIN=$bin DIR=$dir SHOTS=${SHOTS:-} timeout 400 node tests/webmail-pages.mjs 9>&- || failed=1

echo "== what came of it"
good "somebody writes" send -T info@wpone.example -f joe@out.example -F joe@out.example -s written-after info@wpone.example
soon "the forwarder of the page works" "RCPT TO:<phone@out.example>" world
soon "so does the automatic answer" "I am away" world
good "and to sort it" send -T info@wpone.example -s offer-to-sort info@wpone.example
soon "the filter of the page works" offer-to-sort inbox info@wpone.example new-Secret-2 INBOX.Shop.Offers
has "the old password is gone" "$(inbox info@wpone.example $pass || true)" refused
fi
is "its files belong to the account" "$(find /home/wpone/mail -not -user wpone | head -3)" ""
hasnt "no secret in the logs" "$(cat "$dir"/*.log /var/log/exim4/mainlog)" "-Secret-"
[ $failed = 0 ] && echo "all tests of the pages of webmail passed" || exit 1
