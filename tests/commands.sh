#!/bin/bash
# Runs the commands and the administrator's scripts on REAL accounts, and attacks them as a customer.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/commands.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
own_dns "$0" "$@"
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
. tests/gate.sh
users=(cmdone cmdtwo)
for u in "${users[@]}"; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
for p in /usr/local/cpanel /scripts; do [ ! -e $p ] && [ ! -L $p ] || { echo "$p already exists" >&2; exit 1; }; done
mail_is_free
id panelkeel-function >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-function
# Customers must reach the programs, which the repository may not allow.
dir=$(mktemp -d); chmod 755 "$dir"; mkdir "$dir/run" "$dir/bin"
install -m 0755 "$bin"/{whmapi1,uapi,cpapi2,panelkeel-scripts,panelkeel-broker,panelkeel-function,panelkeel-files} "$dir/bin/"
export PANELKEEL_SOCKET=$dir/run/broker.sock PANELKEEL_USER_SOCKET=$dir/run/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
PANELKEEL_FUNCTION_UID=$(id -u panelkeel-function); export PANELKEEL_FUNCTION_UID
broker="" failed=0
finish() {
    [ $? = 0 ] || tail -n 20 "$dir"/*.log >&2 || true
    for u in "${users[@]}"; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ -z "$broker" ] || kill "$broker" 2>/dev/null || true
    stop_gate
    mail_stop
    # Only what this test made: neither of them existed before.
    rm -rf /usr/local/cpanel; rm -f /scripts
    rm -rf "$dir"
}
trap finish EXIT
# Mailboxes need a mail server.
mail_start >"$dir/mail.log" 2>&1
"$dir/bin/panelkeel-broker" 2>>"$dir/broker.log" 9>&- & broker=$!
for _ in $(seq 100); do [ -S "$PANELKEEL_USER_SOCKET" ] && break; sleep 0.1; done

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1: $2"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "[$2] lacks [$3]"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else bad "$1" "[$2] has [$3]"; fi; }
# Name, part of the text, then a command that must fail.
refused() { local name=$1 why=$2 out; shift 2; if out=$("$@" 2>&1 </dev/null); then bad "$name" "accepted: $out"; else has "$name" "$out" "$why"; fi; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@"; }
get() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }
whm() { "$bin/whmapi1" --output=json "$@"; }
account() { whm accountsummary user="$1" | get '["data"]["acct"][0]["'"$2"'"]'; }
# The last lines of a zone's records of one type: name and value.
zone() { whm dumpzone domain="$1" | python3 -c 'import json,sys; [print(r["name"], r.get("address") or r.get("txtdata")) for r in json.load(sys.stdin)["data"]["zone"] if r.get("type") == sys.argv[1]]' "$2"; }
S=/usr/local/cpanel/scripts B=/usr/local/cpanel/bin

echo "== Links"
sh -eu deploy/setup/90-commands.sh
is "every script has its link" "$(cd /usr/local/cpanel; find scripts bin -type l -lname '*/panelkeel-scripts' | sort)" "$("$bin/panelkeel-scripts" --list | sort)"
is "/scripts leads to the same place" "$(readlink /scripts)" "$S"
rm $S/wwwacct; echo mine >$S/wwwacct
has "a file of somebody else stays" "$(sh -eu deploy/setup/90-commands.sh 2>&1; cat $S/wwwacct)" "stays as it is
mine"
rm $S/wwwacct; sh -eu deploy/setup/90-commands.sh
# The links lead to installed programs. Here they lead to the ones under test.
find /usr/local/cpanel -type l -lname '*/panelkeel-scripts' -exec ln -sfn "$dir/bin/panelkeel-scripts" {} \;
for name in whmapi1 uapi cpapi2; do ln -sfn "$dir/bin/$name" $B/$name; done
is "whmapi1 at its documented place" "$($B/whmapi1 --output=json version | get '["metadata"]["result"]')" 1
for s in $("$bin/panelkeel-scripts" --list); do has "$s --help" "$("/usr/local/cpanel/$s" --help)" "Usage: ${s#*/} "; done

echo "== wwwacct"
refused "a wrong limit" "MAXFTP must be a whole number" /scripts/wwwacct cmdone.example cmdone luggage-123456 100 "" n y n lots
refused "an address of its own" "not available yet" /scripts/wwwacct cmdone.example cmdone luggage-123456 100 "" y
refused "no password" "Give the password" /scripts/wwwacct cmdone.example cmdone
is "nothing was created" "$(getent passwd cmdone)" ""
out=$(/scripts/wwwacct cmdone.example cmdone luggage-123456 123 jupiter n n n unlimited 4 6 8 10 512 n root default 10 0 default one@example.net y en n 10 2>"$dir/notes")
for line in "Domain: cmdone.example" "Ip: 127.0.0.1 (n)" "HasCgi: n" "UserName: cmdone" "PassWord: luggage-123456" "Quota: 123 MB" "Contact Email: one@example.net" "Package: default" "Language: en"; do has "it prints $line" "$out" "
$line
"; done
has "it names what had no effect" "$(cat "$dir/notes")" "Not applied by this version: USE_REGISTERED_NAMESERVERS, SPAMASSASSIN"
is "the limits are the account's" "$(account cmdone maxsql) $(account cmdone maxpop) $(account cmdone maxsub) $(account cmdone maxftp) $(account cmdone maxaddons) $(account cmdone disklimit)" "4 6 10 unlimited unlimited 123"
is "traffic is in megabytes" "$(whm modifyacct user=cmdone | get '["data"]["cpuser"]["BWLIMIT"]')" $((512 << 20))
out=$(echo "secret-luggage-9" | /scripts/wwwacct cmdtwo.example cmdtwo - 2>&1)
lacks "a password from standard input is not printed" "$out" secret-luggage
has "the account exists" "$out" "UserName: cmdtwo"
lacks "nor is it in the log" "$(cat "$dir/broker.log")" secret-luggage
refused "the same name again" "cmdone" /scripts/wwwacct other.example cmdone luggage-123456

echo "== suspendacct, unsuspendacct"
is "suspend" "$(/scripts/suspendacct cmdone "Failure to pay" disallow | tail -1)" "cmdone's account has been suspended"
is "with the reason" "$(account cmdone suspended) $(account cmdone suspendreason)" "1 Failure to pay"
refused "a second time" "already suspended" /scripts/suspendacct cmdone again
has "with --force" "$(/scripts/suspendacct cmdone "Another reason" --force)" "has been suspended"
is "the reason is new" "$(account cmdone suspended) $(account cmdone suspendreason)" "1 Another reason"
refused "a suspended customer has no commands" "" as cmdone $B/uapi Email list_pops
is "unsuspend" "$(/scripts/unsuspendacct cmdone | tail -1) $(account cmdone suspended)" "cmdone's account has been unsuspended 0"
refused "a reason without quotes" "Put the reason in quotes" /scripts/suspendacct cmdtwo did not pay
refused "disallow without a reason" "needs a reason" /scripts/suspendacct cmdtwo "" disallow
refused "an unknown option" "Unknown option" /scripts/suspendacct cmdtwo --froce
refused "a system user" "" /scripts/suspendacct root
is "the other account is open" "$(account cmdtwo suspended)" 0

echo "== modify_accounts, modify_packages"
/scripts/modify_accounts --theme=plain --users=cmdone >/dev/null
is "one account" "$(account cmdone theme) $(account cmdtwo theme)" "plain jupiter"
refused "one of two is missing" "1 of 2 failed" /scripts/modify_accounts --theme=other --users=nosuch,cmdtwo
is "the other is changed" "$(account cmdtwo theme)" other
/scripts/modify_accounts --theme=jupiter --all-users-from-reseller=root >/dev/null
is "all of root's" "$(account cmdone theme) $(account cmdtwo theme)" "jupiter jupiter"
refused "no choice" "exactly one way" /scripts/modify_accounts --theme=x
refused "two choices" "exactly one way" /scripts/modify_accounts --theme=x --all-users --users=cmdone
whm addpkg name=cmdpack quota=77 >/dev/null
/scripts/modify_packages --theme=plain --packages=cmdpack >/dev/null
is "a package keeps its limits" "$(whm getpkginfo pkg=cmdpack | get '["data"]["pkg"]["CPMOD"]') $(whm getpkginfo pkg=cmdpack | get '["data"]["pkg"]["QUOTA"]')" "plain 77"
refused "a missing package is not made" "no such package" /scripts/modify_packages --theme=x --packages=cmdnew
lacks "really not" "$(whm listpkgs)" cmdnew

echo "== SPF and DKIM"
spf() { zone "$1" TXT | grep 'v=spf1' | cut -d' ' -f2-; }
whm install_spf_records domain=cmdone.example record="v=spf1 include:example.net -all" >/dev/null
$B/spf_installer cmdone +ip4:192.0.2.0/24 >"$dir/out"
is "without overwrite the record stays" "$(spf cmdone.example)$(cat "$dir/out")" "v=spf1 include:example.net -all"
$B/spf_installer cmdone +ip4:192.0.2.0/24 0 1 1
is "preserve adds" "$(spf cmdone.example)" "v=spf1 include:example.net +a +mx +ip4:127.0.0.1 +ip4:192.0.2.0/24 -all"
$B/spf_installer cmdone "+mx,-all" 1 1 0
is "a complete policy replaces" "$(spf cmdone.example)" "v=spf1 +mx -all"
refused "a bad policy" "Failed to set up SPF for this user." $B/spf_installer cmdone "+ip4:192.0.2.1;x" 0 1 0
is "changes nothing" "$(spf cmdone.example)" "v=spf1 +mx -all"
refused "without -x" "Run it with -x" /scripts/enable_spf_dkim_globally
whm disable_dkim domain=cmdtwo.example >/dev/null
key=$(zone cmdone.example TXT | grep _domainkey)
/scripts/enable_spf_dkim_globally -x --user=cmdone --user=cmdtwo >/dev/null
is "what was missing is added" "$(spf cmdone.example)" "v=spf1 +mx +a +ip4:127.0.0.1 -all"
is "the DKIM record stays" "$(zone cmdone.example TXT | grep _domainkey)" "$key"
has "and is new where there was none" "$(zone cmdtwo.example TXT)" "default._domainkey"

echo "== swapip"
before=$(zone cmdone.example A | grep -c 127.0.0.1)
whm addzonerecord domain=cmdone.example name=ftp2.cmdone.example. type=A address=127.0.0.1 >/dev/null
out=$($B/swapip 127.0.0.1 192.0.2.7 192.0.2.8 cmdone.example)
is "all records in one change" "$out" "The system updated “$((before + 1))” entries."
is "none is left" "$(zone cmdone.example A | grep -c 127.0.0.1 || true)" 0
has "the domain has the new address" "$(zone cmdone.example A)" "cmdone.example. 192.0.2.7"
lacks "the other account's zone is untouched" "$(zone cmdtwo.example A)" 192.0.2
refused "again there is nothing to do" "No A record has the address" $B/swapip 127.0.0.1 192.0.2.7 192.0.2.8 cmdone.example
refused "no domains" "domains are missing" $B/swapip 127.0.0.1 192.0.2.7 192.0.2.8
refused "not an address" "not an IPv4 address" $B/swapip 127.0.0.1 example.net 192.0.2.8 cmdone.example

echo "== autossl_check, mailbox space"
refused "no choice" "either --user or --all" $B/autossl_check
refused "an unknown account" "" $B/autossl_check --user=nosuch
for m in a b; do "$bin/uapi" --user=cmdone Email add_pop email=$m domain=cmdone.example password=mail-box-1234 quota=5 >/dev/null; done
quota() { "$bin/uapi" --user=cmdone --output=json Email get_pop_quota email=$1 domain=cmdone.example | get '["result"]["data"]'; }
/scripts/update_existing_mail_quotas_for_account --user cmdone --quota 9 >/dev/null
is "every mailbox has the new space" "$(quota a) $(quota b)" "9 9"
/scripts/update_existing_mail_quotas_for_account --all 7 >/dev/null
is "the documented short form" "$(quota a) $(quota b)" "7 7"
refused "not a number" "whole number" /scripts/update_existing_mail_quotas_for_account --all --quota=-1

echo "== As a customer"
is "uapi acts for the caller" "$(as cmdone $B/uapi --output=json Variables get_user_information name=user | get '["result"]["data"]["user"]')" cmdone
is "cpapi2 too" "$(as cmdone $B/cpapi2 --output=json Email listpops | get '["cpanelresult"]["data"][1]["email"]')" a@cmdone.example
refused "another account by option" "only root can act" as cmdone $B/uapi --user=cmdtwo Email list_pops
refused "and in the older one" "only root can act" as cmdone $B/cpapi2 --user=cmdtwo Email listpops
for p in user=cmdtwo cpanel.user=cmdtwo cpanel_jsonapi_user=cmdtwo; do
    lacks "another account by $p" "$(as cmdtwo $B/cpapi2 --output=json Email listpops "${p/two/one}" 2>&1)" a@cmdone.example
done
has "another account's mailbox" "$(as cmdtwo $B/cpapi2 --output=json Email passwdpop domain=cmdone.example email=a password=stolen-pass-1 2>&1)" '"result":0'
has "another account's zone" "$(as cmdtwo $B/cpapi2 --output=json ZoneEdit fetchzone domain=cmdone.example 2>&1)" '"error"'
lacks "which shows nothing" "$(as cmdtwo $B/cpapi2 --output=json ZoneEdit fetchzone domain=cmdone.example 2>&1)" 192.0.2.7
has "a reset of the own zone" "$(as cmdone $B/cpapi2 --output=json ZoneEdit resetzone domain=cmdone.example)" '"status":1'
is "which brings the server's records back" "$(zone cmdone.example A | grep -c '^cmdone.example. 127.0.0.1')" 1
lacks "but not of another account's" "$(as cmdone $B/cpapi2 --output=json ZoneEdit resetzone domain=cmdtwo.example 2>&1)" '"status":1'
has "values that a customer's tools keep" "$(as cmdone $B/cpapi2 --output=json NVData set names=color color=blue; as cmdone $B/cpapi2 --output=json NVData get names=color)" blue
lacks "nobody else sees them" "$(as cmdtwo $B/cpapi2 --output=json NVData get names=color)" blue
has "whmapi1" "$(as cmdone $B/whmapi1 listaccts 2>/dev/null)" "result: 0"
lacks "which names no account" "$(as cmdone $B/whmapi1 listaccts 2>&1)" cmdtwo
refused "wwwacct" "" as cmdone /scripts/wwwacct mine.example cmdnew luggage-123456
refused "suspendacct" "" as cmdone /scripts/suspendacct cmdtwo
refused "removeacct" "" as cmdone /scripts/removeacct cmdtwo --force
refused "modify_accounts" "" as cmdone /scripts/modify_accounts --theme=x --all-users
refused "enable_spf_dkim_globally" "" as cmdone /scripts/enable_spf_dkim_globally -x
refused "spf_installer" "" as cmdone $B/spf_installer cmdtwo +all 1 1 0
refused "swapip" "" as cmdone $B/swapip 127.0.0.1 192.0.2.66 192.0.2.66 cmdtwo.example
refused "autossl_check" "" as cmdone $B/autossl_check --all
for s in "scripts/restartsrv_exim" "scripts/mass_change_php_setting ea-php81 ea-php83" "scripts/php_fpm_config --rebuild" "scripts/rebuildhttpdconf" \
    "bin/rebuild_phpconf --default=ea-php83" "bin/backup" "bin/backup_restore_manager delete_all_regardless" "scripts/manage_greylisting --export" \
    "scripts/modsec_vendor list" "scripts/cleandns" "bin/view_transfer t1" "scripts/transfer_accounts_as_root --host=127.0.0.1 --user=cmdtwo"; do
    # shellcheck disable=SC2086
    refused "$s" "" as cmdone /usr/local/cpanel/$s
done
refused "update_existing_mail_quotas_for_account" "" as cmdone /scripts/update_existing_mail_quotas_for_account --all 1
# A broker of the attacker's own is no help: it holds none of the server's accounts.
refused "through the customers' socket" "" as cmdone env PANELKEEL_SOCKET="$PANELKEEL_USER_SOCKET" /scripts/removeacct cmdtwo --force
is "the other account is as it was" "$(account cmdtwo suspended) $(account cmdtwo theme) $(quota a) $(zone cmdtwo.example A | grep -c 192.0.2.66 || true)" "0 jupiter 7 0"
as cmdone tee /home/cmdone/uapi >/dev/null <<<'echo run by root'
lacks "root does not run a file from the current folder" "$(cd /home/cmdone && $B/uapi --user=cmdtwo Variables get_user_information name=user)" "run by root"

echo "== removeacct"
refused "without an answer" "Nothing was removed" /scripts/removeacct cmdone
is "no" "$(echo n | /scripts/removeacct cmdone >/dev/null 2>&1 || getent passwd cmdone | cut -d: -f1)" cmdone
refused "an unknown account" "There is no account" /scripts/removeacct nosuch --force
has "yes" "$(echo y | /scripts/removeacct cmdone)" "cmdone account removed"
has "--force and --keepdns" "$(/scripts/removeacct cmdtwo --force --keepdns)" "cmdtwo account removed"
is "the zone is kept" "$(zone cmdtwo.example A | grep -c "^cmdtwo.example. 127.0.0.1" || true)" 1
is "the accounts are gone" "$(getent passwd "${users[@]}")$(ls -d /home/cmd{one,two} 2>/dev/null)" ""
[ $failed = 0 ] && echo "all checks passed" || exit 1
