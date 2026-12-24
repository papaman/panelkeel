#!/bin/bash
# Uses the billing module on REAL accounts over HTTPS: order, suspend, change, open, remove.
# The billing system itself does not take part; tests/whmcs.php stands in for it.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/whmcs.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
# "whone" is a customer, "whres" a reseller with the customers "wha" and "whb".
users="wha whb whres whone"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
pids=()
finish() {
    for u in $users; do ! getent passwd $u >/dev/null || "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || kill "${pids[@]}" 2>/dev/null || true
    for u in $users; do ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true; done
    rm -rf "$dir"
}
trap finish EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
    -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
pin=sha256//$(openssl x509 -in "$dir/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
nobody=$(id -u nobody); chown nobody "$dir/key.pem"
install -m 755 "$bin/panelkeel-web" "$bin/whmapi1" "$dir/"
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_WEB_UID=$nobody PANELKEEL_SHARED_IP=192.0.2.10
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
for _ in $(seq 50); do [ -S "$PANELKEEL_SOCKET" ] && break; sleep 0.1; done
env PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20871 PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20831 PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20861 PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20821 PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20851 \
    PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20961 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20951 \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20781 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20771 PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20801 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20791 \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & pids+=($!)
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/20871) 2>/dev/null && break; sleep 0.1; done

failed=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1: $2"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "[$3] is not in [$2]"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else bad "$1" "[$3] is in [$2]"; fi; }
get() { python3 -c 'import json,sys
v=json.load(sys.stdin)
for k in sys.argv[1].split("."): v=v[int(k)] if isinstance(v,list) else v[k]
print(v if isinstance(v,str) else json.dumps(v,ensure_ascii=False))' "$1"; }
whm() { "$bin/whmapi1" --output=json "$@"; }

# module FUNCTION [NAME=VALUE...]: the parameters of a service, changed by the given ones.
module() {
    local function=$1; shift
    python3 - "$@" <<P | php -d curl.cainfo="${ca-$dir/cert.pem}" "$here/whmcs.php" "$here/../integrations/whmcs/modules/servers/panelkeel/panelkeel.php" "$function" 2>&1 | tee -a "$dir/module.log"
import json, sys
p = {"serverid": 7, "serverhostname": "localhost", "serverip": "127.0.0.1", "serverport": "20871", "serversecure": True,
     "serverusername": "root", "serverpassword": "", "serveraccesshash": "$token", "producttype": "hostingaccount",
     "username": "whone", "domain": "whone.example", "password": "first Päss&1<x>", "configoption1": "small",
     "clientsdetails": {"email": "customer@whone.example"}}
p.update(a.split("=", 1) for a in sys.argv[1:])
print(json.dumps(p))
P
}
result() { module "$@" | get result; }
hash() { getent shadow whone | cut -d: -f2; }
info() { whm accountsummary user=whone | get "data.acct.0.$1"; }

echo "== the server"
whm addpkg name=small quota=100 >/dev/null
whm addpkg name="large size" quota=900 >/dev/null
rights="create-acct create-user-session kill-acct list-accts list-pkgs passwd suspend-acct upgrade-account"
acls=(); n=0; for r in $rights; do acls+=("acl-$((n++))=$r"); done
token=$(whm api_token_create token_name=billing "${acls[@]}" | get data.token)
sells=$(whm api_token_create token_name=resellers "${acls[@]}" acl-20=panelkeel-resellers acl-21=show-bandwidth | get data.token)
narrow=$(whm api_token_create token_name=narrow acl-0=list-accts | get data.token)
all=$(whm api_token_create token_name=all | get data.token)
# The privileges that the billing system's documents ask for. Tokens made after them must be possible.
documented="basic-whm-functions basic-system-info cpanel-api create-acct create-user-session suspend-acct upgrade-account kill-acct passwd acct-summary list-accts show-bandwidth cpanel-integration list-pkgs ns-config edit-mx manage-api-tokens ssl-gencrt viewglobalpackages edit-account"
acls=(); n=0; for r in $documented; do acls+=("acl-$((n++))=$r"); done
is "a token with the documented privileges" "$(whm api_token_create token_name=documented "${acls[@]}" | get metadata.result)" 1

is "the connection works" "$(result TestConnection | get success)" true
has "a wrong token" "$(result TestConnection serveraccesshash=WRONG)" "does not accept the API token"
has "missing privileges are named" "$(result TestConnection serveraccesshash="$narrow")" "create-acct, create-user-session, kill-acct"
has "no token" "$(result TestConnection serveraccesshash=)" "no API token"
has "no encryption" "$(result TestConnection serversecure=)" "Turn on the secure connection"
has "an unknown certificate is refused" "$(ca=/etc/ssl/certs/ca-certificates.crt result TestConnection)" "No connection"
is "unless its key is known" "$(ca=/etc/ssl/certs/ca-certificates.crt result TestConnection serveraccesshash="$token $pin" | get success)" true
has "another key is refused" "$(result TestConnection serveraccesshash="$token sha256//$(printf %032d 0 | base64)")" "No connection"
is "the packages to choose from" "$(result Packages | get 'large size')" "large size"

echo "== an order"
has "an unknown package" "$(result CreateAccount configoption1=none)" "none"
has "no package" "$(result CreateAccount configoption1=)" "Choose a package"
! getent passwd whone >/dev/null && ok "nothing was created" || bad "nothing was created" "whone exists"
is "create" "$(result CreateAccount)" success
is "with the package" "$(info plan)" small
is "and the customer's address" "$(info email)" customer@whone.example
has "a second time" "$(result CreateAccount)" "“whone” is already in use"

echo "== while it runs"
is "suspend" "$(result SuspendAccount suspendreason='Overdue <b>')" success
is "with the reason" "$(info suspendreason)" "Overdue <b>"
is "suspended in the comparison" "$(result ListAccounts | get accounts.0.status)" Suspended
is "unsuspend" "$(result UnsuspendAccount)" success
before=$(hash)
is "a new password" "$(result ChangePassword password='second Päss&2')" success
[ "$(hash)" != "$before" ] && ok "is another one" || bad "is another one" "the hash did not change"
is "a larger package" "$(result ChangePackage configoption1='large size')" success
is "counts" "$(info disklimit)" 900
echo '{"traffic":{"days":{"whone.example":{"'"$(date +%Y-%m)"'-01":5242880,"2001-01-01":99999999}}}}' >"$dir/whone.json"
install -D -m 600 "$dir/whone.json" "$dir/state/statistics/whone.json"
row=$(module UsageUpdate)
is "an older token goes on filling the disk space" "$(get rows.0.disklimit <<<"$row") $(grep -c bwusage <<<"$row")" "900 0"
has "and the log says what is missing" "$(get log.0 <<<"$row")" "show-bandwidth"
whm limitbw user=whone bwlimit=2000 >/dev/null
row=$(module UsageUpdate serveraccesshash="$sells")
is "traffic of this month, and its limit" "$(get rows.0.bwusage <<<"$row") $(get rows.0.bwlimit <<<"$row") $(get log <<<"$row")" "5 2000 []"
is "usage goes to the service of this server" "$(get rows.0.table <<<"$row") $(get rows.0.server <<<"$row") $(get rows.0.username <<<"$row") $(get rows.0.disklimit <<<"$row")" "tblhosting 7 whone 900"
list=$(result ListAccounts)
is "the comparison" "$(get accounts.0.uniqueIdentifier <<<"$list") $(get accounts.0.domain <<<"$list") $(get accounts.0.product <<<"$list") $(get accounts.0.status <<<"$list")" "whone whone.example large size Active"

echo "== open the panel"
open() { curl -s --noproxy '*' --cacert "$dir/cert.pem" --connect-to localhost:2083:127.0.0.1:20831 --connect-to localhost:2087:127.0.0.1:20871 -L -c "$dir/jar" -b "$dir/jar" "$1"; }
said=$(module ServiceSingleSignOn); url=$(get result.redirectTo <<<"$said")
has "a customer's address" "$url" "https://localhost:2083/cpsess"
has "opens the customer's panel" "$(open "$url")" "whone.example"
is "and is not logged" "$(get log <<<"$said")" "[]"
is "the customer's page has the button" "$(result ClientArea serviceid=7 | get vars.panelkeel_address)" "clientarea.php?action=productdetails&id=7&dosinglesignon=1"
is "with a template that exists" "$(ls "$here/../integrations/whmcs/modules/servers/panelkeel/$(result ClientArea | get templatefile).tpl" | wc -l)" 1
is "but not while it is suspended" "$(result ClientArea status=Suspended)" ""
has "the home page has it too" "$(result CustomActions | get 0.answer.redirectTo)" "https://localhost:2083/cpsess"
has "a limited token does not open the server" "$(result AdminSingleSignOn)" '"success": false'
rm -f "$dir/jar"
has "one with all privileges does" "$(open "$(result AdminSingleSignOn serveraccesshash="$all" | get redirectTo)")" "<h1"
has "no account" "$(result ServiceSingleSignOn username=)" "no user name"

echo "== a reseller"
# reseller FUNCTION [NAME=VALUE...]: a service of the type for resellers.
reseller() { module "$1" serveraccesshash="$sells" producttype=reselleraccount username=whres domain=whres.example password='re Päss&5' \
    configoption2=sold configoption3=2 configoption4=5000 configoption5=70000 "${@:2}"; }
rr() { reseller "$@" | get result; }
there() { getent passwd "$1" >/dev/null && echo yes || echo no; }
whm saveacllist acllist=sold acl-create-acct=1 acl-list-accts=1 acl-suspend-acct=1 acl-list-pkgs=1 acl-viewglobalpackages=1 acl-kill-acct=1 acl-passwd=1 >/dev/null
whm saveacllist acllist=root acl-all=1 >/dev/null
is "the lists to choose from" "$(rr PrivilegeLists | get sold)" sold
is "an older token has none" "$(result PrivilegeLists)" '{"": "None"}'
has "an older token makes no reseller" "$(rr CreateAccount serveraccesshash="$token")" "panelkeel-resellers"
has "no list" "$(rr CreateAccount configoption2=)" "Choose a list"
has "an unknown list" "$(rr CreateAccount configoption2=none)" "“none”"
has "half of the limits" "$(rr CreateAccount configoption5=)" "both the disk space and the traffic"
has "a limit of 0" "$(rr CreateAccount configoption3=0)" "above 0"
is "nothing was created" "$(there whres)" no
has "a list with all privileges" "$(rr CreateAccount configoption2=root)" "“all” privilege that this function needs. The account was removed again."
is "is not left half finished" "$(there whres)" no
is "create" "$(rr CreateAccount)" success
own() { whm panelkeel_reseller user=whres | get "data.reseller.$1"; }
is "with the privileges of the list" "$(own privileges)" '["create-acct", "kill-acct", "list-accts", "list-pkgs", "passwd", "suspend-acct", "viewglobalpackages"]'
is "and the limits" "$(own account_limit) $(own resources.disk_mb) $(own resources.bandwidth_mb) $(own resources.oversell_disk)" "2 5000 70000 0"
as_reseller() { curl -s --noproxy '*' --cacert "$dir/cert.pem" -u 'whres:re Päss&5' --data-urlencode api.version=1 "${@:2}" "https://localhost:20871/json-api/$1"; }
for u in wha whb; do is "the reseller makes $u" "$(as_reseller createacct -d username=$u -d domain=$u.example -d password=Cust0mer-pw -d plan=small -d bwlimit=30000 | get metadata.result)" 1; done
has "but no third one" "$(as_reseller createacct -d username=whc -d domain=whc.example -d password=Cust0mer-pw -d plan=small -d bwlimit=30000)" "highest number of accounts"

for u in whres wha; do
    echo '{"traffic":{"days":{"'$u.example'":{"'"$(date +%Y-%m)"'-01":3145728}}}}' >"$dir/$u.json"
    install -m 600 "$dir/$u.json" "$dir/state/statistics/$u.json"
done
usage=$(reseller UsageUpdate | python3 -c 'import json,sys
print(*[(r["username"], r["disklimit"], r["bwusage"], r["bwlimit"]) for r in json.load(sys.stdin)["rows"] if r["username"] in ("whres", "wha")])')
is "the reseller uses what all use" "$usage" "('wha', 100, 3, 30000) ('whres', 5100, 6, 1118576)"
is "the comparison leaves the customers out" "$(rr ListAccounts | python3 -c 'import json,sys; print(*[a["username"] for a in json.load(sys.stdin)["accounts"]])')" "whone whres"
rm -f "$dir/jar"
url=$(rr ServiceSingleSignOn | get redirectTo)
has "the button opens the server's side" "$url" "https://localhost:2087/cpsess"
has "as the reseller" "$(open "$url" >/dev/null; curl -s --noproxy '*' --cacert "$dir/cert.pem" --connect-to localhost:2087:127.0.0.1:20871 -b "$dir/jar" "${url%%/login/*}/json-api/listaccts?api.version=1&want=user" | grep -o '"wh[a-z]*"' | tr '\n' ' ')" '"wha" "whb"'
has "the other button the own account" "$(rr OpenAccount | get redirectTo)" "https://localhost:2083/cpsess"
is "the page has both" "$(rr ClientArea serviceid=7 | get vars | grep -o 'dosinglesignon=1[^"]*' | tr '\n' ' ')" "dosinglesignon=1&panelkeel=account dosinglesignon=1 "
has "and the home page" "$(rr CustomActions | get 0.label) $(rr CustomActions | get 1.label)" "Manage your customers Open the hosting panel"

state() { local u; for u in whres wha whb; do whm accountsummary user=$u | get data.acct.0.suspended; done | tr '\n' ' '; }
as_reseller suspendacct -d user=whb --data-urlencode 'reason=Overdue' >/dev/null
is "suspend" "$(rr SuspendAccount suspendreason=Overdue)" success
is "reaches the customers" "$(state)" "1 1 1 "
has "a suspended reseller is out" "$(rr ServiceSingleSignOn)" '"success": false'
is "unsuspend" "$(rr UnsuspendAccount)" success
is "leaves the customer closed whom the reseller had suspended" "$(state)" "0 0 1 "
as_reseller unsuspendacct -d user=whb >/dev/null
is "a new password" "$(rr ChangePassword password='re Päss&5')" success
is "a larger product" "$(rr ChangePackage configoption1='large size' configoption3=9 configoption4= configoption5=)" success
is "counts" "$(own account_limit) $(own resources) $(whm accountsummary user=whres | get data.acct.0.plan)" "9 null large size"
has "to a product for hosting" "$(module ChangePackage serveraccesshash="$sells" username=whres | get result)" "is a reseller on the server"

echo "== a token without all privileges, and a reseller who has them"
whm setacls reseller=whres acl-all=1 >/dev/null
for try in "ChangePassword password=stolen-Password1" ServiceSingleSignOn OpenAccount SuspendAccount TerminateAccount ChangePackage "TerminateAccount configoption7=on"; do
    has "refused: $try" "$(rr $try)" "“all” privilege"
done
is "all are still there" "$(there whres) $(there wha) $(there whb) $(state)" "yes yes yes 0 0 0 "
whm setacls reseller=whres acllist=sold >/dev/null

echo "== the end of a reseller"
has "with customers, nothing is removed" "$(rr TerminateAccount)" "owns 2 other accounts"
has "nor by a hosting product with that setting" "$(module TerminateAccount username=whres configoption7=on | get result)" "owns 2 other accounts"
has "nor when the domain is another one" "$(rr TerminateAccount configoption7=on domain=other.example)" "Nothing was removed"
has "nor without a name" "$(rr TerminateAccount configoption7=on username=)" "no user name"
is "all are still there" "$(there whres) $(there wha) $(there whb)" "yes yes yes"
is "with the setting, all are" "$(rr TerminateAccount configoption7=on)" success
is "gone, and nobody else" "$(there whres) $(there wha) $(there whb) $(there whone)" "no no no yes"
has "a second time says why" "$(rr TerminateAccount configoption7=on)" "does not exist"
# One that became a reseller by a change of the product, without customers.
module CreateAccount username=whres domain=whres.example >/dev/null
is "a hosting account becomes a reseller" "$(rr ChangePackage) $(own account_limit)" "success 2"
is "and goes without the setting" "$(rr TerminateAccount) $(there whres)" "success no"

echo "== the end"
is "without a name nothing is removed" "$(result TerminateAccount username=)" "The service has no user name."
has "nor the server's own user" "$(result TerminateAccount username=root)" "does not exist"
is "remove" "$(result TerminateAccount)" success
! getent passwd whone >/dev/null && ok "it is gone" || bad "it is gone" "whone exists"
has "a second time says why" "$(result TerminateAccount)" "does not exist"
logged=$(python3 -c 'import json,sys
for l in sys.stdin:
    if l.startswith("{"): print("\n".join(json.loads(l)["log"]))' <"$dir/module.log")
has "the module log has the calls" "$logged" "panelkeel CreateAccount"
for secret in "$token" "$sells" "$all" "first Päss" "second Päss" "re Päss"; do lacks "no secret in the module log" "$logged" "$secret"; done
[ $failed = 0 ] && echo "all checks passed" || { tail -n 20 "$dir"/*.log; exit 1; }
