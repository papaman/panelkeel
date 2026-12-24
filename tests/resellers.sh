#!/bin/bash
# Two resellers with REAL customers over HTTPS: what each may do, and every way to get at the other's.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/resellers.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
# "resone" and "restwo" are resellers. "resmine" is resone's customer, "restheir" is restwo's, "resroot" is root's.
users="resmine resnew resraceone resracetwo restheir resroot resone restwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
pids=()
finish() {
    for u in $users; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || { kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; }
    # If the panel could not remove an account: a PHP pool of a missing user would stop PHP for the whole machine.
    for u in $users; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    rm -rf "$dir"
}
trap finish EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
nobody=$(id -u nobody); chown nobody "$dir/key.pem"
# Outside the build folder, which other users may not be able to open.
install -m 755 "$bin/panelkeel-broker" "$bin/panelkeel-function" "$bin/panelkeel-web" "$bin/whmapi1" "$bin/uapi" "$dir/"
export PANELKEEL_WEB_UID=$nobody PANELKEEL_SHARED_IP=192.0.2.10
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json
"$dir/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
for _ in $(seq 50); do [ -S "$PANELKEEL_USER_SOCKET" ] && break; sleep 0.1; done
env PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20831 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20871 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20821 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20861 PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20851 \
    PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20961 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20951 \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20781 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20771 PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20801 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20791 \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & pids+=($!)
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/20861) 2>/dev/null && break; sleep 0.1; done

failed=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1: $2"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "[$3] is not in [$2]"; fi; }
web() { curl -s --noproxy '*' --cacert "$dir/cert.pem" --connect-to localhost:2083:127.0.0.1:20831 --connect-to localhost:2087:127.0.0.1:20871 "$@"; }
code() { web -o /dev/null -w '%{http_code}' "$@"; }
get() { python3 -c 'import json,sys
v=json.load(sys.stdin)
for k in sys.argv[1].split("."): v=v[int(k)] if isinstance(v,list) else v[k]
print(v if not isinstance(v,(dict,list)) else json.dumps(v))' "$1"; }
whm() { "$dir/whmapi1" --output=json "$@"; }
root() { whm "$@" | python3 -c 'import json,sys
m=json.load(sys.stdin)["metadata"]
if m["result"] != 1: sys.exit("root: " + m["reason"])'; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@"; }
C=https://localhost:2083 W=https://localhost:2087
# api WHO FUNCTION [NAME=VALUE...]: as a reseller, with the password. WHO can also be a header.
api() { local who=$1 f=$2; shift 2; local a=(); for p in "$@"; do a+=(--data-urlencode "$p"); done
        if [[ $who == *:\ * ]]; then a+=(-H "$who"); else a+=(-u "$who:$who-password"); fi
        web "${a[@]}" --data api.version=1 "$W/json-api/$f"; }
result() { api "$@" | get metadata.result; }
reason() { api "$@" | get metadata.reason; }
users_of() { api "$1" listaccts want=user | python3 -c 'import json,sys; print(*sorted(a["user"] for a in json.load(sys.stdin)["data"]["acct"]))'; }

everything=$(whm myprivs | python3 -c 'import json,sys
for a in json.load(sys.stdin)["data"]["privileges"][0]:
    if a not in ("all", "disallow-shell", "panelkeel-resellers"): print("acl-" + a + "=1")')
for u in resone restwo; do
    root createacct username=$u domain=$u.example password=$u-password reseller=1
    # Every privilege there is, except the one that makes a second root.
    root setacls reseller=$u $everything
done
root createacct username=resroot domain=resroot.example password=resroot-password

echo "== a reseller at work"
is "makes an account" "$(result resone createacct username=resmine domain=resmine.example password=resmine-password plan=default)" 1
is "which is a real one" "$(getent passwd resmine | cut -d: -f6)" /home/resmine
is "and belongs to the reseller" "$(whm accountsummary user=resmine | get data.acct.0.owner)" resone
is "the other one too" "$(result restwo createacct username=restheir domain=restheir.example password=restheir-password)" 1
is "each sees their own" "$(users_of resone) / $(users_of restwo)" "resmine / restheir"
is "root sees all" "$(whm listaccts want=user | grep -o '"user": *"[a-z]*"' | wc -l)" 5
is "suspends their own" "$(result resone suspendacct user=resmine reason=Overdue)" 1
has "for real" "$(getent shadow resmine)" "resmine:!"
is "and ends it" "$(result resone unsuspendacct user=resmine)" 1
url=$(api resone create_user_session user=resmine service=cpaneld preferred_domain=localhost | get data.url)
web -c "$dir/jar" -o /dev/null "$url"
is "opens their customer's panel" "$(web -b "$dir/jar" "${url%%/login/*}/execute/DomainInfo/list_domains" | get data.main_domain)" resmine.example
is "and uses its functions" "$(api resone uapi_cpanel cpanel.user=resmine cpanel.module=DomainInfo cpanel.function=list_domains | get data.uapi.data.main_domain)" resmine.example

echo "== attacks on other people's accounts"
# What must not change, whatever is tried.
picture() { { getent passwd; getent shadow; getent group; ls -lan /home
    whm listaccts; whm listresellers; whm listpkgs; whm get_featurelists; whm api_token_list
    for u in resone restwo; do whm panelkeel_reseller user=$u; done
    for z in resone restwo resmine restheir resroot; do whm dumpzone domain=$z.example; done; } | sed 's/"unix_startdate": *[0-9]*//g' | sha256sum; }
root addpkg name=restwo_big quota=500
root create_featurelist featurelist=restwo_list mysql=0
before=$(picture)
# USER and DOMAIN stand for the victim. The same line with a name that nobody has must be answered in the same words.
cat >"$dir/attacks" <<'T'
get_unique_recipient_count_per_sender_for_user user=USER start_time=1 end_time=2
accountsummary user=USER
accountsummary domain=DOMAIN
suspendacct user=USER
unsuspendacct user=USER
removeacct username=USER
passwd user=USER password=mine-now-1
modifyacct user=USER owner=resone
modifyacct user=USER domain=taken.example
modifyacct user=USER contactemail=me@resone.example
modifyacct user=USER newuser=resnew
changepackage user=USER pkg=default
editquota user=USER quota=1
limitbw user=USER bwlimit=1
create_user_session user=USER service=cpaneld
create_user_session user=USER service=whostmgrd
uapi_cpanel cpanel.user=USER cpanel.module=Tokens cpanel.function=list
uapi_cpanel cpanel.user=USER cpanel.module=Tokens cpanel.function=create_full_access name=x
uapi_cpanel cpanel.user=USER cpanel.module=DNS cpanel.function=parse_zone zone=DOMAIN
cpanel cpanel_jsonapi_user=USER cpanel_jsonapi_module=ZoneEdit cpanel_jsonapi_func=fetchzone cpanel_jsonapi_apiversion=2 domain=DOMAIN
dumpzone domain=DOMAIN
getzonerecord domain=DOMAIN line=1
addzonerecord domain=DOMAIN name=www2 type=A address=192.0.2.66 class=IN ttl=300
editzonerecord domain=DOMAIN line=9 type=A address=192.0.2.66
removezonerecord zone=DOMAIN line=9
resetzone domain=DOMAIN
killdns domain=DOMAIN
parse_dns_zone zone=DOMAIN
domainuserdata domain=DOMAIN
getdomainowner domain=DOMAIN
create_subdomain domain=x.DOMAIN document_root=public_html/x
delete_domain domain=DOMAIN
fetchsslinfo domain=DOMAIN
verify_user_has_feature user=USER feature=mysql
add_override_features_for_user user=USER features={"mysql":0}
get_users_features_settings user=USER feature=mysql
acctcounts user=USER
resellerstats user=USER
setupreseller user=USER makeowner=1
unsetupreseller user=USER
setacls reseller=USER acl-list-accts=1
setresellerlimits user=USER
setresellernameservers user=USER nameservers=ns1.resone.example
suspendreseller user=USER
unsuspendreseller user=USER
terminatereseller user=USER terminatereseller=1
panelkeel_reseller user=USER
T
python3 -I - "$dir" <<'P' || failed=1
# All lines against all victims, several at a time: the answers, not their order, count.
import base64, concurrent.futures as f, http.client, json, ssl, sys, urllib.parse
at = sys.argv[1]
trust = ssl.create_default_context(cafile=at + "/cert.pem")
head = {"Authorization": "Basic " + base64.b64encode(b"resone:resone-password").decode(), "Content-Type": "application/x-www-form-urlencoded", "Host": "localhost:2087"}
def ask(line, victim):
    name, *pairs = line.replace("USER", victim).replace("DOMAIN", victim + ".example").split()
    body = urllib.parse.urlencode([tuple(p.split("=", 1)) for p in pairs] + [("api.version", "1")])
    c = http.client.HTTPSConnection("localhost", 20871, context=trust, timeout=30)
    c.request("POST", "/json-api/" + name, body, head)
    text = c.getresponse().read().decode()
    return json.loads(text), text
lines = open(at + "/attacks").read().splitlines()
wrong = 0
with f.ThreadPoolExecutor(4) as pool:
    for line in lines:
        before = wrong
        missing = pool.submit(ask, line, "resnobody")
        for victim, sent in [(v, pool.submit(ask, line, v)) for v in ("restheir", "resroot", "restwo")]:
            (answer, text), (_, same) = sent.result(), missing.result()
            meta = answer.get("metadata", answer)
            # This one says that nobody owns the domain.
            if meta.get("result") == 1 and answer.get("data") != {"user": None} and not (line.startswith(("uapi_cpanel", "cpanel ")) and answer.get("data", {}).get("uapi", {}).get("status") == 0):
                print(f"FAIL allowed for {victim}: {line}: {text[:300]}"); wrong += 1
            elif text.replace(victim, "resnobody") != same:
                print(f"FAIL another answer for {victim} than for nobody: {line}: {text[:300]} / {same[:300]}"); wrong += 1
        if wrong == before: print("ok   refused, as for a name that nobody has:", line)
sys.exit(1 if wrong else 0)
P
for line in "createacct username=resnew domain=resnew.example owner=restwo" "createacct username=resnew domain=resnew.example owner=root" \
    "createacct username=resnew domain=resnew.example plan=restwo_big" "createacct username=resnew domain=resnew.example featurelist=restwo_list" \
    "createacct username=resnew domain=resnew.example reseller=1" "get_tweaksetting key=allowparkhostnamedomainsubdomains" "createacct username=resnew domain=restheir.example" \
    "createacct username=resnew domain=shop.restheir.example" "createacct username=resnew domain=resroot.example" \
    "modifyacct user=resmine owner=restwo" "modifyacct user=resmine domain=restheir.example" "changepackage user=resmine pkg=restwo_big" \
    "editpkg name=default quota=1" "killpkg pkgname=restwo_big" "delete_featurelist featurelist=restwo_list" \
    "update_featurelist featurelist=default mysql=0" "set_tweaksetting key=allowparkhostnamedomainsubdomains value=1" \
    "setacls reseller=resone acl-all=1" "setresellerlimits user=resone" "saveacllist acllist=x acl-all=1" "listresellers" \
    "create_user_session user=root service=whostmgrd" "passwd user=root password=mine-now-1" "removeacct username=root" \
    "set_nameservers nameservers=ns1.resone.example" "adddns domain=restheir.example ip=192.0.2.66" "adddns domain=x.restheir.example ip=192.0.2.66"; do
    is "refused: $line" "$(result resone $line)" 0
done
is "nothing has changed" "$(picture)" "$before"
# A name that is not theirs gets their own in front, so these make something new.
is "a package with the other's name is another package" "$(api resone editpkg name=restwo_big quota=1 | get data.pkg) $(whm getpkginfo pkg=restwo_big | get data.pkg.QUOTA)" "resone_restwo_big 500"
is "and so is a feature list" "$(result resone update_featurelist featurelist=restwo_list mysql=1) $(whm read_featurelist featurelist=restwo_list | get data.features.mysql)" "1 0"
for name in restheir resroot restwo; do is "zones of $name are not listed" "$(api resone listzones | grep -c "\"$name.example\"" || true)" 0; done

echo "== other ways in"
op() { echo '{"auth":"local_user","op":'"$1"'}'; }
cat >"$dir/ask.py" <<'P'
import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.settimeout(5); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n"); print(s.makefile().readline().strip())
except OSError as e: print(type(e).__name__)
P
ask() { as resone python3 -I "$dir/ask.py" "$@"; }
is "a reseller's program cannot reach the main socket" "$(ask "$PANELKEEL_SOCKET" "$(op '"privileges"')")" PermissionError
for op in '{"list_accounts":{"search":null}}' '{"session":{"list_tokens":{"user":"resmine"}}}'; do
    is "nor use operations on the open one: $op" "$(ask "$PANELKEEL_USER_SOCKET" "$(op "$op")")" '{"Err":"access_denied"}'
done
ask_for() { echo '{"function":{"older":false,"module":"'$1'","function":"'$2'","params":[]}}'; }
is "where its functions are for its own account" "$(ask "$PANELKEEL_USER_SOCKET" "$(ask_for DomainInfo list_domains)" | get Ok.data.main_domain)" resone.example
is "nor with the uapi command" "$(as resone "$dir/uapi" --user=resmine DomainInfo list_domains 2>&1)" "Error: only root can act for another account"
is "a customer is no reseller" "$(code -u resmine:resmine-password "$W/json-api/listaccts?api.version=1")" 403
is "the reseller's own panel is only its own" "$(web -u resone:resone-password "$C/execute/DomainInfo/list_domains?user=resmine" | get data.main_domain)" resone.example

echo "== tokens and sessions"
token=$(api resone api_token_create token_name=few acl-0=list-accts | get data.token); few="Authorization: whm resone:$token"
is "a token sees the reseller's accounts" "$(users_of "$few")" resmine
is "but does no more than it may" "$(result "$few" suspendacct user=resmine)" 0
is "and belongs to one reseller" "$(code -H "Authorization: whm restwo:$token" "$W/json-api/listaccts?api.version=1")" 403
is "nor to root" "$(code -H "Authorization: whm root:$token" "$W/json-api/listaccts?api.version=1")" 403
is "it cannot ask for everything" "$(result resone api_token_create token_name=all acl-0=all)" 0
whole=$(api resone api_token_create token_name=whole | get data.token); whole="Authorization: whm resone:$whole"
is "a token without a list has what the reseller has" "$(api "$whole" myprivs | get data.privileges.0.all) $(result "$whole" setacls reseller=resone acl-all=1)" "0 0"
is "others' tokens are not shown" "$(api restwo api_token_list | get data.tokens)" "{}"
form=$(web -c "$dir/jar2" -D - -o /dev/null --data-urlencode user=resone --data-urlencode pass=resone-password "$W/login/")
own=$W$(sed -n 's/\r$//; s/^location: \(.*\)\/$/\1/p' <<<"$form")
inside() { web -b "$dir/jar2" "$own/json-api/$1"; }
is "signed in with the form" "$(inside 'listaccts?api.version=1' | get data.acct.0.user)" resmine
root setacls reseller=resone acl-list-accts=1 acl-basic-whm-functions=1
is "a privilege that is taken away is gone at once" "$(inside 'suspendacct?api.version=1&user=resmine' | get metadata.result) $(result "$whole" suspendacct user=resmine)" "0 0"
page=$(web -b "$dir/jar2" "$own/accounts")
has "the page names the reseller" "$page" "Reseller resone"
is "a screen that is not allowed is not given" "$(web -b "$dir/jar2" "$own/zones" | grep -c 'zones\.js')" 0
root setacls reseller=resone $everything

echo "== limits"
root setresellerlimits user=resone enable_account_limit=1 account_limit=2
made=()
for u in resraceone resracetwo; do api resone createacct username=$u domain=$u.example password=$u-password plan=default >"$dir/$u" & made+=($!); done
wait "${made[@]}"
is "of two at the same moment only one fits" "$(($(get metadata.result <"$dir/resraceone") + $(get metadata.result <"$dir/resracetwo")))" 1
is "and there is one user more" "$(getent passwd resraceone resracetwo | wc -l)" 1
root setresellerlimits user=resone enable_resource_limits=1 diskspace_limit=21000 bandwidth_limit=900000000 enable_package_limits=1
is "a package that is not allowed" "$(result resone changepackage user=resmine pkg=default)" 0
root setresellerpackagelimit user=resone package=default allowed=1
is "is, once it is" "$(result resone changepackage user=resmine pkg=default)" 1
is "more space than the reseller has" "$(result resone editquota user=resmine quota=20000)" 0
is "unlimited space" "$(result resone editquota user=resmine quota=unlimited)" 0
root setresellerlimits user=resone

echo "== tools that are off"
is "an own list" "$(result resone create_featurelist featurelist=resone_small apitokens=1)" 1
is "a list without a tool" "$(result resone update_featurelist featurelist=resone_small apitokens=0 zoneedit=1)" 1
is "an own package" "$(result resone addpkg name=resone_small quota=100 featurelist=resone_small)" 1
is "for an own customer" "$(result resone changepackage user=resmine pkg=resone_small)" 1
off() { get errors.0; }
says="does not have this feature"
has "refused with the password" "$(web -u resmine:resmine-password "$C/execute/Tokens/list" | off)" "$says"
has "with the command" "$(as resmine "$dir/uapi" --output=json Tokens list | get result.errors.0)" "$says"
has "on the open socket" "$(as resmine python3 -I "$dir/ask.py" "$PANELKEEL_USER_SOCKET" "$(ask_for Tokens list)")" "$says"
has "for the reseller too" "$(api resone uapi_cpanel cpanel.user=resmine cpanel.module=Tokens cpanel.function=list | get data.uapi.errors.0)" "$says"
is "not for root" "$(whm uapi_cpanel cpanel.user=resmine cpanel.module=Tokens cpanel.function=list | get data.uapi.status)" 1
is "other tools stay" "$(web -u resmine:resmine-password "$C/execute/DNS/parse_zone?zone=resmine.example" | get status)" 1
is "an exception for one account" "$(result resone add_override_features_for_user user=resmine 'features={"apitokens":1}')" 1
is "turns it on" "$(web -u resmine:resmine-password "$C/execute/Tokens/list" | get status)" 1

echo "== the end of a reseller"
root suspendreseller user=resone reseller-only=1
is "a suspended reseller is out" "$(code -u resone:resone-password "$W/json-api/listaccts?api.version=1") $(code -H "$whole" "$W/json-api/listaccts?api.version=1") $(code -b "$dir/jar2" "$own/json-api/listaccts?api.version=1")" "403 403 403"
is "the customer is not" "$(code -u resmine:resmine-password "$C/execute/DomainInfo/list_domains")" 200
root unsuspendreseller user=resone reseller-only=1
is "back again" "$(code -H "$whole" "$W/json-api/listaccts?api.version=1")" 200
root unsetupreseller user=resone
is "without the status the door is closed" "$(code -u resone:resone-password "$W/json-api/listaccts?api.version=1") $(code -H "$whole" "$W/json-api/listaccts?api.version=1")" "403 403"
root setupreseller user=resone
is "a new reseller starts without the old privileges" "$(result resone suspendacct user=resmine)" 0
is "an owner is not removed before the customers" "$(whm removeacct username=resone | get metadata.result)" 0
root terminatereseller user=resone terminatereseller=1
is "all gone, for real" "$(getent passwd resone resmine resraceone resracetwo | wc -l) $(ls /home | grep -c '^res\(one\|mine\|race\)' || true)" "0 0"
is "and nobody else" "$(users_of restwo) $(getent passwd restheir resroot restwo | wc -l)" "restheir 3"

for secret in resone-password resmine-password "$token" "${whole##*:}"; do
    if grep -rqF -- "$secret" "$dir"/{broker,web}.log "$dir/state"; then bad "secrets in logs or state" "$secret"; fi
done
ok "looked for secrets in logs and state"
[ $failed = 0 ] && echo "all checks passed" || { tail -n 20 "$dir"/*.log; exit 1; }
