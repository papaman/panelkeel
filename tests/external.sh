#!/bin/bash
# Signs in to REAL accounts with a stand-in OpenID provider and links them to other programs, and attacks both.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/external.sh [target/debug]
# Nothing leaves this machine: the provider is a small server on 127.0.0.1 with a certificate of its own.
set -euo pipefail
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
# Names of links are looked up with the machine's own DNS, so this script has one of its own.
own_dns "$0" "$@"
hostname host.example
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}") users="extone exttwo"
from=$(realpath "$(dirname "$0")")
# shellcheck source=tests/panel-with-web.sh
. "$from/panel-with-web.sh"
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the logs"; tail -n "${LINES_OF_LOG:-20}" "$dir"/*.log; }
    panel_stop; stop_watch; openid_stop; rm -rf "$dir"
}
stop_watch() { :; }
openid_stop() { :; }
trap finish EXIT
# The helper must reach the stand-in, and trust its certificate.
unset HTTPS_PROXY HTTP_PROXY ALL_PROXY https_proxy http_proxy all_proxy
# shellcheck source=tests/openid.sh
. "$from/openid.sh"
export CURL_CA_BUNDLE=$openid/cert.pem
# shellcheck source=tests/watch.sh
. "$from/watch.sh"
python3 -I "$watch_dir/zone-dns.py" "$dns_address" auth "$watch_zone" 2>>"$watch_dir/dns.log" 9>&- & watch_pids+=($!)
panel_start

openid_start

pw=Correct-Horse-7
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=$pw; done

echo "== the administrator sets it up"
door=(provider_id=acme service_name=cpaneld)
good "a provider" whm panelkeel_add_authentication_provider provider_id=acme name=Acme issuer=$issuer
bad "it cannot be on before it is set up" whm enable_authentication_provider "${door[@]}"
for s in cpaneld webmaild; do
    good "a client for $s" whm set_provider_client_configurations provider_id=acme service_name=$s 'configurations={"client_id":"panel","client_secret":"client-SECRET"}'
    good "$s is on" whm enable_authentication_provider provider_id=acme service_name=$s
done
is "nothing fails" "$(whm disable_failing_authentication_providers)" '{"payload": []}'
start=$(whm get_available_authentication_providers | python3 -c 'import json,sys; print(next(p["cpaneld_link"] for p in json.load(sys.stdin)["providers"] if p["id"]=="acme"))')
host=${start#https://}; host=${host%%:*}

# A browser with cookies of its own: `go ann ADDRESS [curl options]` leaves $dir/head and $dir/body and prints the status.
go() { local who=$1 to=$2; shift 2
    curl -sk -m 20 -o "$dir/body" -D "$dir/head" -w '%{http_code}' -b "$dir/$who.jar" -c "$dir/$who.jar" \
        --connect-to "$host:2083:127.0.0.1:20834" --connect-to "$host:2087:127.0.0.1:20874" --connect-to "$host:2096:127.0.0.1:20964" "$@" "$to" || true; }
place() { tr -d '\r' < "$dir/head" | sed -n 's/^[Ll]ocation: //p'; }
# Goes to the provider and stops before the way back, which it prints.
away() { : >"$dir/$1.jar"; go "$1" "${2:-$start}" >/dev/null; go "$1" "$(place)" >/dev/null; place; }
returned() { go "$1" "$(away "$1" "${2:-$start}")"; }
back=https://$host:2083/openid_connect_callback/acme

echo "== the first time"
go ann "https://$host:2083/login/" >/dev/null
has "the sign-in page has the button" "$(body)" 'href="/openid_connect/acme"'
go ann "https://$host:2083/sign-in-buttons.css" >/dev/null; has "with its colours" "$(body)" 'data-provider="acme"'
go ann "https://$host:2087/login/" >/dev/null; hasnt "but not where the provider is off" "$(body)" openid_connect
is "nor does it begin there" "$(go ann "https://$host:2087/openid_connect/acme")" 403
is "an unknown person" "$(returned ann)" 200
has "is asked for a password" "$(body)" 'action="/openid_connect_callback/acme"'
has "and sees who they are" "$(body)" ann@acme.example
is "a wrong password" "$(go ann $back -d user=extone -d pass=wrong)" 403
is "nothing is connected" "$(whm get_users_authn_linked_accounts)" '{"username_linked_accounts": []}'
is "a form from another site" "$(go ann $back -d user=extone -d pass=$pw -H 'Sec-Fetch-Site: cross-site')" 403
is "the right password" "$(go ann $back -d user=extone -d pass=$pw)" 303
has "opens the account" "$(place)" /cpsess
is "whose screen works" "$(go ann "https://$host:2083$(place)")" 200
has "it is connected" "$(uapi extone ExternalAuthentication/get_authn_links)" '"preferred_username": "ann@acme.example"'
is "and nobody else" "$(uapi exttwo ExternalAuthentication/get_authn_links)" "[]"

echo "== from then on"
is "no password is needed" "$(returned ann)" 303
has "and the account opens" "$(place)" /cpsess
is "really" "$(go ann "https://$host:2083$(place)")" 200
is "somebody else is still unknown" "$(is_now ben; returned ben)" 200
is_now ann
is "from another name of the server the browser is sent to the right one" "$(curl -sk -o /dev/null -w '%{http_code} %{redirect_url}' https://127.0.0.1:20834/openid_connect/acme)" "303 $start"

echo "== attacks on the sign-in"
address=$(away ann); : >"$dir/thief.jar"
is "the address of somebody's way back opens nothing for others" "$(go thief "$address")" 403
away thief >/dev/null
is "nor with an attempt of their own" "$(go thief "$address")" 403
address=$(away ann)
is "it works once" "$(go ann "$address")" 303
is "and not twice" "$(go ann "$address")" 403
for lie in none key old nonce aud; do
    is_now ann $lie
    is "a false token: $lie" "$(returned ann)" 403
    hasnt "gives no session: $lie" "$(cat "$dir/head")" cpsess
done
is_now ann
is "somebody else's account" "$(returned ben >/dev/null; go ben $back -d login=exttwo)" 403
is_now ben; returned ben >/dev/null
is "an unknown person names an account" "$(go ben $back -d login=extone)" 403
is_now ann
is "no provider with this name" "$(go ann "https://$host:2083/openid_connect/../etc" --path-as-is)" 404
good "the account is suspended" whm suspendacct user=extone
is "and does not open" "$(returned ann)" 200
hasnt "not at all" "$(cat "$dir/head")" cpsess
good "and open again" whm unsuspendacct user=extone
is "it opens" "$(returned ann)" 303

echo "== the second factor"
secret=$(uapi extone TwoFactorAuth/generate_user_configuration | python3 -c 'import json,sys; print(json.load(sys.stdin)["secret"])')
totp() { python3 -I -c 'import base64,hmac,struct,sys,time
s=sys.argv[1]; k=base64.b32decode(s+"="*(-len(s)%8)); h=hmac.new(k,struct.pack(">Q",int(time.time())//30+int(sys.argv[2])),"sha1").digest(); o=h[19]&15
print("%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000))' "$secret" "$1"; }
good "it is on" uapi extone TwoFactorAuth/set_user_configuration secret="$secret" tfa_token="$(totp 0)"
is "the provider alone opens nothing" "$(returned ann)" 200
has "a code is asked" "$(body)" 'name="ticket"'
ticket=$(sed -n 's/.*name="ticket" value="\([^"]*\)".*/\1/p' "$dir/body")
is "a wrong code" "$(go ann "https://$host:2083/login/" -d ticket="$ticket" -d code=000000)" 403
is "the right one" "$(go ann "https://$host:2083/login/" -d ticket="$ticket" -d code="$(totp 1)")" 303
good "it is off" uapi extone TwoFactorAuth/remove_user_configuration

echo "== links to other programs"
site=$(getent passwd extone | cut -d: -f6)/public_html
as extone sh -c "cat > '$site/billing.php'" <<'P'
<?php file_put_contents(__DIR__ . "/asked", json_encode($_POST));
$again = $_POST["context"] ?? "";
echo $again === "wait" ? '{"retry": 5}' : json_encode(["redirect_url" => "https://billing.example/in?once=" . $_POST["user"]]);
P
link=(user=exttwo app=billing implements=billing label=Bills subscriber_unique_id=7 token=link-SECRET)
good "a link" whm create_integration_link "${link[@]}" autologin_token_url=http://extone.example/billing.php
: >"$dir/two.jar"; go two "https://$host:2083/login/" -d user=exttwo -d pass=$pw >/dev/null
session=$(place | cut -d/ -f2); page=https://$host:2083/$session/frontend/jupiter/integration/index.html
go two "https://$host:2083/$session/" >/dev/null; has "the customer's menu has it" "$(body)" "integration/index.html?app=billing"
is "it opens" "$(go two "$page?app=billing")" 303
is "the other program, signed in" "$(place)" "https://billing.example/in?once=exttwo"
has "which got the token" "$(cat "$site/asked")" '"token":"link-SECRET"'
is "it can ask for time" "$(go two "$page?app=billing&context=wait")" 200
has "and the browser tries again" "$(tr -d '\r' <"$dir/head")" "refresh: 5; url=?app=billing&attempt=2&context=wait"
is "but not for ever" "$(go two "$page?app=billing&context=wait&attempt=3")" 503
is "nobody opens it without a session" "$(curl -sk -o /dev/null -w '%{http_code}' "$customer/$session/frontend/jupiter/integration/index.html?app=billing")" 303
for inside in http://127.0.0.1:20990/ http://127.0.0.1:20824/ "$issuer/keys" http://10.0.0.1/ http://169.254.169.254/latest/ http://localhost/ http://2130706433/; do
    good "a link to $inside" whm create_integration_link "${link[@]}" autologin_token_url="$inside"
    is "leads nowhere" "$(go two "$page?app=billing")" 503
done
bad "a link to a file" whm create_integration_link "${link[@]}" url=file:///etc/passwd
bad "the customer cannot read the token" from exttwo ExternalAuthentication/remove_authn_link provider=billing subject_unique_identifier=7

echo "== the end"
good "the provider goes" whm panelkeel_remove_authentication_provider provider_id=acme
is "with all links" "$(whm get_users_authn_linked_accounts)" '{"username_linked_accounts": []}'
is "and opens nothing" "$(go ann "$start")" 403
found=$(grep -l "SECRET\|openid_connect_callback/acme?" "$dir"/broker.log "$dir"/web.log 2>/dev/null || true)
is "no secret is in a log" "$found" ""
is "the state is only for root" "$(stat -c %a "$dir/state/state.json")" 600
[ $failed = 0 ] && echo "ALL OK"
exit $failed
