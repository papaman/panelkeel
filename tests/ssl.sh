#!/bin/bash
# Serves two REAL sites over HTTPS, attacks one from the other, and gets
# certificates from Pebble, Let's Encrypt's test server. Never contacts a real authority.
# Only for a throwaway machine: PANELKEEL_E2E=1 PEBBLE=/path/to/pebble tests/ssl.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
pebble=$(realpath "${PEBBLE:-$(command -v pebble || echo /missing)}")
[ -x "$pebble" ] || { echo "set PEBBLE to the program, see docs/parts/ssl.md" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
. "$(dirname "$0")/gate.sh"
for u in sslone ssltwo; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"; touch "$dir/began"; mkdir "$dir/run" "$dir/ca"
nobody=$(id -u nobody); agent=64321
export PANELKEEL_SOCKET=$dir/run/broker.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
export PANELKEEL_WEB_UID=$nobody PANELKEEL_AUTOSSL_UID=$agent PANELKEEL_AUTOSSL_SOCKET=$dir/run/autossl.sock
pids=() enabled=()
whm_json() { "$bin/whmapi1" --output=json "$@"; }
whm() { whm_json "$@" | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["reason"]); sys.exit(1-m["result"])'; }
field() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 40 "$dir/agent.log" "$dir/broker.log" >&2 || true
    for u in sslone ssltwo; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || kill "${pids[@]}" 2>/dev/null || true
    stop_gate
    if [ ${#enabled[@]} != 0 ]; then a2dismod -q -f "${enabled[@]}" >/dev/null; apache2ctl graceful; fi
    # What the server itself stored during this test: keys, requests, logs.
    [ ! -d /var/lib/panelkeel/ssl/system ] || find /var/lib/panelkeel/ssl/system -type f -newer "$dir/began" -delete
    rm -rf "$dir" /tmp/panelkeel-ssl-attack
}
trap finish EXIT
# Leaves the machine's Apache as it was.
for m in socache_shmcb ssl; do a2query -q -m $m >/dev/null 2>&1 || { a2enmod -q $m >/dev/null; enabled+=($m); }; done
[ ${#enabled[@]} = 0 ] || { apache2ctl graceful; sleep 1; }
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
for _ in $(seq 50); do [ -S "$PANELKEEL_SOCKET" ] && [ -S "$PANELKEEL_AUTOSSL_SOCKET" ] && break; sleep 0.1; done

failed=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1: $2"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "[$2] lacks [$3]"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else bad "$1" "[$2]"; fi; }
refused() { local name=$1 why=$2 out; shift 2; if out=$(whm "$@"); then bad "$name" "accepted"; else has "$name" "$out" "$why"; fi; }
tls() { local host=$1 path=$2; shift 2; curl -s --noproxy '*' --max-time 10 --resolve "$host:443:127.0.0.1" "$@" "https://$host$path"; }
plain() { local host=$1 path=$2; shift 2; curl -s --noproxy '*' --max-time 10 --resolve "$host:80:127.0.0.1" "$@" "http://$host$path"; }
served() { openssl s_client -connect 127.0.0.1:443 -servername "$1" </dev/null 2>/dev/null | openssl x509 -noout "${@:2}"; }
names() { served "$1" -ext subjectAltName | tail -1 | tr -d ' '; }
issuer() { served "$1" -issuer; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@"; }
write() { as "$1" tee "/home/$1/$2" >/dev/null; }
apache() { cat /run/apache2/apache2.pid; }
settle() { sleep 1; }

echo "== HTTPS from the start"
whm createacct username=sslone domain=sslone.example >/dev/null
whm createacct username=ssltwo domain=ssltwo.example >/dev/null
settle; first=$(apache)
echo one | write sslone public_html/index.html
echo two | write ssltwo public_html/index.html
is "page of the first site" "$(tls sslone.example / -k)" one
is "page of the second site" "$(tls www.ssltwo.example / -k)" two
is "certificate of the first site" "$(names sslone.example)" "DNS:sslone.example,DNS:www.sslone.example"
is "certificate of the second site" "$(names www.ssltwo.example)" "DNS:ssltwo.example,DNS:www.ssltwo.example"
is "unknown names get no customer's certificate" "$(names other.example)" "DNS:panelkeel-default.invalid"
is "unknown names get no customer's page" "$(tls other.example / -k -o /dev/null -w '%{http_code}') $(plain other.example / -o /dev/null -w '%{http_code}')" "404 404"
echo '<?php echo posix_getpwuid(posix_geteuid())["name"], " ", $_SERVER["HTTPS"] ?? "off";' | write sslone public_html/who.php
is "PHP over HTTPS" "$(tls sslone.example /who.php -k)" "sslone on"
is "old TLS versions are refused" "$(tls sslone.example / -k --tls-max 1.1 --ciphers DEFAULT@SECLEVEL=0 || echo refused)" refused
is "keys are for root only" "$(find /var/lib/panelkeel/ssl -type f ! -perm 600 -o ! -user root -o -type d ! -perm 700)" ""

echo "== Installing certificates"
( cd "$dir/ca"
  openssl req -x509 -newkey rsa:2048 -nodes -days 9 -subj "/CN=Test Root" -keyout root.key -out root.pem
  openssl req -newkey rsa:2048 -nodes -subj "/CN=Test Issuer" -keyout mid.key -out mid.csr
  openssl x509 -req -in mid.csr -CA root.pem -CAkey root.key -days 9 -extfile <(echo basicConstraints=critical,CA:TRUE) -out mid.pem
  issue() { # name, key options, subject alternative names, more options
      openssl req -newkey $2 -nodes -subj "/CN=x" -keyout $1.key -out $1.csr
      openssl x509 -req -in $1.csr -CA mid.pem -CAkey mid.key -extfile <(echo "subjectAltName=$3") -out $1.pem ${4:--days 5}
  }
  issue rsa rsa:2048 DNS:sslone.example,DNS:www.sslone.example
  issue ec "ec -pkeyopt ec_paramgen_curve:P-384" "DNS:*.ssltwo.example,DNS:ssltwo.example"
  issue weak rsa:1024 DNS:sslone.example
  issue old rsa:2048 DNS:sslone.example "-days -1"
  # A second certificate for the same key.
  openssl x509 -req -in ec.csr -CA mid.pem -CAkey mid.key -extfile <(echo subjectAltName=DNS:ssltwo.example) -days 4 -out again.pem
) 2>"$dir/openssl.log" || { cat "$dir/openssl.log"; exit 1; }
pem() { cat "$dir/ca/$1"; }
install() { local site=$1 crt=$2 key=$3; shift 3; whm installssl domain="$site.example" "crt=$(pem "$crt")" "key=$(pem "$key")" "$@"; }
has "RSA with chain" "$(install sslone rsa.pem rsa.key "cab=$(pem mid.pem)")" "is installed"
has "ECDSA P-384 with chain" "$(install ssltwo ec.pem ec.key "cab=$(pem mid.pem)")" "is installed"
settle
is "browsers accept the first" "$(tls sslone.example / --cacert "$dir/ca/root.pem")" one
is "browsers accept the second" "$(tls www.ssltwo.example / --cacert "$dir/ca/root.pem")" two
serial=$(served sslone.example -serial)
crt="crt=$(pem rsa.pem)"
refused "another key" "does not belong" installssl domain=sslone.example "$crt" "key=$(pem ec.key)"
refused "a certificate for another site" "not valid for" installssl domain=sslone.example "crt=$(pem ec.pem)" "key=$(pem ec.key)"
refused "an expired certificate" "expired" installssl domain=sslone.example "crt=$(pem old.pem)" "key=$(pem old.key)"
refused "a short key" "2048" installssl domain=sslone.example "crt=$(pem weak.pem)" "key=$(pem weak.key)"
refused "a wrong chain" "issuer" installssl domain=sslone.example "$crt" "key=$(pem rsa.key)" "cab=$(pem ec.pem)"
refused "a damaged certificate" "damaged" installssl domain=sslone.example "crt=$(printf -- '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n')" "key=$(pem rsa.key)"
is "the good certificate is still there" "$(served sslone.example -serial)" "$serial"
# Damages the stored key, so that only OpenSSL can notice before Apache does.
key=$(sed -n 's/.*SSLCertificateKeyFile "\(.*\)"/\1/p' /etc/apache2/panelkeel-sites/ssltwo.conf)
cp -p "$key" "$dir/key.saved"; echo broken > "$key"
before=$(served ssltwo.example -serial)
refused "a key that OpenSSL cannot load" "could not update the website" installssl domain=ssltwo.example "crt=$(pem again.pem)" "key=$(pem ec.key)" "cab=$(pem mid.pem)"
cp -p "$dir/key.saved" "$key"
is "Apache kept running with the old one" "$(served ssltwo.example -serial) $(apache)" "$before $first"
is "nothing is left of the failed one" "$(ls /var/lib/panelkeel/ssl/accounts/ssltwo/*.crt | wc -l) $(find /var/lib/panelkeel/ssl -name '*.new' -o -name '*.sock')" "1 "

echo "== Attacks between accounts"
onekey=$(sed -n 's/.*SSLCertificateKeyFile "\(.*\)"/\1/p' /etc/apache2/panelkeel-sites/sslone.conf)
cat <<P | write ssltwo public_html/read.php
<?php echo @file_get_contents("$onekey"), @shell_exec("cat $onekey /var/lib/panelkeel/ssl/default.key; ls -R /var/lib/panelkeel 2>/dev/null; grep -a KEY $dir/state/state.json");
echo @file_put_contents("/var/lib/panelkeel-challenges/x", "x") ? "WROTE" : "", @shell_exec("ls -l /var/lib/panelkeel-challenges/x 2>/dev/null");
P
is "PHP cannot read keys or publish challenges" "$(tls ssltwo.example /read.php -k)" ""
as ssltwo ln -s "$onekey" /home/ssltwo/public_html/key.txt
is "a link to a key" "$(tls ssltwo.example /key.txt -k -o /dev/null -w '%{http_code}')" 403
for rule in "Header set X-Key \"expr=%{file:$onekey}\"" "SSLCertificateFile $onekey" "SSLOptions +ExportCertData" "ErrorDocument 404 \"%{file:$onekey}\""; do
    echo "$rule" | write ssltwo public_html/.htaccess
    lacks ".htaccess: ${rule%% *}" "$(tls ssltwo.example /missing -k -i | tr -d '\0')" "PRIVATE KEY"
done
: | write ssltwo public_html/.htaccess
sock() { setpriv --reuid "$1" --regid "$1" --clear-groups python3 -I - "$2" "$3" <<'P' 2>&1
import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n"); print(s.makefile().readline().strip() or "closed")
except OSError as e: print("closed" if e.errno in (13, 32, 104) else e)
P
}
work='{"auth":"auto_ssl","op":{"ssl":{"agent":"next_work"}}}'
is "customers cannot reach the certificate socket" "$(sock "$(id -u ssltwo)" "$PANELKEEL_AUTOSSL_SOCKET" "$work")" closed
is "the certificate user cannot reach the main socket" "$(sock $agent "$PANELKEEL_SOCKET" "$work")" closed
is "the web user cannot act as the certificate user" "$(sock "$nobody" "$PANELKEEL_SOCKET" "$work")" '{"Err":"access_denied"}'
is "the certificate user cannot do anything else" "$(sock $agent "$PANELKEEL_AUTOSSL_SOCKET" '{"auth":"local_root","op":{"list_accounts":{"search":null}}}')$(sock $agent "$PANELKEEL_AUTOSSL_SOCKET" '{"auth":"auto_ssl","op":{"ssl":"host_parts"}}')" '{"Err":"access_denied"}{"Err":"access_denied"}'
is "root is not the certificate user" "$(sock 0 "$PANELKEEL_AUTOSSL_SOCKET" "$work")" closed

echo "== Suspension"
whm suspendacct user=ssltwo reason=test >/dev/null; settle
is "suspended on both ports" "$(tls ssltwo.example / -k -o /dev/null -w '%{http_code}') $(plain ssltwo.example / -o /dev/null -w '%{http_code}')" "503 503"
is "with its own certificate" "$(served ssltwo.example -serial)" "$before"
whm unsuspendacct user=ssltwo >/dev/null; settle
is "site returns" "$(tls ssltwo.example / -k)" two

echo "== Automatic certificates from Pebble"
( cd "$dir/ca"
  openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout acme.key -out acme.csr
  openssl x509 -req -in acme.csr -CA root.pem -CAkey root.key -days 5 -extfile <(echo subjectAltName=DNS:localhost) -out acme.pem ) 2>/dev/null
cat > "$dir/pebble.json" <<J
{"pebble": {"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
 "certificate": "$dir/ca/acme.pem", "privateKey": "$dir/ca/acme.key", "httpPort": 80, "tlsPort": 443,
 "ocspResponderURL": "", "externalAccountBindingRequired": false}}
J
# Both see the test names only inside their own view of /etc/hosts. www.ssltwo.example has no address.
printf '127.0.0.1 localhost sslone.example www.sslone.example ssltwo.example shop.sslone.example www.shop.sslone.example extra.example www.extra.example\n' > "$dir/hosts"
private() { exec unshare -m bash -c 'mount --make-rprivate / && mount --bind "$1" /etc/hosts && shift && exec "$@"' - "$dir/hosts" "$@"; }
# A Pebble left over from elsewhere would answer instead of this one.
! (exec 3<>/dev/tcp/127.0.0.1/14000) 2>/dev/null || { echo "port 14000 is in use" >&2; exit 1; }
# In the background a function runs in a shell of its own. With exec, that shell becomes Pebble and can be stopped.
# Without the reuse, each order is checked. Otherwise Pebble leaves the check out at random.
PEBBLE_VA_NOSLEEP=1 PEBBLE_AUTHZREUSE=0 private "$pebble" -config "$dir/pebble.json" >"$dir/pebble.log" 2>&1 9>&- & pids+=($!)
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/14000) 2>/dev/null && break; sleep 0.1; done
"$bin/panelkeel-autossl" --once 2>"$dir/none.log" && bad "needs the terms" started || has "needs the terms" "$(cat "$dir/none.log")" "terms of service"
PANELKEEL_ACME_TERMS=accepted "$bin/panelkeel-autossl" --once 2>"$dir/none.log" && bad "needs an authority" started || has "needs an authority" "$(cat "$dir/none.log")" PANELKEEL_ACME_DIRECTORY
command install -m 755 "$bin/panelkeel-autossl" "$dir/"
command install -d -o $agent -m 700 "$dir/agent"
request() { (private setpriv --reuid $agent --regid $agent --clear-groups env PANELKEEL_ACME_TERMS=accepted PANELKEEL_ACME_DIRECTORY=https://localhost:14000/dir \
    PANELKEEL_ACME_ROOT="$dir/ca/root.pem" PANELKEEL_ACME_ACCOUNT="$dir/agent/account.json" "$dir/panelkeel-autossl" --once 2>>"$dir/agent.log" 9>&-) || { cat "$dir/agent.log" "$dir/pebble.log"; exit 1; }; }
request; settle
is "good certificates are left alone" "$(served sslone.example -serial) $(served ssltwo.example -serial)" "$serial $before"
whm delete_ssl_vhost host=sslone.example >/dev/null; settle
is "a removed certificate is gone" "$(names sslone.example)" "DNS:panelkeel-default.invalid"
# Rewrites and redirects of the customer must not get in the way.
printf 'RewriteEngine On\nRewriteRule .* /index.html [L]\n' | write sslone public_html/.htaccess
request; settle
has "issued by Pebble" "$(issuer sslone.example)" "Pebble Intermediate"
is "for both names" "$(names sslone.example)" "DNS:sslone.example,DNS:www.sslone.example"
is "account file is private" "$(stat -c '%a %u' "$dir/agent/account.json")" "600 $agent"
is "no challenge is left" "$(ls -A /var/lib/panelkeel-challenges)" ""
issued=$(served sslone.example -serial)
whm delete_ssl_vhost host=sslone.example >/dev/null
request; settle
is "a stored certificate is used again" "$(served sslone.example -serial)" "$issued"
has "the server knows the program" "$(whm_json get_autossl_providers | field '["data"]["payload"][0]["x_account_id"]')" "https://localhost:14000/"

whm delete_ssl_vhost host=ssltwo.example >/dev/null
mv /etc/apache2/panelkeel-sites/ssltwo.conf "$dir/"
# Stands in for another server, which knows nothing about the test answer.
printf '<VirtualHost *:80>\nServerName ssltwo.example\nRedirectMatch 404 "^"\n</VirtualHost>\n' > /etc/apache2/panelkeel-sites/ssltwo.conf
apache2ctl graceful; settle
orders=$(grep -c order-plz "$dir/pebble.log")
request
problems() { whm_json get_autossl_problems_for_user username=ssltwo | python3 -c 'import json,sys; print(*[p["domain"]+": "+p["problem"] for p in json.load(sys.stdin)["data"]["problems_by_domain"]], sep="\n")'; }
has "a name that leads elsewhere" "$(problems)" "ssltwo.example: The name leads to another server (127.0.0.1, status 404)."
has "a name without an address" "$(problems)" "www.ssltwo.example: The name has no address in DNS."
is "neither was sent to the authority" "$(grep -c order-plz "$dir/pebble.log")" "$orders"
mv "$dir/ssltwo.conf" /etc/apache2/panelkeel-sites/; apache2ctl graceful; settle
request; settle
is "a failure is not tried again at once" "$(names ssltwo.example)" "DNS:panelkeel-default.invalid"
whm start_autossl_check_for_one_user username=ssltwo >/dev/null
request; settle
is "a check on request covers the names that work" "$(names ssltwo.example)" "DNS:ssltwo.example"
echo own | as ssltwo bash -c 'mkdir -p ~ssltwo/public_html/.well-known/acme-challenge && cat > ~ssltwo/public_html/.well-known/acme-challenge/mine'
is "customers can still use their own client" "$(plain ssltwo.example /.well-known/acme-challenge/mine)" own
is "challenge folder cannot be left" "$(plain ssltwo.example '/.well-known/acme-challenge/..%2f..%2fetc%2fpasswd' --path-as-is -o /dev/null -w '%{http_code}')" 404

echo "== Each website has its own certificate"
issued=$(served sslone.example -serial)
whm modifyacct user=sslone MAXADDON=1 >/dev/null
"$bin/uapi" --user=sslone SubDomain addsubdomain domain=shop rootdomain=sslone.example >/dev/null
"$bin/uapi" --user=sslone AddonDomain addaddondomain newdomain=extra.example subdomain=extra >/dev/null
settle
lacks "at first self-signed" "$(issuer shop.sslone.example)" Pebble
request; settle; request; settle
has "a subdomain gets one" "$(issuer shop.sslone.example)" "Pebble Intermediate"
is "for its names only" "$(names shop.sslone.example)" "DNS:shop.sslone.example,DNS:www.shop.sslone.example"
has "an addon domain gets one" "$(issuer extra.example) $(names extra.example)" "DNS:extra.example"
has "from the authority" "$(issuer extra.example)" "Pebble Intermediate"
is "the main one is unchanged" "$(served sslone.example -serial)" "$issued"

echo "== Logs, and a new account at the authority"
logs=$(whm_json get_autossl_logs_catalog)
has "there is a log of each try" "$(field '["data"]["payload"][0]["username"]' <<< "$logs")" ssl
start=$(field '["data"]["payload"][-1]["start_time"]' <<< "$logs")
has "a log tells what was done" "$(whm_json get_autossl_log start_time="$start")" "needs a certificate"
is "logs are for root only" "$(find /var/lib/panelkeel/ssl -path '*logs*' ! -perm -go-rwx 2>/dev/null | head -1)" ""
account=$(sha256sum < "$dir/agent/account.json")
whm reset_autossl_provider provider="$(whm_json get_autossl_providers | field '["data"]["payload"][0]["module_name"]')" x_terms_of_service_accepted=1 >/dev/null
request; request
[ "$(sha256sum < "$dir/agent/account.json")" != "$account" ] && ok "a new account after a reset" || bad "a new account after a reset" "the old one is still there"
is "the old one is kept, for its owner only" "$(stat -c '%a %u' "$dir/agent/account.before")" "600 $agent"
account=$(sha256sum < "$dir/agent/account.json"); request
is "only once" "$(sha256sum < "$dir/agent/account.json")" "$account"

echo "== Removal"
is "Apache was never restarted" "$(apache)" "$first"
whm removeacct username=sslone >/dev/null; settle
is "keys and configuration are gone" "$(ls -d /var/lib/panelkeel/ssl/accounts/sslone /etc/apache2/panelkeel-sites/sslone.conf 2>/dev/null)" ""
is "the other site survives" "$(tls ssltwo.example / -k)" two
apache2ctl configtest 2>/dev/null && ok "Apache's configuration is valid" || bad "Apache's configuration" invalid
# With mail set up, the state holds the keys that sign mail (docs/parts/mail.md).
python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); s.pop("mail", None); json.dump(s, open(sys.argv[2], "w"), indent=1)' "$dir/state/state.json" "$dir/state-without-mail"
is "no key is in the logs or the state" "$(grep -l -e 'PRIVATE KEY' -e "$(sed -n 3p "$dir/ca/rsa.key")" "$dir/broker.log" "$dir/agent.log" "$dir/state-without-mail" 2>/dev/null)" ""
[ $failed = 0 ] && echo "all checks passed" || exit 1
