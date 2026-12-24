#!/bin/bash
# Certificates beyond the websites: REAL Exim and Dovecot choose them by name, and the domain checks
# ask a REAL Apache and PowerDNS. One account attacks the other, and the server's own network.
# Automatic ones come from Pebble, Let's Encrypt's test server.
# Only for a throwaway machine: PANELKEEL_E2E=1 PEBBLE=/path/to/pebble tests/certificates.sh [target/debug]
# Nothing leaves the machine. Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
pebble=$(realpath "${PEBBLE:-$(command -v pebble || echo /missing)}")
[ -x "$pebble" ] || { echo "set PEBBLE to the program, see docs/parts/ssl.md" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
own_dns "$0" "$@"
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/panelkeel-watch" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
users="certone certtwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
for f in /etc/powerdns/pdns.d/panelkeel.conf /var/named /run/panelkeel-watch.sock; do [ ! -e $f ] || { echo "$f already exists" >&2; exit 1; }; done
for port in 53 14000; do ! (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null || { echo "port $port is in use" >&2; exit 1; }; done
mail_is_free
# shellcheck source=tests/gate.sh
. tests/gate.sh
dir=$(mktemp -d); chmod 755 "$dir"; touch "$dir/began"; mkdir "$dir/ca"; pids=() enabled=()
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
agent=64321
export PANELKEEL_AUTOSSL_UID=$agent PANELKEEL_AUTOSSL_SOCKET=$dir/autossl.sock
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 25 "$dir"/*.log >&2 || true
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    for pid in "${pids[@]}"; do { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; done
    mail_stop; stop_gate
    [ ! -d /run/systemd/system ] || systemctl stop pdns || true
    [ ${#enabled[@]} = 0 ] || { a2dismod -q -f "${enabled[@]}" >/dev/null; apache2ctl graceful; }
    # What the server itself stored during this test: keys, requests, logs.
    [ ! -d /var/lib/panelkeel/ssl/system ] || find /var/lib/panelkeel/ssl/system -type f -newer "$dir/began" -delete
    rm -rf "$dir" /var/named /etc/powerdns/pdns.d/panelkeel.conf /run/panelkeel-watch.sock /tmp/panelkeel-sni-attack
    [ -d /run/systemd/system ] || rm -rf /run/pdns
}
trap finish EXIT
answer() { python3 -c '
import json, sys
a = json.load(sys.stdin); a = a.get("result", a); m = a.get("metadata", {})
good = a["status"] if "status" in a else m["result"]
print(json.dumps(a["data"]) if good and a.get("data") is not None else (a.get("errors") or [m.get("reason")])[0]); sys.exit(1 - good)'; }
whm() { "$bin/whmapi1" --output=json "$@" | answer; }
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | answer; }
of() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }
failed=0
ok() { echo "ok   $1${PANELKEEL_TEST_TIME:+ ($SECONDS)}"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:600}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3] in [$2]"; fi; }
bad() { local n=$1 why=$2 out; shift 2; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else has "$n" "$out" "$why"; fi; }
as() { local u=$1; shift; HOME=/home/$u setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }
soon() { local n=$1 want=$2 out=; shift 2; for _ in $(seq 100); do out=$("$@" 2>&1 || true); [[ "$out" != *"$want"* ]] || { ok "$n"; return; }; sleep 0.1; done; no "$n" "got [$out], wanted [$want] in it"; }

for m in socache_shmcb ssl; do a2query -q -m $m >/dev/null 2>&1 || { a2enmod -q $m >/dev/null; enabled+=("$m"); }; done
[ ${#enabled[@]} = 0 ] || { apache2ctl graceful; sleep 1; }
mail_start
address=127.0.0.1 port=53 sh -eu deploy/setup/20-dns.sh
if [ ! -d /run/systemd/system ]; then
    install -d -o pdns -g pdns /run/pdns
    pdns_server --setuid=pdns --setgid=pdns --guardian=no --daemon=no --write-pid=no >"$dir/pdns.log" 2>&1 9>&- & pids+=($!)
fi
# As its unit starts it: once for each question, and as nobody.
install -m 0755 "$bin/panelkeel-watch" "$dir/"
systemd-socket-activate --accept --inetd -l /run/panelkeel-watch.sock setpriv --reuid 65534 --regid 65534 --clear-groups "$dir/panelkeel-watch" 2>"$dir/watch.log" 9>&- & pids+=($!)
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
for _ in $(seq 100); do [ -S "$PANELKEEL_SOCKET" ] && [ -S /run/panelkeel-watch.sock ] && break; sleep 0.1; done
whm update_nameservers_config nameserver=ns.certone.example nameserver2=ns2.certone.example >/dev/null
whm createacct username=certone domain=certone.example >/dev/null
whm createacct username=certtwo domain=certtwo.example >/dev/null
# What the internet knows of them.
cat > "$dns" <<D
certone.example A 127.0.0.1
www.certone.example A 127.0.0.1
certtwo.example A 127.0.0.1
www.certtwo.example A 127.0.0.2
certone.example NS ns.certone.example
certtwo.example NS ns.certone.example
ns.certone.example A 127.0.0.1
inside.example A 127.0.0.2
mixed.example A 10.0.0.1
D

( cd "$dir/ca"
  openssl req -x509 -newkey rsa:2048 -nodes -days 9 -subj "/CN=Test Root" -keyout root.key -out root.pem
  for one in certone:DNS:certone.example,DNS:www.certone.example,DNS:mail.certone.example "certtwo:DNS:certtwo.example,DNS:*.certtwo.example"; do
      openssl req -newkey rsa:2048 -nodes -subj "/CN=x" -keyout "${one%%:*}.key" -out one.csr
      openssl x509 -req -in one.csr -CA root.pem -CAkey root.key -days 5 -extfile <(echo "subjectAltName=${one#*:}") -out "${one%%:*}.pem"
  done ) 2>"$dir/openssl.log" || { cat "$dir/openssl.log"; exit 1; }
serial() { openssl x509 -noout -serial; }
served() { openssl s_client -connect "127.0.0.1:$1" -servername "$2" "${@:3}" </dev/null 2>/dev/null | serial 2>/dev/null || echo none; }
file() { serial < "$1"; }

echo "== Mail servers choose the certificate by name"
own=$(file /etc/panelkeel-mail/tls.crt)
one=$(file "$dir/ca/certone.pem") two=$(file "$dir/ca/certtwo.pem")
is "a self-signed certificate is not used" "$(served $imaps certone.example) $(served $smtps certone.example)" "$own $own"
dovecot_before=$(cat /run/dovecot/master.pid 2>/dev/null || true)
for u in $users; do
    uapi $u SSL/install_ssl domain=$u.example "cert=$(cat "$dir/ca/$u.pem")" "key=$(cat "$dir/ca/$u.key")" "cabundle=$(cat "$dir/ca/root.pem")" >/dev/null
done
soon "Dovecot has the first" "$one" served $imaps mail.certone.example
is "for POP3 too" "$(served $pop3s certone.example)" "$one"
is "Exim has it" "$(served $smtps mail.certone.example) $(served $submission certone.example -starttls smtp)" "$one $one"
is "names are not case-sensitive" "$(served $smtps MAIL.CertOne.example) $(served $imaps MAIL.CertOne.example)" "$one $one"
is "a wildcard certificate, for the names of the account" "$(served $imaps mail.certtwo.example) $(served $smtps www.certtwo.example)" "$two $two"
is "other names get the server's own" "$(served $imaps other.example) $(served $smtps other.example)" "$own $own"
is "a name that is not covered too" "$(served $imaps ftp.certone.example) $(served $smtps ftp.certone.example)" "$own $own"
is "Dovecot was not restarted" "$(cat /run/dovecot/master.pid)" "$dovecot_before"
is "one status" "$(whm mail_sni_status domain=certone.example | of '["enabled"]')" 1
has "the files can be written again" "$(whm rebuild_mail_sni_config reload_dovecot=1)" sni
has "the mail name of the account" "$(uapi certone SSL/mail_sni_status domain=certone.example 2>&1 || true)" enabled

echo "== Attacks on the keys"
key=$(find /etc/panelkeel-mail/sni -name 'certone-*.key')
[ -s "$key" ] && ok "there is a key" || no "there is a key" "$key"
is "its owner is root, and only Exim reads it" "$(stat -c '%U %G %a' "$key")" "root Debian-exim 640"
for u in $users; do is "$u cannot read it" "$(as $u cat "$key" /etc/panelkeel-mail/dovecot-sni.conf /etc/panelkeel-mail/sni.list 2>/dev/null || true)" ""; done
hasnt "nor list the folder" "$(as certtwo ls /etc/panelkeel-mail/sni 2>&1 || true)" certone-
for name in '${run{/usr/bin/touch /tmp/panelkeel-sni-attack}}' '../../../etc/shadow' 'certone.example: /etc/x' '*' '*.certtwo.example' "$(printf 'a%.0s' $(seq 200))"; do
    got=$(served $smtps "$name")
    [[ "$got" == "$own" || "$got" == none || "$name" == '*.certtwo.example' ]] && ok "Exim with the name ${name:0:30}" || no "Exim with the name $name" "$got"
done
[ ! -e /tmp/panelkeel-sni-attack ] && ok "nothing ran" || no "nothing ran" "it did"
is "Exim still answers" "$(served $smtps certone.example)" "$one"
id=$(uapi certone SSL/list_keys | of '[0]["id"]')
bad "another account's key" "" uapi certtwo SSL/show_key "id=$id"
bad "another account's certificate" "" uapi certtwo SSL/show_cert "id=$(uapi certone SSL/list_certs | of '[0]["id"]')"

echo "== Stored keys"
openssl pkcs8 -topk8 -in "$dir/ca/certtwo.key" -passout pass:open-sesame -out "$dir/ca/locked.key"
bad "a locked key needs its password" "" uapi certone SSL/upload_key "key=$(cat "$dir/ca/locked.key")"
"$bin/whmapi1" --output=json generatessl domains=locked.example pass=lock-secret-77 country=GR state=x city=x co=x email=a@locked.example > "$dir/locked.json"
has "a key can be locked with a password" "$(answer < "$dir/locked.json" | of '["key"]')" "ENCRYPTED"
answer < "$dir/locked.json" | of '["key"]' > "$dir/locked.key"
has "and OpenSSL opens it" "$(openssl pkey -in "$dir/locked.key" -passin pass:lock-secret-77 -noout -text 2>&1 | head -1)" "Private-Key"
bad "but not without" "" openssl pkey -in "$dir/locked.key" -passin pass:other -noout
hasnt "the password is in no log" "$(cat "$dir/broker.log" "$dir/state/state.json")" lock-secret-77
is "no password file is left" "$(find /run /tmp /var/lib/panelkeel -newer "$dir/ca" -type f -exec grep -ls lock-secret-77 {} + 2>/dev/null | grep -v "$dir" || true)" ""

echo "== Waiting installations"
deferred() { whm enqueue_deferred_ssl_installations "vhost_name=$1" "username=${1%.example}" "crt=$(cat "$dir/ca/$2.pem")" "key=$(cat "$dir/ca/$2.key")" "cab=$(cat "$dir/ca/root.pem")"; }
for u in $users; do uapi $u SSL/delete_ssl domain=$u.example >/dev/null; done
soon "without a certificate the server's own is back" "$own" served $imaps certone.example
is "the key is gone from the mail servers" "$(find /etc/panelkeel-mail/sni -name 'certone-*')" ""
bad "a wrong one is refused at once" "Certificate 1" deferred certone.example certtwo
deferred certone.example certone >/dev/null
soon "a good one is installed soon" "$one" served 443 certone.example
soon "also for mail" "$one" served $imaps certone.example
is "and waits no more" "$(find /var/lib/panelkeel/ssl -path '*queue*' -type f | wc -l)" 0

deferred certtwo.example certtwo >/dev/null
soon "one after the other" "$two" served 443 certtwo.example

echo "== Domain checks over HTTP"
http() { local u=$1 d=$2; shift 2; uapi "$u" DCV/check_domains_via_http domain="$d" "$@"; }
reason() { of '[0]["failure_reason"]'; }
is "a domain that leads here" "$(http certone certone.example | reason)" None
is "the older function agrees" "$(uapi certone DCV/ensure_domains_can_pass_dcv domain=certone.example)" "[null]"
is "no test file is left" "$(find /home/certone/public_html -type f -path '*pki-validation*')" ""
is "the folder belongs to the account" "$(stat -c %U /home/certone/public_html/.well-known/pki-validation)" certone
has "a name that nobody knows" "$(http certone mail.certone.example 2>&1 || true)" "no website"
has "a name that leads into the server's network" "$(http certtwo www.certtwo.example | reason)" "not a public address"
rule() { as certtwo tee /home/certtwo/public_html/.htaccess >/dev/null <<< "$1"; }
redirect() { rule "RewriteEngine On
RewriteCond %{HTTP_HOST} ^certtwo
RewriteRule .* $1 [R=302,L]"; }
redirect "http://certone.example/other"
answer=$(http certtwo certtwo.example)
has "a redirect to another page" "$(reason <<< "$answer")" "answered 404 for http://certone.example/other"
is "is shown" "$(of '[0]["redirects_count"]' <<< "$answer") $(of '[0]["redirects"][0]["status"]' <<< "$answer")" "1 302"
rule 'RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule .* https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]'
is "a redirect to HTTPS, with any certificate" "$(http certtwo certtwo.example | reason)" None
redirect "http://certtwo.example/again"
has "a circle" "$(http certtwo certtwo.example dcv_max_redirects=3 | reason)" "more than 3 times"
# A service of the server that only the server itself may reach.
mkdir "$dir/secret"; echo inside-secret > "$dir/secret/index.html"
(cd "$dir/secret"; exec python3 -I -m http.server --bind 127.0.0.1 2086) >"$dir/inside.log" 2>&1 9>&- & pids+=($!)
sleep 0.5
for to in http://127.0.0.1:2086/ http://inside.example/ http://127.0.0.2/ http://169.254.169.254/latest/ http://mixed.example/ 'http://[::1]/' http://certone.example:2086/ http://2130706433/; do
    redirect "$to"
    answer=$(http certtwo certtwo.example)
    if [ "$(reason <<< "$answer")" != None ] && [ "$(of '[0]["redirects_count"]' <<< "$answer")" = 1 ] && [[ "$answer" != *inside-secret* && "$answer" != *root:x* ]]; then
        ok "a redirect to $to is not followed"; else no "a redirect to $to" "$answer"; fi
done
is "nobody asked the inner service" "$(grep -c GET "$dir/inside.log" || true)" 0
rule ""
as certtwo mv /home/certtwo/public_html/.well-known /home/certtwo/before
as certtwo ln -s /home/certone/public_html /home/certtwo/public_html/.well-known
has "a link into another account" "$(http certtwo certtwo.example | reason)" "could not be made"
as certtwo ln -sfn /etc /home/certtwo/public_html/.well-known
has "a link into the system" "$(http certtwo certtwo.example | reason)" "could not be made"
is "nothing was written there" "$(find /etc/pki-validation /home/certone/public_html/pki-validation 2>/dev/null)" ""
bad "a path upwards" "not valid" http certtwo certtwo.example dcv_file_relative_path=../../certone/public_html
bad "another account's domain" "no website" http certtwo certone.example
bad "a header in the user agent" "not valid" http certtwo certtwo.example "dcv_user_agent_string=$(printf 'a\r\nX: y')"

echo "== Domain checks over DNS"
answer=$(uapi certtwo DCV/check_domains_via_dns domain-1=certtwo.example domain-2=www.certtwo.example)
is "a zone that this server answers for" "$(of '[0]["succeeded"]' <<< "$answer") $(of '[1]["succeeded"]' <<< "$answer")" "1 1"
is "the answer has the text" "$(of '[0]["query_results"][0]' <<< "$answer")" "$(of '[0]["dcv_string"]' <<< "$answer")"
is "the record is gone" "$(dig +short +norecurse @127.0.0.1 _dcv-test-record.certtwo.example TXT; grep -c _dcv-test /var/named/certtwo.example.db)" 0
sed -i 's/^certtwo.example NS .*/certtwo.example NS inside.example/' "$dns"
has "name servers inside the network are not asked" "$(uapi certtwo DCV/check_domains_via_dns domain=certtwo.example | of '[0]["failure_reason"]')" "no public address"
sed -i '/^certtwo.example NS/d' "$dns"
has "a domain that the DNS does not know" "$(uapi certtwo DCV/check_domains_via_dns domain=certtwo.example | of '[0]["failure_reason"]')" "no name servers"
bad "another account's domain" "no domain" uapi certtwo DCV/check_domains_via_dns domain=certone.example

echo "== Automatic certificates for mail names and wildcards"
for u in $users; do uapi $u SSL/delete_ssl domain=$u.example >/dev/null; done
( cd "$dir/ca"
  openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout acme.key -out acme.csr
  openssl x509 -req -in acme.csr -CA root.pem -CAkey root.key -days 5 -extfile <(echo subjectAltName=DNS:localhost) -out acme.pem ) 2>/dev/null
cat > "$dir/pebble.json" <<J
{"pebble": {"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
 "certificate": "$dir/ca/acme.pem", "privateKey": "$dir/ca/acme.key", "httpPort": 80, "tlsPort": 443,
 "ocspResponderURL": "", "externalAccountBindingRequired": false}}
J
# The authority asks this server's own PowerDNS.
# Without the reuse, each order is checked. Otherwise Pebble leaves the check out at random.
PEBBLE_VA_NOSLEEP=1 PEBBLE_AUTHZREUSE=0 "$pebble" -config "$dir/pebble.json" -dnsserver 127.0.0.1:53 >"$dir/pebble.log" 2>&1 9>&- & pids+=($!)
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/14000) 2>/dev/null && break; sleep 0.1; done
install -m 755 "$bin/panelkeel-autossl" "$dir/"
install -d -o $agent -m 700 "$dir/agent"
request() { setpriv --reuid $agent --regid $agent --clear-groups env PANELKEEL_ACME_TERMS=accepted PANELKEEL_ACME_DIRECTORY=https://localhost:14000/dir \
    PANELKEEL_ACME_ROOT="$dir/ca/root.pem" PANELKEEL_ACME_ACCOUNT="$dir/agent/account.json" "$dir/panelkeel-autossl" --once 2>>"$dir/agent.log" 9>&-; }
names() { openssl s_client -connect "127.0.0.1:$1" -servername "$2" "${@:3}" </dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null | tail -1 | tr -d ' ' | tr , '\n' | sort | paste -sd,; }
orders() { grep -c order-plz "$dir/pebble.log" || true; }
looked() { grep -c 'authz .* set INVALID' "$dir/pebble.log" || true; }
problems() { uapi "$1" SSL/get_autossl_problems | of '' ; }
text() { dig +short +norecurse @127.0.0.1 "$1" TXT; }
as_agent() { setpriv --reuid "$1" --regid "$1" --clear-groups python3 -I - "$PANELKEEL_AUTOSSL_SOCKET" "{\"auth\":\"auto_ssl\",\"op\":{\"ssl\":{\"agent\":$2}}}" <<'P' 2>&1
import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n"); print(s.makefile().readline().strip() or "closed")
except OSError as e: print("closed" if e.errno in (13, 32, 104) else e)
P
}
cat >> "$dns" <<D
mail.certone.example A 127.0.0.1
certtwo.example NS ns.certone.example
D
sed -i 's/^www.certtwo.example A .*/www.certtwo.example A 127.0.0.1/' "$dns"
# Somebody's own certificate program uses the same name.
serial_of() { dig +short +norecurse @127.0.0.1 "$1" SOA | cut -d' ' -f3; }
uapi certone DNS/mass_edit_zone zone=certone.example "serial=$(serial_of certone.example)" 'add={"dname":"_acme-challenge","ttl":300,"record_type":"TXT","data":["of-the-customer"]}' >/dev/null
for u in $users; do uapi $u SubDomain/addsubdomain 'domain=*' rootdomain=$u.example dir=public_html/any >/dev/null; done
request
soon "mail programs get a certificate for their name" "DNS:mail.certone.example" names $imaps mail.certone.example
is "with the website's names" "$(names $imaps mail.certone.example)" "DNS:certone.example,DNS:mail.certone.example,DNS:www.certone.example"
is "Exim shows the same" "$(names $smtps mail.certone.example) $(names $submission mail.certone.example -starttls smtp)" "$(names $imaps mail.certone.example) $(names $imaps mail.certone.example)"
is "a wildcard website gets one" "$(names 443 anything.certone.example)" "DNS:*.certone.example"
has "from the authority" "$(openssl s_client -connect 127.0.0.1:443 -servername anything.certone.example </dev/null 2>/dev/null | openssl x509 -noout -issuer)" "Pebble"
is "only the customer's own record is left" "$(text _acme-challenge.certone.example) $(grep -c _acme-challenge /var/named/certone.example.db)" '"of-the-customer" 1'
soon "a mail name without an address stops nothing" "DNS:certtwo.example,DNS:www.certtwo.example" names 443 certtwo.example
has "and is named" "$(problems certtwo)" "mail.certtwo.example"
hasnt "the first has no problems" "$(problems certone)" certone
before=$(orders); first=$(served 443 certtwo.example)
whm start_autossl_check_for_one_user username=certtwo >/dev/null; request
is "a check that can win nothing orders nothing" "$(orders) $(served 443 certtwo.example)" "$before $first"
echo "mail.certtwo.example A 127.0.0.1" >> "$dns"
whm start_autossl_check_for_one_user username=certtwo >/dev/null; request
soon "with an address it is added" "DNS:mail.certtwo.example" names $imaps mail.certtwo.example
is "its owner can leave it out" "$(uapi certtwo SSL/add_autossl_excluded_domains domains=mail.certtwo.example) $(uapi certtwo SSL/get_autossl_excluded_domains | of '[0]["excluded_domain"]')" "None mail.certtwo.example"
bad "but not another account's" "does not belong" uapi certtwo SSL/add_autossl_excluded_domains domains=mail.certone.example

uapi certtwo SSL/delete_ssl 'domain=*.certtwo.example' >/dev/null
# The stored one would come back.
id=$(uapi certtwo SSL/list_certs | python3 -c 'import json,sys; print(*[c["id"] for c in json.load(sys.stdin) if c["domains"] == ["*.certtwo.example"]])')
for i in $id; do uapi certtwo SSL/delete_cert "id=$i" >/dev/null; done
sed -i 's/^certtwo.example NS .*/certtwo.example NS inside.example/' "$dns"
before=$(looked)
whm start_autossl_check_for_one_user username=certtwo >/dev/null; request
has "a wildcard whose zone is served elsewhere" "$(problems certtwo)" "no public address"
is "nothing was left in the zone" "$(grep -c _acme-challenge /var/named/certtwo.example.db)" 0
is "the authority was not asked to look" "$(looked)" "$before"

echo "== Attacks on the records"
value=$(printf 'A%.0s' $(seq 43))
record() { echo "{\"publish_record\":{\"user\":\"$1\",\"site\":\"$2\",\"name\":\"$2\",\"value\":\"$3\"}}"; }
is "a customer cannot reach the certificate program's socket" "$(as_agent "$(id -u certtwo)" "$(record certone '*.certone.example' $value)")" closed
has "a record without work" "$(as_agent $agent "$(record certone '*.certone.example' $value)")" "needs no record"
has "for a zone of somebody else" "$(as_agent $agent "$(record certtwo '*.certone.example' $value)")" "needs no record"
is "nothing was written" "$(grep -l "$value" /var/named/*.db || true)" ""

echo "== Removal"
whm removeacct username=certone >/dev/null
is "no key of a removed account is left" "$(find /etc/panelkeel-mail /var/lib/panelkeel/ssl -name '*certone*')" ""
is "no key is in the logs" "$(grep -l 'PRIVATE KEY' "$dir"/*.log 2>/dev/null)" ""
[ $failed = 0 ] && echo "all checks passed" || exit 1
