#!/bin/bash
# Gives two REAL accounts more domains, over HTTP and HTTPS, and attacks one from the other.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/domains.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
. "$(dirname "$0")/gate.sh"
watch_here=127.0.0.1
. "$(dirname "$0")/watch.sh"
for u in domone domtwo domown; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"; mkdir "$dir/run"
export PANELKEEL_SOCKET=$dir/run/broker.sock PANELKEEL_USER_SOCKET=$dir/run/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
broker="" enabled=() failed=0
start() {
    "$bin/panelkeel-broker" 2>>"$dir/broker.log" 9>&- & broker=$!
    for _ in $(seq 100); do [ -S "$PANELKEEL_USER_SOCKET" ] && return; sleep 0.1; done
    echo "the broker did not start" >&2; cat "$dir/broker.log" >&2; exit 1
}
stop() { kill "$broker"; wait "$broker" 2>/dev/null || true; rm -f "$PANELKEEL_SOCKET"; }
whm_json() { "$bin/whmapi1" --output=json "$@"; }
whm() { whm_json "$@" | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["reason"]); sys.exit(1-m["result"])'; }
field() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }
# Prints the error, or the messages.
uapi() { local u=$1; shift; "$bin/uapi" --user="$u" --output=json "$@" | python3 -c 'import json,sys; r=json.load(sys.stdin); r=r.get("result", r); print(*(r["errors"] or r["messages"] or [])); sys.exit(1-r["status"])'; }
must() { local out; out=$(uapi "$@") || { echo "FAIL uapi $*: $out"; failed=1; }; }
finish() {
    for u in domone domtwo domown; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    [ -z "$broker" ] || kill "$broker" 2>/dev/null || true
    stop_gate
    stop_watch
    if [ ${#enabled[@]} != 0 ]; then a2dismod -q -f "${enabled[@]}" >/dev/null; apache2ctl graceful; fi
    rm -rf "$dir"
}
trap finish EXIT
# Leaves the machine's Apache as it was.
for m in socache_shmcb ssl; do a2query -q -m $m >/dev/null 2>&1 || { a2enmod -q $m >/dev/null; enabled+=($m); }; done
[ ${#enabled[@]} = 0 ] || { apache2ctl graceful; sleep 1; }
start


ok() { echo "ok   $1"; }
bad() { echo "FAIL $1: $2"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "[$2] lacks [$3]"; fi; }
# Name, part of the reason, then a command that must fail.
refused() { local name=$1 why=$2 out; shift 2; if out=$("$@" 2>&1); then bad "$name" "accepted: $out"; else has "$name" "$out" "$why"; fi; }
tls() { local host=$1 path=$2; shift 2; curl -sk --noproxy '*' --max-time 10 --resolve "$host:443:127.0.0.1" "$@" "https://$host$path"; }
plain() { local host=$1 path=$2; shift 2; curl -s --noproxy '*' --max-time 10 --resolve "$host:80:127.0.0.1" "$@" "http://$host$path"; }
code() { plain "$1" "$2" -o /dev/null -w '%{http_code}'; }
goes() { "$1" "$2" "$3" -o /dev/null -w '%{http_code} %{redirect_url}'; }
served() { openssl s_client -connect 127.0.0.1:443 -servername "$1" </dev/null 2>/dev/null | openssl x509 -noout "${@:2}"; }
names() { served "$1" -ext subjectAltName | tail -1 | tr -d ' '; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@"; }
write() { as "$1" tee "/home/$1/$2" >/dev/null; }
settle() { sleep 1; }
sites=/etc/apache2/panelkeel-sites keys=/var/lib/panelkeel/ssl/accounts

# This test has websites outside of public_html, which a new server does not allow.
whm set_tweaksetting key=publichtmlsubsonly value=0 >/dev/null
echo "== Websites"
whm addpkg name=domtest maxsub=6 maxaddon=2 maxpark=1 quota=300 >/dev/null
raw=$(whm_json createacct username=domone domain=domone.example plan=domtest)
whm createacct username=domtwo domain=domtwo.example plan=domtest >/dev/null
must domone SubDomain addsubdomain domain=shop rootdomain=domone.example
must domone SubDomain addsubdomain domain='*' rootdomain=domone.example dir=wild
must domone SubDomain addsubdomain domain=deep.shop rootdomain=domone.example dir=sites/deep/er
"$bin/cpapi2" --user=domone --output=json AddonDomain addaddondomain newdomain=domadd.example subdomain=added dir=added >"$dir/api2"
is "API 2 adds a domain" "$(field '["cpanelresult"]["data"][0]["result"]' <"$dir/api2")" 1
must domone Park park domain=dompark.example
settle
echo main | write domone public_html/index.html
echo shop | write domone public_html/shop/index.html
echo wild | write domone wild/index.html
echo deep | write domone sites/deep/er/index.html
echo added | write domone added/index.html
echo two | write domtwo public_html/index.html
both() { echo "$(plain "$1" /) $(tls "$1" /)"; }
is "the main site" "$(both www.domone.example)" "main main"
is "a subdomain" "$(both shop.domone.example) $(both www.shop.domone.example)" "shop shop shop shop"
is "a wildcard comes last" "$(both any.domone.example) $(both deep.shop.domone.example)" "wild wild deep deep"
is "an addon domain" "$(both domadd.example) $(both www.domadd.example) $(both added.domone.example)" "added added added added added added"
is "an alias" "$(both dompark.example) $(both www.dompark.example)" "main main main main"
is "the other account" "$(both domtwo.example)" "two two"
is "a certificate for each website" "$(names shop.domone.example) $(names any.domone.example)" \
    "DNS:shop.domone.example,DNS:www.shop.domone.example DNS:*.domone.example"
has "the addon domain's certificate" "$(names domadd.example)" DNS:www.domadd.example
has "the main certificate has the alias" "$(names domone.example)" DNS:dompark.example
is "different keys" "$(for n in domone shop.domone any.domone added.domone; do served $n.example -pubkey | sha256sum; done | sort -u | wc -l)" 4
echo '<?php echo posix_getpwuid(posix_geteuid())["name"], " ", ini_get("open_basedir");' | write domone added/who.php
is "PHP in the account's pool" "$(tls domadd.example /who.php)" "domone /home/domone/:/usr/share/php/"
is "folders belong to the account" "$(stat -c '%U:%G %a' /home/domone/public_html/shop /home/domone/sites /home/domone/sites/deep/er | sort -u)" "domone:domone 755"
must domone SubDomain changedocroot domain=shop.domone.example docroot=moved; settle
echo moved | write domone moved/index.html
is "another document root" "$(both shop.domone.example)" "moved moved"

echo "== Limits and names"
refused "one alias is the limit" "has them all" uapi domone Park park domain=more.example
must domone SubDomain addsubdomain domain=five rootdomain=domone.example
must domone SubDomain addsubdomain domain=six rootdomain=domone.example
refused "six subdomains are the limit" "has them all" uapi domone SubDomain addsubdomain domain=seven rootdomain=domone.example
for name in domone.example shop.domone.example domadd.example dompark.example; do
    refused "domtwo cannot take $name" "exists already" uapi domtwo AddonDomain addaddondomain newdomain=$name subdomain=mine
done
for name in new.domone.example x.domadd.example; do
    refused "domtwo cannot take $name" "belongs to another account" uapi domtwo AddonDomain addaddondomain newdomain=$name subdomain=mine
done
refused "nor its case" "exists already" uapi domtwo Park park domain=DomAdd.Example
refused "nor a whole top-level domain" "not a valid domain" uapi domtwo Park park domain=example
refused "nor a subdomain below it" "must be part of the account" uapi domtwo SubDomain addsubdomain domain=x rootdomain=domone.example
refused "nor a public suffix" "public suffix" uapi domtwo Park park domain=co.uk
refused "nor remove it" "has no domain" uapi domtwo SubDomain delsubdomain domain=shop.domone.example
refused "nor redirect it" "has no domain" uapi domtwo Mime add_redirect domain=domadd.example redirect=http://evil.example/
refused "a new account cannot either" "belongs to another account" whm createacct username=domthree domain=x.domadd.example
for name in 'a b' $'a\nServerAlias domone.example' 'a"' 'a;b' '../x' 'a*' "a'" '${X}' '%{X}' '-a'; do
    refused "name $(printf %q "$name")" "not a valid domain" uapi domtwo SubDomain addsubdomain "domain=$name" rootdomain=domtwo.example
done
for root in ../domone /../domone public_html/../../domone $'x\n    Alias / /etc/' 'x"' '${HOME}' mail/../../x .ssh; do
    refused "folder $(printf %q "$root")" "document root must be" uapi domtwo SubDomain addsubdomain domain=s rootdomain=domtwo.example "dir=$root"
done
for to in $'http://a.example/\nAlias / /etc/' 'http://a.example/"' 'javascript:alert(1)' '/etc/passwd' 'http://a.example/ [P]' 'http://a.example/%25{HTTP_HOST}' 'http://a.example/$1' 'file:///etc/passwd'; do
    refused "redirect to $(printf %q "$to")" "complete address" uapi domtwo Mime add_redirect domain=domtwo.example "redirect=$to"
done
is "nothing of that was written" "$(grep -c VirtualHost $sites/domtwo.conf) $(ls $sites | grep domtwo)" "4 domtwo.conf"

echo "== Ownership"
# The adds above all went through the real check and were allowed because every
# name points here by default. These drive a genuine customer, by its own API
# token, so the broker asks the network-seeing helper and gates the add. (Over
# the command line the caller is an administrator, who adds domains unchecked.)
cat > "$dir/sock.py" <<'P'
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\n")
buf = b""
while b"\n" not in buf:
    d = s.recv(65536)
    if not d: break
    buf += d
print(buf.decode().strip())
P
sreq() { python3 -I "$dir/sock.py" "$PANELKEEL_SOCKET" "$1"; }
whm addpkg name=owntest maxsub=2 maxaddon=5 maxpark=5 quota=100 >/dev/null
whm createacct username=domown domain=domown.example plan=owntest >/dev/null
make_token='{"auth":"local_root","op":{"session":{"create_token":{"user":"domown","name":"own","expires_at":null,"read_only":false}}}}'
domown_token=$(sreq "$make_token" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Ok"]["session"]["token"]["token"])')
is "the account has an API token" "${#domown_token}" 32
# Parks a domain as the account itself; prints the rejection, if any.
park_own() {
    local req='{"auth":{"account_token":{"user":"domown","token":"'"$domown_token"'","ip":"127.0.0.1"}},"op":{"domains":{"add_alias":{"account":"domown","domain":"'"$1"'","on":null}}}}'
    sreq "$req" | python3 -c 'import json,sys
o = json.load(sys.stdin)
if "Ok" in o: sys.exit(0)
e = o["Err"]; print(e.get("rejected") or e.get("missing_privilege") or "access denied"); sys.exit(1)'
}
park_own points-here.example && ok "a domain that points here is allowed" || bad "a domain that points here is allowed" refused
# A domain that points to another server, with no proof: refused, and told what
# to add. The message carries this account's own token, for this domain alone.
zone_set 'z["away"]["far.example"] = "198.51.100.9"'
reason=$(park_own far.example || true)
has "a remote domain needs proof" "$reason" "_panelkeel-verify.far.example TXT"
token=$(echo "$reason" | grep -oE '_panelkeel-verify\.far\.example TXT [0-9a-f]+' | awk '{print $3}')
is "the token is 64 hex characters" "${#token}" 64
# With the record in place, the migration is allowed though it still points away.
zone_set "z['txt']['_panelkeel-verify.far.example'] = ['$token']"
park_own far.example && ok "proof by token allows a migration" || bad "proof by token allows a migration" refused
# Another domain's token does not help.
zone_set "z['away']['other.example'] = '198.51.100.9'; z['txt']['_panelkeel-verify.other.example'] = ['$token']"
refused "another domain's token is rejected" "must show that you own it" park_own other.example
# A domain in no public DNS: refused, unless the server is set to allow it.
zone_set 'z["missing"].append("nowhere.example")'
refused "an unregistered domain needs proof" "must show that you own it" park_own nowhere.example
whm set_tweaksetting module=Main key=allowunregistereddomains value=1 >/dev/null
park_own nowhere.example && ok "the setting allows an unregistered domain" || bad "the setting allows an unregistered domain" refused
whm set_tweaksetting module=Main key=allowunregistereddomains value=0 >/dev/null
# A forged answer: the authoritative server injects a "points here" A record
# under a wrong transaction id, the way an off-path attacker who knows when the
# lookup runs would race one in. The resolver checks the id and ignores it, so
# the forged address never counts and the domain is not let in.
zone_set 'z["forge"] = True'
refused "a forged points-here answer is not accepted" "must show that you own it" park_own forged.example
zone_set 'z["forge"] = False'
# A record that a name server made here cannot prove the domain: the helper does
# not read record data from this server's own addresses.
echo '{"records":{"name":"domown.example","server_addresses":["'$auth_ip'"]}}' \
    | PANELKEEL_DNS_ROOTS=$root_ip PANELKEEL_DNS_ALLOW_PRIVATE=1 "$bin/panelkeel-watch" >"$dir/self"
is "the helper ignores an answer from this server" "$(field '["records"]["addresses"]' <"$dir/self")" "[]"
whm removeacct username=domown >/dev/null

echo "== Links"
echo SECRET | write domone public_html/secret.txt
as domtwo ln -s /home/domone /home/domtwo/out
as domtwo ln -s /etc /home/domtwo/etc
for root in out/evil etc/evil etc; do
    refused "a folder through a link: $root" "folder" uapi domtwo SubDomain addsubdomain domain=l rootdomain=domtwo.example dir=$root
done
# The link could also be made later, so what counts is that Apache does not follow it.
must domtwo SubDomain addsubdomain domain=l rootdomain=domtwo.example dir=out; settle
is "Apache does not follow it" "$(code l.domtwo.example /public_html/secret.txt) $(tls l.domtwo.example /public_html/secret.txt -o /dev/null -w '%{http_code}')" "403 403"
must domtwo SubDomain delsubdomain domain=l.domtwo.example
is "nothing was created there" "$(ls -d /home/domone/evil /etc/evil 2>/dev/null)" ""
must domtwo SubDomain addsubdomain domain=swap rootdomain=domtwo.example dir=a/swap; settle
is "before the swap" "$(code swap.domtwo.example /)" 403
as domtwo bash -c 'cd ~domtwo; rm -r a; ln -s /home/domone a; mv public_html kept; ln -s /home/domone/public_html public_html'
as domone ln -s public_html /home/domone/swap
is "the document root became a link" "$(code domtwo.example /secret.txt) $(tls domtwo.example /secret.txt -o /dev/null -w '%{http_code}')" "403 403"
is "a folder above it became a link" "$(code swap.domtwo.example /secret.txt)" 403
must domtwo SubDomain delsubdomain domain=swap.domtwo.example
is "removal deletes no files" "$(cat /home/domone/public_html/secret.txt)" SECRET
as domtwo bash -c 'cd ~domtwo; rm a public_html; mv kept public_html'

echo "== Redirects"
redirect() { must domone Mime add_redirect "$@"; }
redirect domain=domadd.example redirect=https://domadd.example/ redirect_wildcard=1 redirect_www=0 type=permanent
redirect domain=domone.example src=/old redirect='https://new.example/a%2520b?x=1&y=%2524' type=temp redirect_www=0
redirect domain=domone.example src=/a.b redirect=http://new.example/z redirect_wildcard=1 redirect_www=2 type=permanent
settle
is "to HTTPS" "$(goes plain domadd.example '/x?q=1')" "301 https://domadd.example/x?q=1"
is "without a loop" "$(tls domadd.example /)" added
is "other names of the website stay" "$(plain added.domone.example /)" added
is "a target is taken as it is" "$(goes plain domone.example /old)" '302 https://new.example/a%20b?x=1&y=%24'
is "a dot is only a dot" "$(code www.domone.example /aXb)" 404
listing=$("$bin/uapi" --user=domone --output=json Mime list_redirects)
has "listed" "$listing" "https://new.example/a%20b"
is "everything below" "$(goes plain www.domone.example /a.b/c/d) $(goes tls www.domone.example /a.b)" "301 http://new.example/z/c/d 301 http://new.example/z"
is "only with www, as asked" "$(code domone.example /a.b/c/d)" 404
must domone Mime delete_redirect domain=domone.example src=/old; settle
is "removed" "$(code domone.example /old)" 404

echo "== Suspension"
whm suspendacct user=domone >/dev/null; settle
for n in domone.example shop.domone.example any.domone.example domadd.example dompark.example; do
    is "$n is suspended" "$(both $n | grep -o 'This account is suspended\.' | wc -l)" 2
done
is "the other account is not" "$(both domtwo.example)" "two two"
refused "customers cannot add domains then" "only active" as domone "$bin/uapi" SubDomain addsubdomain domain=z rootdomain=domone.example
whm unsuspendacct user=domone >/dev/null; settle
is "all return" "$(both dompark.example) $(both any.domone.example) $(tls domadd.example /)" "main main wild wild added"

echo "== An older state file and a restart"
serial=$(served domtwo.example -serial)
stop
python3 - "$PANELKEEL_STATE" <<'P'
import json, sys
s = json.load(open(sys.argv[1]))
a = s["ssl"]["accounts"]["domtwo"]
a.update(a.pop("sites")["domtwo.example"])
assert a["installed"]
json.dump(s, open(sys.argv[1], "w"))
P
start; settle
is "the certificate is kept" "$(served domtwo.example -serial)" "$serial"
is "all websites are still there" "$(both domtwo.example) $(both shop.domone.example) $(tls domadd.example /)" "two two moved moved added"

echo "== A configuration that Apache refuses"
count=$(ls $keys/domtwo | wc -l)
echo 'Nonsense' > /etc/apache2/conf-enabled/panelkeel-domains-test.conf
refused "the change fails" "could not update the website" uapi domtwo SubDomain addsubdomain domain=undo rootdomain=domtwo.example
rm /etc/apache2/conf-enabled/panelkeel-domains-test.conf
is "and leaves nothing" "$(grep -c undo $sites/domtwo.conf "$PANELKEEL_STATE" | cut -d: -f2 | tr '\n' ' ')$(ls $keys/domtwo | wc -l)" "0 0 $count"
uapi domtwo SubDomain addsubdomain domain=undo rootdomain=domtwo.example >/dev/null && ok "it works afterwards" || bad "it works afterwards" refused
is "the state file has the new form now" "$(python3 -c 'import json,sys; print(*json.load(open(sys.argv[1]))["ssl"]["accounts"]["domtwo"]["sites"])' "$PANELKEEL_STATE")" "domtwo.example undo.domtwo.example"

echo "== Disk limits"
if [ "$(whm_json quota_enabled | field '["data"]["quota_enabled"]')" = 1 ]; then
    as domone dd if=/dev/zero of=/home/domone/big bs=1M count=400 2>"$dir/dd" && bad "the kernel stops at 300 MB" written || has "the kernel stops at 300 MB" "$(cat "$dir/dd")" quota
else
    has "createacct says that the limit has no effect" "$(field '["metadata"]["output"]["raw"]' <<<"$raw")" "disk"
    has "so does editquota" "$(whm_json editquota user=domone quota=200)" "not enforced"
    echo "note this server cannot enforce disk limits, so enforcement was not tested"
fi

echo "== Removal"
must domone Park unpark domain=dompark.example
"$bin/cpapi2" --user=domone --output=json AddonDomain deladdondomain domain=domadd.example subdomain=added_domone.example >"$dir/api2"
is "API 2 removes a domain" "$(field '["cpanelresult"]["data"][0]["result"]' <"$dir/api2")" 1
must domone SubDomain delsubdomain domain=shop.domone.example
must domone SubDomain delsubdomain domain='*.domone.example'; settle
is "a name below a removed one stays" "$(both deep.shop.domone.example)" "deep deep"
is "removed names are unknown" "$(code dompark.example /) $(code domadd.example /) $(code any.domone.example /) $(names domadd.example)" "404 404 404 DNS:panelkeel-default.invalid"
is "no wildcard file is left" "$(ls $sites | tr '\n' ' ')" "domone.conf domtwo.conf "
is "files stay" "$(cat /home/domone/added/index.html)" added
uapi domtwo Park park domain=domadd.example >/dev/null && ok "a free name can be taken" || bad "a free name can be taken" refused
for u in domone domtwo; do whm removeacct username=$u >/dev/null; done; settle
is "nothing of the accounts is left" "$(ls -d /var/log/apache2/domlogs/*dom* $sites/*dom* $keys/dom* /etc/php/*/fpm/pool.d/*dom* 2>/dev/null)$(grep -o 'dom\(one\|two\|add\)[a-z.]*' "$PANELKEEL_STATE" | sort -u)" ""
apache2ctl configtest 2>/dev/null && ok "Apache's configuration is valid" || bad "Apache's configuration" invalid
[ $failed = 0 ] && echo "all checks passed" || { tail -30 "$dir/broker.log"; exit 1; }
