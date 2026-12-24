#!/bin/bash
# Serves REAL zones with PowerDNS on 127.0.0.1 port 5300 and asks for them with dig.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/dns.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
users="dnsone dnstwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
for f in /etc/powerdns/pdns.d/panelkeel.conf /var/named; do [ ! -e $f ] || { echo "$f already exists" >&2; exit 1; }; done
! (exec 3<>/dev/tcp/127.0.0.1/5300) 2>/dev/null || { echo "port 5300 is in use" >&2; exit 1; }
dir=$(mktemp -d); server=; broker=
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=192.0.2.10
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["reason"], m.get("output",{}).get("raw","")); sys.exit(1-m["result"])'; }
finish() {
    [ $? = 0 ] || tail -n 30 "$dir"/*.log >&2 || true
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    [ -z "$broker" ] || kill $broker 2>/dev/null || true
    [ -z "$server" ] || kill -CONT $server 2>/dev/null || true
    [ -z "$server" ] || { kill $server 2>/dev/null || true; wait $server 2>/dev/null || true; }
    [ ! -d /run/systemd/system ] || systemctl stop pdns || true
    rm -rf "$dir" /var/named /etc/powerdns/pdns.d/panelkeel.conf
    [ -z "$server" ] || rm -rf /run/pdns
}
trap finish EXIT
start_server() {
    if [ -d /run/systemd/system ]; then systemctl restart pdns; return; fi
    install -d -o pdns -g pdns /run/pdns
    setpriv --reuid pdns --regid pdns --clear-groups pdns_server --guardian=no --daemon=no --write-pid=no 9>&- >>"$dir/pdns.log" 2>&1 & server=$!
    for _ in $(seq 50); do pdns_control rping >/dev/null 2>&1 && break; sleep 0.1; done
}
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & broker=$!
for _ in $(seq 50); do [ -S "$PANELKEEL_SOCKET" ] && break; sleep 0.1; done

failed=0
is() { if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2], wanted [$3]"; failed=1; fi; }
has() { if [[ "$2" == *"$3"* ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2], wanted [$3]"; failed=1; fi; }
good() { local name=$1 out; shift; if out=$(whm "$@"); then echo "ok   $name"; else echo "FAIL $name: $out"; failed=1; fi; }
bad() { local name=$1 out; shift; if out=$(whm "$@"); then echo "FAIL $name: $out"; failed=1; else echo "ok   $name"; fi; }
ask() { dig +short +norecurse +tries=1 +time=3 -p 5300 @127.0.0.1 "$@"; }
status() { dig +norecurse +tries=1 +time=3 -p 5300 @127.0.0.1 "$@" | grep -o 'status: [A-Z]*' | cut -c9-; }
serial() { ask "$1" SOA | cut -d' ' -f3; }
# Line of a record in dumpzone, by name and type.
line() { "$bin/whmapi1" --output=json dumpzone domain="$1" | python3 -c 'import json,sys
print(next(r["Line"] for r in json.load(sys.stdin)["data"]["zone"] if r["name"]==sys.argv[1]+"." and r["type"]==sys.argv[2]))' "$2" "$3"; }
# Sends one operation to the broker, as the uapi functions do for a customer.
broker_op() { python3 - "$PANELKEEL_SOCKET" "$1" <<'P'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall(json.dumps({"auth": "local_root", "op": {"dns": json.loads(sys.argv[2])}}).encode() + b"\n")
print(s.makefile().readline().strip())
P
}

# ---- before the name server exists ----
made=$(whm createacct username=dnsone domain=dnsone.example)
has "an account without a name server says so" "$made" "saved, but not served"
is "and writes no zone file" "$(ls /var/named 2>/dev/null)" ""

address=127.0.0.1 port=5300 sh -eu deploy/setup/20-dns.sh
[ -d /run/systemd/system ] || start_server
is "the server knows nothing yet" "$(status dnstwo.example A) $(status dnsone.example A)" "REFUSED REFUSED"
good "configure name servers" update_nameservers_config nameserver=ns1.dnstwo.example nameserver2=ns2.dnstwo.example
made=$(whm createacct username=dnstwo domain=dnstwo.example)
has "createacct names the name servers" "$made" "NameServer: ns1.dnstwo.example"
[[ "$made" != *"not served"* ]] && echo "ok   and the zone is served" || { echo "FAIL served: $made"; failed=1; }

# ---- the default zone ----
is "address of the domain" "$(ask dnstwo.example A)" 192.0.2.10
is "www is an alias" "$(ask www.dnstwo.example A | tr '\n' ' ')" "dnstwo.example. 192.0.2.10 "
is "name servers" "$(ask dnstwo.example NS | sort | tr '\n' ' ')" "ns1.dnstwo.example. ns2.dnstwo.example. "
is "name servers inside the zone have an address" "$(ask ns1.dnstwo.example A)" 192.0.2.10
is "mail goes to the domain" "$(ask dnstwo.example MX)" "0 dnstwo.example."
is "the zone from before the name server is served too" "$(ask dnsone.example A)" 192.0.2.10
is "unknown names" "$(status nothing.dnstwo.example A)" NXDOMAIN
is "other people's names" "$(status example.com A)" REFUSED

# ---- editing ----
before=$(serial dnstwo.example); stamp=$(stat -c %Y.%i /var/named/dnsone.example.db)
is "a name before it exists" "$(status shop.dnstwo.example A)" NXDOMAIN
good "add a record" addzonerecord domain=dnstwo.example name=shop.dnstwo.example. type=A address=192.0.2.20 ttl=300 class=IN
is "it is served at once" "$(ask shop.dnstwo.example A)" 192.0.2.20
is "the serial number grew" "$(serial dnstwo.example)" $((before + 1))
good "change it" editzonerecord domain=dnstwo.example line="$(line dnstwo.example shop.dnstwo.example A)" ttl=300 address=192.0.2.21
is "the change is served" "$(ask shop.dnstwo.example A)" 192.0.2.21
good "remove it" removezonerecord zone=dnstwo.example line="$(line dnstwo.example shop.dnstwo.example A)"
is "it is gone" "$(status shop.dnstwo.example A)" NXDOMAIN
is "the other zone's file was not touched" "$(stat -c %Y.%i /var/named/dnsone.example.db)" "$stamp"

now=$(serial dnstwo.example); long=$(printf 'k%.0s' $(seq 700))
digest=$(printf 'ab%.0s' $(seq 32))
good "mass edit with every type" mass_edit_dns_zone zone=dnstwo.example serial=$now \
    'add={"dname":"v6","ttl":60,"record_type":"AAAA","data":["2001:db8:0:0::1"]}' \
    'add={"dname":"dkim._domainkey","ttl":60,"record_type":"TXT","data":["v=DKIM1; p='"$long"'"]}' \
    'add={"dname":"odd","ttl":60,"record_type":"TXT","data":["a\"b\\c; (é)\n","two"]}' \
    'add={"dname":"_sip._tcp","ttl":60,"record_type":"SRV","data":["1","2","5060","sip.dnstwo.example."]}' \
    'add={"dname":"@","ttl":60,"record_type":"CAA","data":["0","issue","letsencrypt.org"]}' \
    'add={"dname":"ptr","ttl":60,"record_type":"PTR","data":["host.example.net."]}' \
    'add={"dname":"sub","ttl":60,"record_type":"NS","data":["ns.example.net."]}' \
    'add={"dname":"sub","ttl":60,"record_type":"DS","data":["2642","8","2","'"$digest"'"]}' \
    'add={"dname":"sub","ttl":90,"record_type":"NS","data":["ns2.example.net."]}' \
    'add={"dname":"*.wild","ttl":60,"record_type":"A","data":["192.0.2.30"]}'
is "AAAA" "$(ask v6.dnstwo.example AAAA)" 2001:db8::1
is "long TXT" "$(ask dkim._domainkey.dnstwo.example TXT | tr -d '" ')" "v=DKIM1;p=$long"
is "TXT with special characters" "$(ask odd.dnstwo.example TXT)" '"a\"b\\c; (\195\169)\010" "two"'
is "SRV" "$(ask _sip._tcp.dnstwo.example SRV)" "1 2 5060 sip.dnstwo.example."
is "CAA" "$(ask dnstwo.example CAA)" '0 issue "letsencrypt.org"'
is "PTR" "$(ask ptr.dnstwo.example PTR)" host.example.net.
is "delegation" "$(dig +norecurse -p 5300 @127.0.0.1 x.sub.dnstwo.example A | grep -c "IN.NS")" 2
is "DS" "$(ask sub.dnstwo.example DS | tr -d ' ')" "264282${digest^^}"
is "wildcard" "$(ask any.wild.dnstwo.example A)" 192.0.2.30
bad "a stale serial number" mass_edit_dns_zone zone=dnstwo.example serial=$now 'add={"dname":"x","ttl":60,"record_type":"A","data":["192.0.2.1"]}'
is "its record is not served" "$(status x.dnstwo.example A)" NXDOMAIN
good "a reverse zone" adddns domain=2.0.192.in-addr.arpa ip=192.0.2.10 template=simple
good "a reverse record" addzonerecord domain=2.0.192.in-addr.arpa zone=2.0.192.in-addr.arpa name=10 type=PTR ptrdname=host.dnstwo.example. class=IN
is "reverse lookup" "$(ask -x 192.0.2.10)" host.dnstwo.example.
good "remove a zone" killdns domain=2.0.192.in-addr.arpa
is "its file is gone" "$(ls /var/named/2.0.192.in-addr.arpa.db 2>/dev/null)" ""
is "and it is not served" "$(status -x 192.0.2.10)" REFUSED
good "reset" resetzone domain=dnstwo.example
is "a reset removes records but keeps TXT" "$(status v6.dnstwo.example AAAA) $(ask odd.dnstwo.example TXT | wc -l)" "NXDOMAIN 1"

# ---- attacks ----
one=$(serial dnsone.example); [ -n "$one" ]
record='{"dname":"evil.dnsone.example.","ttl":60,"record_type":"A","data":["192.0.2.66"]}'
has "a customer cannot edit another's zone" "$(broker_op '{"edit_zone":{"account":"dnstwo","zone":"dnsone.example","serial":null,"add":['"$record"'],"edit":[],"remove":[]}}')" "There is no DNS zone"
has "nor read it" "$(broker_op '{"parse_zone":{"account":"dnstwo","zone":"dnsone.example"}}')" "There is no DNS zone"
has "nor put its names into their own zone" "$(broker_op '{"edit_zone":{"account":"dnstwo","zone":"dnstwo.example","serial":null,"add":['"$record"'],"edit":[],"remove":[]}}')" "is not part of the zone"
bad "nor get a zone below it" adddns domain=shop.dnsone.example ip=192.0.2.66 trueowner=dnstwo
bad "nor an account below it" createacct username=dnsthree domain=shop.dnsone.example
bad "a second account for the domain" createacct username=dnsthree domain=dnsone.example
for text in $'x\n$INCLUDE /etc/passwd' $'x\nevil 60 IN A 192.0.2.66' '$GENERATE 1-9 a$ A 192.0.2.66' $'x" )\nevil 60 IN A 192.0.2.66 ;'; do
    bad "injection through a name" addzonerecord domain=dnsone.example "name=$text" type=A address=192.0.2.1
    bad "injection through a target" addzonerecord domain=dnsone.example name=x type=CNAME "cname=$text"
    bad "injection through a type" addzonerecord domain=dnsone.example name=x "type=$text" address=192.0.2.1
done
bad "a LUA record" mass_edit_dns_zone zone=dnsone.example serial="$one" 'add={"dname":"x","ttl":1,"record_type":"LUA","data":["A","os.execute()"]}'
is "none of them changed the zone" "$(serial dnsone.example)" "$one"
good "hostile text in a TXT record is only text" mass_edit_dns_zone zone=dnsone.example serial="$one" 'add={"dname":"t","ttl":60,"record_type":"TXT","data":["\"\nevil 60 IN A 192.0.2.66\n$INCLUDE /etc/passwd"]}'
is "and adds no name" "$(status evil.dnsone.example A) $(ask t.dnsone.example TXT | grep -c INCLUDE)" "NXDOMAIN 1"
is "nobody can copy the zone" "$(dig -p 5300 @127.0.0.1 dnsone.example AXFR | grep -c 'IN.*NS')" 0
is "accounts cannot read the zone files" "$(setpriv --reuid dnstwo --regid dnstwo --clear-groups cat /var/named/dnsone.example.db 2>/dev/null)" ""

# ---- failures ----
now=$(serial dnstwo.example); list=$(sha256sum < /var/named/panelkeel-zones.conf)
mkdir /var/named/panelkeel-zones.conf.new
bad "a zone list that cannot be written" adddns domain=broken.example ip=192.0.2.1
rmdir /var/named/panelkeel-zones.conf.new
is "is undone" "$(ls /var/named/broken.example.db 2>/dev/null)$(sha256sum < /var/named/panelkeel-zones.conf) $(status broken.example A)" "$list REFUSED"
bad "the zone is not recorded either" killdns domain=broken.example
if [ -n "$server" ]; then
    kill -STOP $server
    out=$(whm addzonerecord domain=dnstwo.example name=late type=A address=192.0.2.40 2>&1) || true
    kill -CONT $server
    has "a server that hangs does not hang the panel" "$out" "."
    kill $server; wait $server 2>/dev/null || true; server=
    out=$(whm addzonerecord domain=dnstwo.example name=down type=A address=192.0.2.41)
    has "a stopped server is reported" "$out" "not served"
    start_server
    is "and serves the change when it is back" "$(ask down.dnstwo.example A)" 192.0.2.41
fi

# ---- tools of the administrator ----
ttls() { dig +noall +answer +norecurse +tries=1 +time=3 -p 5300 @127.0.0.1 dnstwo.example "$1" | awk '{print $2}' | sort -u | tr '\n' ' '; }
good "one time to live for a zone" panelkeel_set_zone_ttl zone=dnstwo.example ttl=77
is "its records have it" "$(ttls A)$(ttls NS)$(ttls MX)" "77 77 77 "
bad "none changes if one is missing" panelkeel_set_zone_ttl zone=dnstwo.example zone-1=nobody.example ttl=99
is "it is the old one" "$(ttls A)" "77 "
bad "a time that is none" panelkeel_set_zone_ttl zone=dnstwo.example ttl=-5
echo "junk" > /var/named/dnstwo.example.db; echo "old" > /var/named/gone.example.db; echo "mine" > /var/named/readme.txt
ln -s /etc/passwd /var/named/link.example.db
cleaned=$("$bin/whmapi1" --output=json panelkeel_clean_dns | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(sorted(d["repaired"]), sorted(d["removed"]))')
has "a clean-up repairs what somebody changed" "$cleaned" "dnstwo.example"
has "and names what it removed" "$cleaned" "gone.example"
is "the zone answers" "$(ask dnstwo.example A)" 192.0.2.10
is "only zone files are gone, and no link was followed" "$(ls /var/named/gone.example.db 2>/dev/null)$(cat /var/named/readme.txt) $(grep -c ^root: /etc/passwd)" "mine 1"
rm -f /var/named/readme.txt /var/named/link.example.db
is "nothing is left to clean" "$("$bin/whmapi1" --output=json panelkeel_clean_dns | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(d["repaired"], d["removed"])')" "[] []"
has "the report names the zones of a name server" "$("$bin/whmapi1" --output=json panelkeel_name_server_report)" "dnstwo.example"

# ---- more domains of an account ----
good "allow more domains" modifyacct user=dnsone MAXADDON=1 MAXPARK=1
customer() { "$bin/uapi" --user=dnsone --output=json "$@" >/dev/null; }
customer SubDomain addsubdomain domain=shop rootdomain=dnsone.example
customer SubDomain addsubdomain domain='*' rootdomain=dnsone.example
customer AddonDomain addaddondomain newdomain=dnsadd.example subdomain=more
customer Park park domain=dnspark.example
is "a subdomain has an address" "$(ask shop.dnsone.example A) $(ask www.shop.dnsone.example A)" "192.0.2.10 192.0.2.10"
is "a wildcard too" "$(ask anything.dnsone.example A)" 192.0.2.10
is "addon domains and aliases have zones" "$(ask dnsadd.example A) $(ask more.dnsone.example A) $(ask dnspark.example A)" "192.0.2.10 192.0.2.10 192.0.2.10"
customer AddonDomain deladdondomain domain=dnsadd.example subdomain=more_dnsone.example
customer SubDomain delsubdomain domain='*.dnsone.example'
is "removed with the domain" "$(status dnsadd.example A) $(status more.dnsone.example A) $(ask dnspark.example A)" "REFUSED NXDOMAIN 192.0.2.10"

# ---- the end of an account ----
good "suspend" suspendacct user=dnsone
is "a suspended account keeps its zone" "$(ask dnsone.example A)" 192.0.2.10
good "remove an account" removeacct username=dnsone
is "its zone is gone" "$(status dnsone.example A) $(status dnspark.example A) $(ls /var/named/dnsone.example.db /var/named/dnspark.example.db 2>/dev/null)" "REFUSED REFUSED "
is "the other still works" "$(ask dnstwo.example A)" 192.0.2.10
[ $failed = 0 ] && echo "all checks passed" || exit 1
