#!/bin/bash
# Signs REAL zones with PowerDNS on 127.0.0.1 port 5300 and checks the signatures with delv, a validating resolver's tool.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/dnssec.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
command -v delv >/dev/null || { echo "delv is missing: apt-get install bind9-dnsutils" >&2; exit 1; }
users="dskone dsktwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
for f in /etc/powerdns/pdns.d/panelkeel.conf /etc/powerdns/pdns.d/panelkeel-keys.conf /var/named /var/lib/panelkeel-dns; do [ ! -e $f ] || { echo "$f already exists" >&2; exit 1; }; done
! (exec 3<>/dev/tcp/127.0.0.1/5300) 2>/dev/null || { echo "port 5300 is in use" >&2; exit 1; }
dir=$(mktemp -d); server=; broker=
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=192.0.2.10
finish() {
    [ $? = 0 ] || tail -n 30 "$dir"/*.log >&2 || true
    for u in $users; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    [ -z "$broker" ] || kill $broker 2>/dev/null || true
    [ -z "$server" ] || { kill $server 2>/dev/null || true; wait $server 2>/dev/null || true; }
    [ ! -d /run/systemd/system ] || systemctl stop pdns || true
    rm -rf "$dir" /var/named /var/lib/panelkeel-dns /etc/powerdns/pdns.d/panelkeel.conf /etc/powerdns/pdns.d/panelkeel-keys.conf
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
# The result of a call: a value picked with Python, or the reason of a failure.
pick() { python3 -c 'import json,sys
m=json.load(sys.stdin); r=m.get("result") or m
d=r.get("data"); bad=(r.get("errors") or [None])[0] if "metadata" not in m else (None if m["metadata"]["result"] else m["metadata"]["reason"])
print("failed: "+bad if bad else eval(sys.argv[1]))' "$1"; }
root() { local what=$1; shift; "$bin/whmapi1" --output=json "$@" | pick "$what"; }
one() { local what=$1; shift; "$bin/uapi" --user=dskone --output=json "$@" | pick "$what"; }
serial() { dig +short -p 5300 @127.0.0.1 "$1" SOA | cut -d' ' -f3; }
# Asks with the zone's own key as the anchor, as a resolver would that got it from the parent zone.
valid() {
    local zone=$1; shift
    dig +short -p 5300 @127.0.0.1 "$zone" DNSKEY | awk -v z="$zone" '$1==257 {k=""; for(i=4;i<=NF;i++) k=k $i; printf "trust-anchors { \"%s\" static-key %s %s %s \"%s\"; };\n", z, $1, $2, $3, k}' >"$dir/anchor"
    delv -p 5300 @127.0.0.1 -a "$dir/anchor" +root="$zone" "$@" 2>&1 | grep -oE "^; (fully validated|negative response, fully validated|unsigned answer)|resolution failed.*" | sort | head -1
}

"$bin/whmapi1" createacct username=dskone domain=dskone.example >/dev/null
address=127.0.0.1 port=5300 sh -eu deploy/setup/20-dns.sh
has "without the key database it says so" "$(one d DNSSEC enable_dnssec domain=dskone.example)" "failed: The name server of this server is not set up for DNSSEC"
sh -eu deploy/setup/25-dns-keys.sh
sh -eu deploy/setup/25-dns-keys.sh
is "only the name server's user may enter" "$(stat -c '%U %a' /var/lib/panelkeel-dns /var/lib/panelkeel-dns/keys.db | tr '\n' ' ')" "pdns 700 pdns 600 "
[ -d /run/systemd/system ] || start_server
"$bin/whmapi1" createacct username=dsktwo domain=dsktwo.example >/dev/null

# ---- one key ----
is "not signed yet" "$(dig +dnssec +short -p 5300 @127.0.0.1 dskone.example A)" 192.0.2.10
before=$(serial dskone.example)
is "switched on" "$(one 'd["enabled"]["dskone.example"]["nsec_version"]' DNSSEC enable_dnssec domain=dskone.example)" NSEC3
is "the answer is signed at once, and the signature fits" "$(valid dskone.example dskone.example A)" "; fully validated"
is "an alias too" "$(valid dskone.example www.dskone.example A)" "; fully validated"
is "a name that does not exist is proven" "$(valid dskone.example nothing.dskone.example A)" "; negative response, fully validated"
[ "$(serial dskone.example)" -gt "$before" ] && echo "ok   the serial number grew" || { echo "FAIL serial $before, $(serial dskone.example)"; failed=1; }
has "a second time is refused" "$(one d DNSSEC enable_dnssec domain=dskone.example)" "failed: DNSSEC is on"
ds=$(one '[(k["key_tag"],k["algo_num"],g["algo_num"],g["digest"]) for k in d["dskone.example"]["keys"].values() for g in k["digests"] if g["algo_num"]==2][0]' DNSSEC fetch_ds_records domain=dskone.example)
dig +noall +answer -p 5300 @127.0.0.1 dskone.example DNSKEY | dnssec-dsfromkey -2 -f - dskone.example | awk '{print "("$4", "$5", "$6", \x27"tolower($7)"\x27)"}' >"$dir/ds"
is "the DS record is that of the key" "$ds" "$(cat "$dir/ds")"
is "the time of the key is known" "$(one 'abs(__import__("time").time()-list(d["dskone.example"]["keys"].values())[0]["created"])<60' DNSSEC fetch_ds_records domain=dskone.example)" True

"$bin/whmapi1" addzonerecord domain=dskone.example name=new.dskone.example. type=A address=192.0.2.44 class=IN ttl=60 >/dev/null
is "a new record is signed" "$(valid dskone.example new.dskone.example A)" "; fully validated"
"$bin/whmapi1" addzonerecord domain=dskone.example name=sub.dskone.example. type=NS nsdname=ns.example.net. class=IN ttl=60 >/dev/null
is "a delegation stays a delegation" "$(dig +norecurse +dnssec -p 5300 @127.0.0.1 x.sub.dskone.example A | grep -cE 'IN\s+NSEC3|sub.dskone.example.*IN\s+NS')" 2

# ---- denial and keys ----
is "NSEC3 settings" "$(one 'd["enabled"]["dskone.example"]' DNSSEC set_nsec3 domain=dskone.example nsec3_iterations=5 nsec3_narrow=1 nsec3_opt_out=0 nsec3_salt=AB12)" 1
is "are served" "$(dig +short -p 5300 @127.0.0.1 dskone.example NSEC3PARAM)" "1 0 5 AB12"
is "and valid" "$(valid dskone.example nothing.dskone.example A)" "; negative response, fully validated"
is "NSEC" "$(one 'd["disabled"]["dskone.example"]' DNSSEC unset_nsec3 domain=dskone.example)" 1
is "is served" "$(dig +dnssec -p 5300 @127.0.0.1 nothing.dskone.example A | grep -cE 'IN\s+NSEC3')" 0
is "and valid too" "$(valid dskone.example nothing.dskone.example A)" "; negative response, fully validated"
id=$(one 'd["new_key_id"]' DNSSEC add_zone_key domain=dskone.example algo_num=8 key_type=ksk active=1)
count() { dig +short -p 5300 @127.0.0.1 dskone.example DNSKEY | wc -l; }
is "a second key is published" "$(count)" 2
is "the public key" "$(one 'd["dnskey"].replace(" ","")' DNSSEC export_zone_dnskey domain=dskone.example key_id=$id)" "$(dig +short -p 5300 @127.0.0.1 dskone.example DNSKEY | awk '$3==8' | tr -d ' ')"
private=$("$bin/uapi" --user=dskone --output=json DNSSEC export_zone_key domain=dskone.example key_id=$id | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["data"]["key_content"])')
has "root gets the private key" "$private" "PrivateExponent"
is "off" "$(one 'd["success"]' DNSSEC deactivate_zone_key domain=dskone.example key_id=$id)" 1
is "on" "$(one 'd["success"]' DNSSEC activate_zone_key domain=dskone.example key_id=$id)" 1
is "removed" "$(one 'd["success"]' DNSSEC remove_zone_key domain=dskone.example key_id=$id)" 1
is "and gone" "$(count)" 1
is "imported again" "$(one 'd["success"]' DNSSEC import_zone_key domain=dskone.example key_type=ksk "key_data=$private")" 1
is "it is the same key" "$(dig +short -p 5300 @127.0.0.1 dskone.example DNSKEY | wc -l) $(valid dskone.example dskone.example A)" "2 ; fully validated"
has "a wrong key is refused" "$(one d DNSSEC import_zone_key domain=dskone.example key_type=ksk $'key_data=Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: SECRETSECRET\n')" "failed: "
is "and changes nothing" "$(count) $(valid dskone.example dskone.example A)" "2 ; fully validated"

# ---- two keys, as root ----
is "RSA with two keys" "$(root 'd["domains"][0]["enabled"]' enable_dnssec_for_domains domain=dsktwo.example algo_num=8)" 1
is "a KSK and a ZSK" "$(root 'sorted(k["key_type"] for k in d["domains"][0]["ds_records"]["keys"].values())' fetch_ds_records_for_domains domain=dsktwo.example)" "['KSK', 'ZSK']"
is "valid" "$(valid dsktwo.example dsktwo.example MX)" "; fully validated"

# ---- attacks ----
keys=$(dig +short -p 5300 @127.0.0.1 dsktwo.example DNSKEY | sort | sha256sum)
for call in "disable_dnssec" "fetch_ds_records" "unset_nsec3" "export_zone_key key_id=1" "remove_zone_key key_id=1" "add_zone_key algo_num=13 key_type=ksk"; do
    # shellcheck disable=SC2086
    has "a customer cannot $call for another" "$(one d DNSSEC $call domain=dsktwo.example)" "failed: There is no DNS zone"
done
is "and changed nothing" "$(dig +short -p 5300 @127.0.0.1 dsktwo.example DNSKEY | sort | sha256sum)" "$keys"
# As the web server asks for a signed-in customer: with a session, not as root.
ask() { setpriv --reuid "$1" --regid "$1" --clear-groups "$bin/uapi" --output=json "${@:3}" 2>/dev/null | pick "$2" 2>/dev/null || echo "failed: no answer"; }
has "a customer does not get even the own private key" "$(ask dskone 'd["key_content"]' DNSSEC export_zone_key domain=dskone.example key_id=1)" "failed: "
is "the key database is closed to accounts" "$(setpriv --reuid dskone --regid dskone --clear-groups cat /var/lib/panelkeel-dns/keys.db 2>/dev/null | wc -c)" 0
# The name server's user could be taken over through the network, so nothing may run as root on its files.
is "root wrote nothing in the name server's folder" "$(find /var/lib/panelkeel-dns -user root | wc -l)" 0
is "no private key in logs, state or arguments" "$(grep -lE 'PrivateKey:|PrivateExponent|SECRETSECRET' "$dir"/*.log "$PANELKEEL_STATE" /var/named -r 2>/dev/null)" ""

# ---- the end ----
is "switched off" "$(one 'd["disabled"]["dskone.example"]' DNSSEC disable_dnssec domain=dskone.example)" 1
is "no key is left" "$(count) $(dig +dnssec +short -p 5300 @127.0.0.1 dskone.example A)" "0 192.0.2.10"
"$bin/whmapi1" removeacct username=dsktwo >/dev/null
is "keys go with the zone" "$(sqlite3 /var/lib/panelkeel-dns/keys.db "SELECT count(*) FROM cryptokeys; SELECT count(*) FROM domainmetadata" | tr '\n' ' ')" "0 0 "
[ $failed = 0 ] && echo "all checks passed" || exit 1
