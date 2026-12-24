#!/bin/bash
# Two REAL servers that copy zones from each other: PowerDNS on 127.0.0.1 and 127.0.0.2, port 5300, each with a broker.
# The second one has its own view of the folders that both would use.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/dns-copies.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
[ ! -d /run/systemd/system ] || { echo "this test starts its own name servers, so it needs a machine without systemd" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
command -v delv >/dev/null || { echo "delv is missing: apt-get install bind9-dnsutils" >&2; exit 1; }
users="dcaone dcatwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
for f in /etc/powerdns/pdns.d/panelkeel.conf /etc/powerdns/pdns.d/panelkeel-keys.conf /var/named /var/lib/panelkeel-dns; do [ ! -e $f ] || { echo "$f already exists" >&2; exit 1; }; done
for a in 127.0.0.1 127.0.0.2; do ! (exec 3<>/dev/tcp/$a/5300) 2>/dev/null || { echo "port 5300 is in use" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"; started=()
finish() {
    [ $? = 0 ] || tail -n 12 "$dir"/*.log >&2 || true
    A removeacct username=dcaone >/dev/null 2>&1 || true
    B removeacct username=dcatwo >/dev/null 2>&1 || true
    # Only what this script started.
    for p in "${started[@]}"; do kill $p 2>/dev/null || true; done
    for p in "${started[@]}"; do wait $p 2>/dev/null || true; done
    rm -rf "$dir" /var/named /var/lib/panelkeel-dns /etc/powerdns/pdns.d/panelkeel.conf /etc/powerdns/pdns.d/panelkeel-keys.conf /run/pdns
}
# Runs something on the second server.
on_b() { nsenter -t $b_view -m -w -- "$@"; }
one=(env PANELKEEL_SOCKET=$dir/a/broker.sock PANELKEEL_STATE=$dir/a/state/state.json PANELKEEL_SHARED_IP=192.0.2.10)
two=(env PANELKEEL_SOCKET=$dir/b/broker.sock PANELKEEL_STATE=$dir/b/state/state.json PANELKEEL_SHARED_IP=192.0.2.20)
A() { "${one[@]}" "$bin/whmapi1" --output=json "$@"; }
B() { on_b "${two[@]}" "$bin/whmapi1" --output=json "$@"; }
mkdir -p "$dir/a" "$dir/b" "$dir"/view/{named,pdns.d,keys,run} /var/named /var/lib/panelkeel-dns
install -d -o pdns -g pdns /run/pdns
cp -p /etc/powerdns/pdns.d/* "$dir/view/pdns.d/"
# The view of the second server: other folders at the same places.
unshare -m --propagation private sh -c "
    mount --bind $dir/view/named /var/named; mount --bind $dir/view/pdns.d /etc/powerdns/pdns.d
    mount --bind $dir/view/keys /var/lib/panelkeel-dns; mount --bind $dir/view/run /run/pdns; touch $dir/view/ready; exec sleep 600" 9>&- & b_view=$!
started+=($b_view)
trap finish EXIT
for _ in $(seq 50); do [ -e "$dir/view/ready" ] && break; sleep 0.1; done
on_b chown pdns:pdns /run/pdns

address=127.0.0.1 port=5300 sh -eu deploy/setup/20-dns.sh; sh -eu deploy/setup/25-dns-keys.sh
address=127.0.0.1 port=5300 on_b sh -eu deploy/setup/20-dns.sh; on_b sh -eu deploy/setup/25-dns-keys.sh
on_b sed -i 's/^local-address=.*/local-address=127.0.0.2\nquery-local-address=127.0.0.2/' /etc/powerdns/pdns.d/panelkeel.conf
setpriv --reuid pdns --regid pdns --clear-groups pdns_server --guardian=no --daemon=no --write-pid=no 9>&- >>"$dir/pdns-a.log" 2>&1 & a_dns=$!; started+=($a_dns)
nsenter -t $b_view -m -- setpriv --reuid pdns --regid pdns --clear-groups pdns_server --guardian=no --daemon=no --write-pid=no 9>&- >>"$dir/pdns-b.log" 2>&1 & b_dns=$!; started+=($b_dns)
"${one[@]}" "$bin/panelkeel-broker" 2>"$dir/broker-a.log" 9>&- & started+=($!)
nsenter -t $b_view -m -- "${two[@]}" "$bin/panelkeel-broker" 2>"$dir/broker-b.log" 9>&- & started+=($!)
for _ in $(seq 50); do [ -S "$dir/a/broker.sock" ] && [ -S "$dir/b/broker.sock" ] && pdns_control rping >/dev/null 2>&1 && on_b pdns_control rping >/dev/null 2>&1 && break; sleep 0.1; done

failed=0
is() { if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2], wanted [$3]"; failed=1; fi; }
has() { if [[ "$2" == *"$3"* ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2], wanted [$3]"; failed=1; fi; }
pick() { python3 -c 'import json,sys
m=json.load(sys.stdin); d=m.get("data"); print("failed: "+m["metadata"]["reason"] if not m["metadata"]["result"] else eval(sys.argv[1]))' "$1"; }
ask() { local at=$1; shift; dig +short +norecurse +tries=1 +time=1 -p 5300 @127.0.0.$at "$@"; }
# Waits until a question has this answer: name servers talk to each other in their own time.
soon() { local what=$1 want=$2 got; shift 2; for _ in $(seq 40); do got=$("$@" 2>&1 || true); [[ "$got" == "$want" ]] && break; sleep 0.25; done; is "$what" "$got" "$want"; }
transfer() { dig +tries=1 +time=1 -p 5300 @127.0.0.1 "$@" AXFR | grep -c "IN" || true; }
follow_a() { A panelkeel_check_dns_partners | pick 'd["partners"][0]["zones"]'; }
follow_b() { B panelkeel_check_dns_partners | pick 'd["partners"][0]["zones"]'; }

A createacct username=dcaone domain=dcaone.example >/dev/null
A adddns domain=provider.example ip=192.0.2.10 >/dev/null
B createacct username=dcatwo domain=dcatwo.example >/dev/null
is "before that they know nothing of each other" "$(ask 2 dcaone.example A)$(ask 1 dcatwo.example A)" ""

# ---- two servers become partners ----
made=$(A panelkeel_add_dns_partner name=Two address=127.0.0.2 port=5300)
key=$(pick 'd["key"]' <<<"$made"); id=$(pick 'd["id"]' <<<"$made")
is "the second server takes the key" "$(B panelkeel_add_dns_partner name=One address=127.0.0.1 port=5300 key="$key" | pick 'd["id"]')" "$id"
soon "the second server learns of two zones" 2 follow_b
soon "the first one of one" 1 follow_a
soon "a zone of the first is answered by the second" 192.0.2.10 ask 2 dcaone.example A
soon "and the other way round" 192.0.2.20 ask 1 dcatwo.example A
is "with authority" "$(dig +norecurse -p 5300 @127.0.0.2 www.dcaone.example | grep -c 'flags: qr aa')" 1
is "the partner's zone is not listed as ours" "$(A listzones | pick '"dcatwo.example" in str(d)')" False

[ $failed = 0 ] || exit 1

# ---- changes follow ----
A addzonerecord domain=dcaone.example name=new.dcaone.example. type=A address=192.0.2.44 class=IN ttl=60 >/dev/null
soon "a new record arrives" 192.0.2.44 ask 2 new.dcaone.example A
A adddns domain=second.example ip=192.0.2.11 trueowner=dcaone >/dev/null
soon "a new zone is found" 3 follow_b
soon "and answered" 192.0.2.11 ask 2 second.example A
A killdns domain=second.example >/dev/null
soon "a removed zone goes" 2 follow_b
soon "and is no longer answered" "" ask 2 second.example A
is "its file is gone too" "$(on_b sh -c 'ls /var/lib/panelkeel-dns/copies' | grep -c second || true)" 0

# ---- signed zones ----
A enable_dnssec_for_domains domain=dcaone.example >/dev/null
valid() {
    ask 1 dcaone.example DNSKEY | awk '$1==257 {k=""; for(i=4;i<=NF;i++) k=k $i; printf "trust-anchors { \"dcaone.example\" static-key %s %s %s \"%s\"; };\n", $1, $2, $3, k}' >"$dir/anchor"
    delv -p 5300 @127.0.0.2 -a "$dir/anchor" +root=dcaone.example "$@" 2>&1 | grep -oE "^; (fully validated|negative response, fully validated|unsigned answer)|resolution failed.*" | sort | head -1
}
soon "the copy of a signed zone is signed, with the first server's key" "; fully validated" valid new.dcaone.example A
soon "also for names that do not exist" "; negative response, fully validated" valid nothing.dcaone.example A
is "the second server has no key for it" "$(on_b sqlite3 /var/lib/panelkeel-dns/keys.db "select count(*) from cryptokeys")" 0
has "narrow mode is refused while there is a partner" "$(A set_nsec3_for_domains domain=dcaone.example nsec3_iterations=0 nsec3_narrow=1 nsec3_opt_out=0 nsec3_salt=- | pick d)" "failed: The zone is copied"

# ---- attacks ----
is "nobody gets a zone without the key" "$(transfer dcaone.example)" 0
is "nor with another key" "$(transfer -y "hmac-sha256:pk-$id:$(head -c33 /dev/zero | base64)" dcaone.example)" 0
is "nor the list of zones" "$(transfer "a.$id.panelkeel.invalid")" 0
is "nor a copy, not even with the key" "$(transfer -y "hmac-sha256:pk-$id:${key#pk-*-}" dcatwo.example)" 0
[ "$(transfer -y "hmac-sha256:pk-$id:${key#pk-*-}" dcaone.example)" -gt 5 ] && echo "ok   the key does work" || { echo "FAIL the key does not work"; failed=1; }
B adddns domain=www.dcaone.example ip=192.0.2.66 >"$dir/stolen" || true
has "a name below a copy cannot be made here" "$(pick d <"$dir/stolen")" "failed: Another server"
B panelkeel_change_dns_partner id=$id receives=0 >/dev/null
is "a server that takes no copies has none" "$(ask 2 dcaone.example A)" ""
B adddns domain=evil.provider.example ip=192.0.2.66 >/dev/null
B adddns domain=dcaone.example ip=192.0.2.66 >/dev/null
B adddns domain=mail.dcaone.example ip=192.0.2.66 >/dev/null
soon "the partner's list has them" 3 sh -c "grep -cE 'PTR.*(evil.provider|dcaone).example' /var/lib/panelkeel-dns/copies/b.$id.panelkeel.invalid.db"
is "but no zone here is replaced" "$(follow_a) $(ask 1 dcaone.example A) $(ask 1 mail.dcaone.example A | tail -1)" "1 192.0.2.10 192.0.2.10"
is "nor a part of the server's own" "$(ask 1 evil.provider.example A)" ""
is "and it says so" "$(A panelkeel_dns_partner_zones id=$id | pick 'sorted(r["zone"] for r in d["refused"])')" "['dcaone.example', 'evil.provider.example', 'mail.dcaone.example']"
has "a customer cannot get a partner's domain" "$(A createacct username=dcathree domain=shop.dcatwo.example | pick d)" "failed: "
for f in /var/lib/panelkeel-dns/keys.db "/var/lib/panelkeel-dns/copies/b.$id.panelkeel.invalid.db" /var/named/dcaone.example.db "$dir/a/state/state.json"; do
    is "an account cannot read $(basename "$f" | sed "s/$id/ID/")" "$(setpriv --reuid dcaone --regid dcaone --clear-groups cat "$f" 2>&1 | grep -c 'Permission denied')" 1
done
is "the key is in no log" "$(grep -lF "${key#pk-*-}" "$dir"/*.log | wc -l)" 0

# ---- one server is away ----
kill $b_dns; wait $b_dns 2>/dev/null || true
is "the copies of a server that is away stay" "$(follow_a) $(ask 1 dcatwo.example A)" "1 192.0.2.20"
has "a zone can still be changed" "$(A addzonerecord domain=dcaone.example name=late.dcaone.example. type=A address=192.0.2.45 class=IN ttl=60 | pick '"done"')" "done"

# ---- the end ----
A panelkeel_remove_dns_partner id=$id >/dev/null
is "a removed partner's zones go with it" "$(ask 1 dcatwo.example A)$(ls /var/lib/panelkeel-dns/copies)" ""
is "and so does its key" "$(transfer -y "hmac-sha256:pk-$id:${key#pk-*-}" dcaone.example) $(sqlite3 /var/lib/panelkeel-dns/keys.db "select count(*) from tsigkeys; select count(*) from domainmetadata where kind like '%TSIG%' or kind='ALSO-NOTIFY'" | tr '\n' ' ')" "0 0 0 "
is "our own zones go on" "$(ask 1 dcaone.example A)" 192.0.2.10
is "the list of zones is gone" "$(ls /var/named | grep -c invalid || true)" 0

[ $failed = 0 ] && echo "all checks passed"
exit $failed
