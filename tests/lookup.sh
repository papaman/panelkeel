#!/bin/bash
# Asks a stand-in of the public DNS through the real helper: names, name servers and the names of addresses,
# as the administrator and as two REAL accounts that try each other's domains.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/lookup.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
. "$(dirname "$0")/gate.sh"
# The server is behind address translation: nothing here has this address.
watch_here=203.0.113.7
. "$(dirname "$0")/watch.sh"
for u in lookone looktwo; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"; mkdir "$dir/run"
export PANELKEEL_SOCKET=$dir/run/broker.sock PANELKEEL_USER_SOCKET=$dir/run/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=$watch_here
broker="" own_dns="" failed=0
whm_json() { "$bin/whmapi1" --output=json "$@"; }
whm() { whm_json "$@" | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["reason"]); sys.exit(1-m["result"])'; }
uapi_json() { local u=$1; shift; "$bin/uapi" --user="$u" --output=json "$@"; }
uapi() { uapi_json "$@" | python3 -c 'import json,sys; r=json.load(sys.stdin); r=r.get("result", r); print(*(r["errors"] or r["messages"] or [])); sys.exit(1-r["status"])'; }
# An expression over the data `d` of the answer.
root() { local e=$1; shift; whm_json "$@" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(eval(sys.argv[1]))' "$e"; }
one() { local e=$1; shift; uapi_json lookone "$@" | python3 -c 'import json,sys; r=json.load(sys.stdin); d=r.get("result", r)["data"]; print(eval(sys.argv[1]))' "$e"; }
finish() {
    for u in lookone looktwo; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    [ -z "$broker" ] || kill "$broker" 2>/dev/null || true
    [ -z "$own_dns" ] || kill "$own_dns" 2>/dev/null || true
    for n in 1 2 3; do ip netns del pkway$n 2>/dev/null || true; done
    stop_gate
    stop_watch
    rm -rf "$dir"
}
trap finish EXIT
"$bin/panelkeel-broker" 2>>"$dir/broker.log" 9>&- & broker=$!
for _ in $(seq 100); do ! "$bin/whmapi1" --output=json listaccts 2>/dev/null | grep -q '"result":1' || break; sleep 0.1; done

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1: $2"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "[$2] lacks [$3]"; fi; }
# Name, part of the reason, then a command that must fail.
refused() { local name=$1 why=$2 out; shift 2; if out=$("$@" 2>&1); then bad "$name" "accepted: $out"; else has "$name" "$out" "$why"; fi; }

for u in lookone looktwo; do whm createacct username=$u domain=$u.example >/dev/null; done
zone_set 'z["away"].update({"far.example":"198.51.100.9","four.far.example":"198.51.100.10"})
z["aaaa"]["far.example"]="2001:db8::9"
z["more"].update({"far.example":{"MX":[[10,"mx.far.example"]]},"www.far.example":{"CNAME":"far.example"},
  "a.loop.example":{"CNAME":"b.loop.example"},"b.loop.example":{"CNAME":"a.loop.example"},
  "nomail.example":{"MX":[[0,""]]}})
z["missing"]+=["free.example"]'

echo "== Names"
is "the address of a name server" "$(root 'd["ip"]' lookupnsip host=far.example)" 198.51.100.9
is "both of its addresses" "$(root 'sorted(d.items())' lookupnsips host=far.example)" "[('ipv4', '198.51.100.9'), ('ipv6', '2001:db8::9')]"
is "only the one that exists" "$(root 'd' lookupnsips host=four.far.example)" "{'ipv4': '198.51.100.10'}"
is "an alias is followed" "$(root 'd["ip"]' resolvedomainname domain=www.far.example)" 198.51.100.9
refused "a name that does not exist" "no IPv4 address" whm resolvedomainname domain=free.example
refused "aliases in a circle end" "gave no answer" whm resolvedomainname domain=a.loop.example
is "a customer reads it line by line" "$(one '"|".join(d)' DNS lookup domain=www.far.example)" \
    "www.far.example is an alias for far.example.|far.example has address 198.51.100.9|far.example has IPv6 address 2001:db8::9|far.example mail is handled by 10 mx.far.example."
has "a domain without mail" "$(one '"|".join(d)' DNS lookup domain=nomail.example)" "nomail.example mail is handled by 0 ."
for name in 'x;id' '-far.example' '../etc' '127.0.0.1' $'far.example\nfree.example'; do refused "not a name: ${name@Q}" "" uapi lookone DNS lookup "domain=$name"; done

echo "== Whose domain is it"
is "here, away, not there" "$(one '[x if x is None else ("198.51.100.9" in x, "no address" in x) for x in d]' DNS ensure_domains_reside_only_locally domain=lookone.example domain-1=far.example domain-2=free.example)" \
    "[None, (True, False), (False, True)]"
zone_set "z['glue']['ours.example']='$watch_here'; z['points_here']='198.51.100.77'"
check=(DNS ensure_domains_use_recognized_nameservers)
is "our server, others, nobody's" "$(one '[x and x["type"] for x in d]' "${check[@]}" domain=ours.example domain-1=far.example domain-2=free.example)" \
    "[None, 'unrecognized_nameservers', 'domain_not_registered']"
whm update_nameservers_config nameserver=ns.far.example >/dev/null
is "a name server that we name is ours" "$(one 'd' "${check[@]}" domain=far.example)" "[None]"

echo "== This server's own name server"
# Outside, it has the public address. Here it is reached at the real one.
real=$(ip -4 -o route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
refused "nothing answers there yet" "gave no answer" whm resolvedomainname domain=ours.example
python3 -I "$watch_dir/zone-dns.py" "$real" auth "$watch_zone" 2>>"$dir/own.log" 9>&- & own_dns=$!
sleep 0.5
is "it is asked at its real address" "$(root 'd["ip"]' resolvedomainname domain=ours.example)" 198.51.100.77
zone_set "z['points_here']='$watch_here'"
# The proof that somebody owns a domain must not believe it.
is "the proof of ownership still leaves it out" "$(echo '{"records":{"name":"ours.example","server_addresses":["'$watch_here'"]}}' |
    PANELKEEL_DNS_ROOTS=$root_ip PANELKEEL_DNS_ALLOW_PRIVATE=1 "$bin/panelkeel-watch" | python3 -c 'import json,sys; print(json.load(sys.stdin)["records"]["addresses"])')" "[]"

echo "== The names of addresses"
arpa=7.113.0.203.in-addr.arpa name=$(uname -n)
own() { one 'd[0]["state"], [p["state"] for p in d[0]["ptr_records"]]' EmailAuth validate_current_ptrs domain=lookone.example; }
is "no name" "$(own)" "('MISSING_PTR', [])"
zone_set "z['more']['$arpa']={'PTR':['mail.host.example']}"
is "a name that leads back" "$(own)" "('VALID', ['VALID'])"
is "as the administrator" "$(root 'd["payload"][0]["ip_address"], d["payload"][0]["arpa_domain"], d["payload"][0]["helo"]' validate_current_ptrs domain=lookone.example)" "('$watch_here', '$arpa', '$name')"
zone_set "z['more']['$arpa']={'PTR':['mail.host.example','far.example']}"
is "one that leads elsewhere" "$(own)" "('PTR_MISMATCH', ['VALID', 'FWD_MISMATCH'])"
zone_set "z['more']['$arpa']={'CNAME':'7.sub.$arpa'}; z['more']['7.sub.$arpa']={'PTR':['mail.host.example']}"
is "a provider that hands the name on" "$(own)" "('VALID', ['VALID'])"
whm update_reverse_dns_cache >/dev/null
is "the name is remembered" "$(root '[a["name"] for a in d["ip"] if a["main"]]' panelkeel_addresses)" "['mail.host.example']"
refused "of another account's domain" "There is no domain" uapi looktwo EmailAuth validate_current_ptrs domain=lookone.example
is "and nothing tells that it exists" "$(uapi looktwo EmailAuth validate_current_ptrs domain=lookone.example | sed s/lookone/nobody/)" "$(uapi looktwo EmailAuth validate_current_ptrs domain=nobody.example)"

echo "== The way to a computer"
# Two routers and a computer, and one more router that never says anything.
ways() { for n in 1 2 3; do ip netns "$1" "pkway$n"; done; }
ways add
six() { [ ! -e /proc/net/if_inet6 ] || ip "$@"; }
ip link add pkway0 type veth peer name near netns pkway1
ip addr add 10.213.0.1/24 dev pkway0; six -6 addr add fd13:0::1/64 dev pkway0 nodad; ip link set pkway0 up
for n in 1 2 3; do ip -n pkway$n link set lo up; ip netns exec pkway$n sysctl -qw net.ipv4.ip_forward=1; [ ! -e /proc/net/if_inet6 ] || ip netns exec pkway$n sysctl -qw net.ipv6.conf.all.forwarding=1; done
for n in 1 2; do ip -n pkway$n link add far type veth peer name near netns pkway$((n + 1)); ip -n pkway$n addr add 10.213.$n.1/24 dev far; six -n pkway$n -6 addr add fd13:$n::1/64 dev far nodad; ip -n pkway$n link set far up; done
for n in 1 2 3; do ip -n pkway$n addr add 10.213.$((n - 1)).2/24 dev near; six -n pkway$n -6 addr add fd13:$((n - 1))::2/64 dev near nodad; ip -n pkway$n link set near up
    ip -n pkway$n route add default via 10.213.$((n - 1)).1; six -n pkway$n -6 route add default via fd13:$((n - 1))::1; done
ip -n pkway1 route add 10.213.2.0/24 via 10.213.1.2; six -n pkway1 -6 route add fd13:2::/64 via fd13:1::2
ip route add 10.213.0.0/16 via 10.213.0.2; six -6 route add fd13::/16 via fd13:0::2
way() { setpriv --reuid nobody --clear-groups --bounding-set -all env -i "$dir/panelkeel-watch" <<<"{\"route\":\"$1\"}" | python3 -c 'import json,sys; hops, reached = json.load(sys.stdin)["route"]; print(*[h["address"] or "-" for h in hops], reached)'; }
install -m 755 "$bin/panelkeel-watch" "$dir/"
sleep 1
is "every station" "$(way 10.213.2.2)" "10.213.0.2 10.213.1.2 10.213.2.2 True"
[ ! -e /proc/net/if_inet6 ] && echo "skip the way with IPv6: this kernel has none" || is "with IPv6" "$(way fd13:2::2)" "fd13::2 fd13:1::2 fd13:2::2 True"
ip netns exec pkway2 sysctl -qw net.ipv4.icmp_ratelimit=0
ip netns exec pkway2 nft 'add table ip quiet; add chain ip quiet out { type filter hook output priority 0; }; add rule ip quiet out ip protocol icmp drop'
is "a silent one" "$(way 10.213.2.2)" "10.213.0.2 - 10.213.2.2 True"
ip netns exec pkway3 nft 'add table ip quiet; add chain ip quiet in { type filter hook input priority 0; }; add rule ip quiet in udp dport 1-65535 drop'
is "a computer that does not answer" "$(way 10.213.2.2)" "10.213.0.2 False"
refused "a program has no way" "signed in with a browser" uapi lookone PanelKeel trace_route

echo "== What stands in the way"
is "the resolver's surroundings" "$(root 'd["flags"].get("do-udp")' set_up_dns_resolver_workarounds)" None
kill "${watch_pids[1]}"; sleep 0.3
refused "a silent registry is not “not registered”" "gave no answer" uapi lookone "${check[@]}" domain=far.example
kill "${watch_pids[0]}"; sleep 0.3
refused "no answers over UDP" "UDP" whm set_up_dns_resolver_workarounds
refused "no answer is not “not registered”" "gave no answer" uapi lookone "${check[@]}" domain=far.example

[ $failed = 0 ] && echo "All good." || { echo "--- broker log"; tail -20 "$dir/broker.log"; exit 1; }
