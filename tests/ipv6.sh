#!/bin/bash
# IPv6 ranges and addresses of accounts on a REAL systemd: visited over IPv6 from another machine, and
# attacked from an account. Works on a throwaway copy of this machine (tests/with-systemd.sh), so nothing
# has to be cleaned up:
#   PANELKEEL_E2E=1 tests/ipv6.sh [target/debug]
# Where the kernel has no IPv6: PANELKEEL_E2E=1 tests/with-kernel.sh tests/ipv6.sh (about 5 minutes).
# Build first: cargo build --workspace. The packages of deploy/setup/10-web.sh, 20-dns.sh and 50-mail.sh
# must be installed, with iproute2, dnsutils and curl. The kernel must have IPv6.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/panelkeel-watch" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
[ -e /proc/net/if_inet6 ] || { echo "this kernel has no IPv6, use tests/with-kernel.sh" >&2; exit 1; }
if [ "${2:-}" != inside ]; then
    # Only one test at a time may change this machine.
    exec 9>/run/lock/panelkeel-system-tests; flock 9
    status=0; tests/with-systemd.sh "$PWD/tests/ipv6.sh" "$bin" inside 9>&- || status=$?
    exit $status
fi

failed=0
ok() { echo "ok   $1${PANELKEEL_TEST_TIME:+ ($SECONDS)}"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:600}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3] in [$2]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
until_() { local end=$((SECONDS + $1)); shift; until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 0.3; done; }
v6() { ip -6 -o addr show dev eth0 scope global; }
give() { whm ipv6_enable_account user="$1" range="$2"; }
take() { whm ipv6_disable_account user="$1"; }
range() { whm ipv6_range_add name="$1" range="$2" enabled="${3:-1}"; }

# --- A network with IPv6. The provider sends one range here through the server's address, another is on the network.
address=198.51.100.10
own=2001:db8::10
for part in all default; do sysctl -qw net.ipv6.conf.$part.disable_ipv6=0; done
ip addr add $own/64 dev eth0 nodad; ip -6 route replace default via 2001:db8::1
ip -n outside addr add 2001:db8::1/64 dev eth0 nodad
ip -n outside route add 2001:db8:1::/64 via $own
outside() { ip netns exec outside "$@"; }

# --- The panel, as the installer sets it up, with short intervals.
export address mail_listen=0.0.0.0 mail_dns=no
install -d /etc/panelkeel
for part in 10-web 20-dns 30-ssl 50-mail 65-server; do sh -eu deploy/setup/$part.sh >/tmp/setup.log 2>&1 || { cat /tmp/setup.log; exit 1; }; done
useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-web
install -d /usr/libexec/panelkeel; install -d -o root -g panelkeel-web -m 0750 /etc/panelkeel/tls
install -m 0755 "$bin"/panelkeel-{broker,web,watch,gate,function} /usr/libexec/panelkeel/
# Where an account can reach it, which the repository may not allow.
install -m 0755 "$bin/uapi" "$bin/whmapi1" /usr/local/bin/
openssl req -x509 -newkey rsa:2048 -nodes -days 5 -subj /CN=server.example.com -keyout /etc/panelkeel/tls/panel.pem -out /tmp/panel.crt 2>/dev/null
cat /tmp/panel.crt >> /etc/panelkeel/tls/panel.pem
chgrp panelkeel-web /etc/panelkeel/tls/panel.pem; chmod 0640 /etc/panelkeel/tls/panel.pem
printf 'PANELKEEL_WEB_UID=%s\nPANELKEEL_SHARED_IP=%s\nPANELKEEL_CHECK_SECONDS=2\n' "$(id -u panelkeel-web)" $address > /etc/panelkeel/panelkeel.env
install -m 0644 deploy/panelkeel-{broker,web,gate,watch@,addresses}.service deploy/panelkeel-{gate,watch}.socket /etc/systemd/system/
systemctl daemon-reload; systemctl enable -q --now panelkeel-gate.socket panelkeel-watch.socket panelkeel-addresses; systemctl enable -q panelkeel-broker panelkeel-web; systemctl start panelkeel-broker panelkeel-web
until_ 10 test -S /run/panelkeel/broker.sock
for user in alice bob; do
    good "the account $user" whm createacct username=$user domain=$user.example password=correct-horse-9
    echo "this is $user" > /home/$user/public_html/index.html; chown $user:$user /home/$user/public_html/index.html
done
page() { outside curl -gsS -m 5 -H "Host: $1.example" "http://[$2]/"; }
aaaa() { outside dig +short +time=2 +tries=2 @$address "$1" AAAA; }

# --- Ranges.
good "a range" range web 2001:db8:1::/64
good "one on the network of the server" range near 2001:db8::/126
good "a reserved one in it" range routers 2001:db8:1::/126 0
bad "one twice" range again 2001:db8:1:0:8000::/65
bad "one that does not begin at its start" range odd 2001:db8:2::1/64
bad "one with a second line for the list of addresses" range $'x\naddr flush dev eth0' 2001:db8:2::/64
bad "one that is no address" range x '2001:db8:2::/64 dev lo'

# --- An address for an account.
has "alice gets an address" "$(give alice web)" 2001:0db8:0001:0000:0000:0000:0000:0004
good "the website answers there, for a visitor from outside" until_ 10 page alice 2001:db8:1::4
is "with the right page" "$(page alice 2001:db8:1::4)" "this is alice"
is "and still over IPv4" "$(outside curl -sS -m 5 -H 'Host: alice.example' http://$address/)" "this is alice"
is "DNS knows it" "$(aaaa alice.example) $(aaaa webmail.alice.example)" "2001:db8:1::4 2001:db8:1::4"
is "and nothing for the other account" "$(aaaa bob.example)" ""
has "alone on the interface" "$(v6)" "2001:db8:1::4/128"
is "the server's own connections do not leave from it" "$(ip -6 route get 2001:db8:ffff::1 | grep -o 'src [^ ]*')" "src $own"
is "nor those to its own network" "$(ip -6 route get 2001:db8::1 | grep -o 'src [^ ]*')" "src $own"
has "asking again keeps it" "$(give alice near)" 2001:0db8:0001:0000:0000:0000:0000:0004
has "bob does not get the gateway's address" "$(give bob near)" 2001:0db8:0000:0000:0000:0000:0000:0002
good "an address on the network of the server works too" until_ 10 page bob 2001:db8::2
has "what is used" "$(whm ipv6_range_usage name=near)" '{"forbidden": 2, "free": 1, "used": 1}'
bad "a range in use stays" whm ipv6_range_remove name=web
bad "a reserved range gives nothing" give bob routers

# --- A dynamic name, called over IPv6 through a website. It never gets the account's own address.
uapi() { "$bin/uapi" --user=alice --output=json "$@"; }
call=$(uapi DynamicDNS create domain=home.alice.example | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["data"]["id"])')
has "a call from outside" "$(outside curl -sS -m 5 -H 'Host: alice.example' "http://[2001:db8:1::4]/cpanelwebcall/$call")" "now has the address 2001:db8::1"
is "moves the name" "$(aaaa home.alice.example)" 2001:db8::1

# --- The firewall.
good "a rule for a port and an IPv6 network" whm panelkeel_set_port_rules 'rules=[{"port":80,"protocol":"tcp","from":"2001:db8::/64","action":"drop"}]'
bad "closes it for that network" page alice 2001:db8:1::4
is "but not over IPv4" "$(outside curl -sS -m 5 -H 'Host: alice.example' http://$address/)" "this is alice"
good "no rules again" whm panelkeel_set_port_rules 'rules=[]'
good "and it is open" page alice 2001:db8:1::4
smtp='import socket; socket.create_connection(("2001:db8::1", 25), 5)'
has "an account cannot talk to mail servers elsewhere, over IPv6 either" "$(setpriv --reuid=alice --regid=alice --clear-groups python3 -c "$smtp" 2>&1 || true)" "Permission denied"
has "which root can" "$(python3 -c "$smtp" 2>&1 || true)" "refused"

# --- They stay.
ip addr del 2001:db8:1::4/128 dev eth0
good "one that another program removed comes back" until_ 15 bash -c "ip -6 -o addr show dev eth0 | grep -qF '2001:db8:1::4/128'"
for a in 2001:db8:1::4 2001:db8::2; do ip addr del $a/128 dev eth0; done; systemctl restart panelkeel-addresses
is "they come with every start" "$(v6 | grep -c '/128')" 2
good "the server's own IPv4 list works beside it" whm addips ips=198.51.100.18 netmask=255.255.255.0
is "and changes nothing here" "$(v6 | grep -c '/128')" 2

# --- An address that somebody on the network has already.
ip -n outside addr add 2001:db8::3/64 dev eth0 nodad
take bob >/dev/null; hasnt "bob gives it back" "$(v6)" 2001:db8::2/
bad "and has none" give carol near
give bob near >/dev/null
good "a duplicate is shown as not active" until_ 10 bash -c "'$bin/whmapi1' --output=json panelkeel_addresses | python3 -c 'import json,sys; sys.exit(not [a for a in json.load(sys.stdin)[\"data\"][\"ip\"] if a[\"ip\"] == \"2001:db8::3\" and not a[\"active\"]])'"
take bob >/dev/null; ip -n outside addr del 2001:db8::3/64 dev eth0

# --- The shared address.
bad "a shared address that the server does not have" whm set_tweaksetting module=Basic key=ADDR6 value=2001:db8::77
good "its own" whm set_tweaksetting module=Basic key=ADDR6 value=$own
has "bob shares it" "$(give bob SHARED)" 2001:0db8:0000:0000:0000:0000:0000:0010
is "with the right page" "$(page bob $own)" "this is bob"
is "and DNS" "$(aaaa bob.example)" $own
ip addr add 2001:db8::11/64 dev eth0 nodad
good "another one" whm set_tweaksetting module=Basic key=ADDR6 value=2001:db8::11
is "and bob follows" "$(aaaa bob.example)" 2001:db8::11

# --- The panel itself.
login() { outside curl -gkso /dev/null -m 5 "https://[$own]:$1/"; }
bad "the panel does not answer over IPv6" login 2087
good "until it is asked to" whm set_tweaksetting key=ipv6_listen value=1
for port in 2083 2087 2096; do good "then it does, port $port" until_ 20 login $port; done
has "the web disk asks for a password" "$(outside curl -ksS -o /dev/null -w '%{http_code}' -m 5 "https://[$own]:2078/")" 401
has "without encryption too" "$(outside curl -sS -o /dev/null -w '%{http_code}' -m 5 "http://[$own]:2077/")" 401
has "calendars too" "$(outside curl -ksS -o /dev/null -w '%{http_code}' -m 5 "https://[$own]:2080/")" 401
has "their plain port leads there" "$(outside curl -sS -o /dev/null -w '%{redirect_url}' -m 5 "http://[$own]:2079/")" "https://[$own]:2080/"
has "a dynamic name can be called at the panel" "$(outside curl -ksS -m 5 "https://[$own]:2083/cpanelwebcall/$call")" "still has the address 2001:db8::1"
good "and over IPv4" outside curl -kso /dev/null -m 5 https://$address:2087/
good "switched off again" whm set_tweaksetting key=ipv6_listen value=0
good "it stops" until_ 20 bash -c "! ss -6ltn | grep -q ':2087'"
good "and answers over IPv4" until_ 20 outside curl -kso /dev/null -m 5 https://$address:2087/

# --- An account that attacks.
as() { setpriv --reuid=alice --regid=alice --clear-groups env -i PATH=/usr/bin:/bin HOME=/home/alice "$@"; }
cat > /tmp/ask.py <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n")
print(s.makefile().readline().strip())
PY
user=/run/panelkeel/user.sock before=$(v6)
for op in '"ranges"' '{"usage":{"name":"web"}}' '{"add_range":{"name":"x","range":"2001:db8:9::/64","available":true,"note":""}}' \
    '{"edit_range":{"name":"web","new_name":"x","note":null}}' '{"remove_range":{"name":"near"}}' \
    '{"enable":{"users":["alice"],"range":"near"}}' '{"disable":{"users":["bob"]}}'; do
    has "an account may not: ${op:0:30}" "$(as python3 /tmp/ask.py $user "{\"auth\":\"local_user\",\"op\":{\"ipv6\":$op}}")" access_denied
done
has "nor through the administrator's command" "$(as /usr/local/bin/whmapi1 ipv6_disable_account user=bob 2>&1 || true)" "result: 0"
bad "nor ask for the gateways" as python3 /tmp/ask.py /run/panelkeel-watch.sock '"gateways"'
has "which root may" "$(python3 /tmp/ask.py /run/panelkeel-watch.sock '"gateways"')" '"2001:db8::1"'
for file in addresses.batch ipv6.env; do bad "it cannot write $file" as sh -c "echo x >> /etc/panelkeel/$file"; done
bad "it cannot add an address itself" as ip addr add 2001:db8:1::66/128 dev eth0
is "nothing changed" "$(v6)" "$before"
is "it sees its own address" "$(as /usr/local/bin/uapi --output=json DomainInfo domains_data | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["data"]["main_domain"][0]["ipv6"])')" 2001:db8:1::4

# --- The end.
good "alice goes without IPv6" take alice
hasnt "and the server without the address" "$(v6)" 2001:db8:1::4
is "and DNS" "$(aaaa alice.example)" ""
bad "a visitor finds nothing there" page alice 2001:db8:1::4
is "only over IPv4" "$(outside curl -sS -m 5 -H 'Host: alice.example' http://$address/)" "this is alice"
has "the next address is another one" "$(give alice web)" 0000:0005
good "the account goes, and its zone stays" whm removeacct username=alice keepdns=1
is "without the address" "$(aaaa alice.example)" ""
has "but with the rest" "$(outside dig +short +time=2 +tries=2 @$address alice.example A)" $address
good "with its address, at the next check at the latest" until_ 20 bash -c "! ip -6 -o addr show dev eth0 | grep -qF '2001:db8:1::5/'"
good "and the range can go" whm ipv6_range_remove name=web
is "nothing is left in the list" "$(grep -c '/128' /etc/panelkeel/addresses.batch || true)" 0
has "the server keeps its own" "$(v6)" $own/64
hasnt "no error of the panel's own" "$(whm panelkeel_log problems=1 seconds=3600 | python3 -c 'import json,sys; [print("error:", e["readable"]) for e in json.load(sys.stdin)["entries"] if e["level"]=="error"]')" "error:"

[ $failed = 0 ] || { "$bin/panelkeel-log" --problems | tail -n 20; exit 1; }
echo "all good"
