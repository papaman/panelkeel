#!/bin/bash
# Services, recovery, messages, host name, time zone, name servers and addresses on a REAL systemd,
# with the panel installed as on a server, and attacked from an account.
# Works on a throwaway copy of this machine (tests/with-systemd.sh), so nothing has to be cleaned up:
#   PANELKEEL_E2E=1 tests/server.sh [target/debug]
# Build first: cargo build --workspace. The packages of deploy/setup/10-web.sh and 50-mail.sh must be installed, with iproute2.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/panelkeel-watch" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
if [ "${2:-}" != inside ]; then
    # Only one test at a time may change this machine.
    exec 9>/run/lock/panelkeel-system-tests; flock 9
    status=0; tests/with-systemd.sh "$PWD/tests/server.sh" "$bin" inside 9>&- || status=$?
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
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else json.dumps(m.get("output") or a)); sys.exit(1-m["result"])'; }
# until SECONDS COMMAND...: waits until it works.
until_() { local end=$((SECONDS + $1)); shift; until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 0.3; done; }
script() { "$bin/panelkeel-scripts" "$@"; }
setting() { whm set_tweaksetting module="${3:-Main}" key="$1" value="$2" >/dev/null; }
subjects() { for id in $(exim4 -bpr | awk '$3 ~ /-/ {print $3}'); do exim4 -Mvh "$id" | grep -i 'subject:' || true; done; }
told() { subjects | grep -qF -- "$1"; }
state() { whm servicestatus service="$1" | python3 -c 'import json,sys; s=json.load(sys.stdin)["service"][0]; print(s["enabled"], s["monitored"], s.get("running","-"))'; }

# --- The panel, as the installer sets it up, with short intervals.
address=198.51.100.10
export address mail_listen=0.0.0.0 mail_dns=no
for part in 10-web 20-dns 30-ssl 50-mail 65-server; do sh -eu deploy/setup/$part.sh >/tmp/setup.log 2>&1 || { cat /tmp/setup.log; exit 1; }; done
useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-web
install -d /usr/libexec/panelkeel; install -d -o root -g panelkeel-web -m 0750 /etc/panelkeel/tls
install -m 0755 "$bin"/panelkeel-{broker,web,watch,gate,function} /usr/libexec/panelkeel/
# Where an account can reach it, which the repository may not allow.
install -m 0755 "$bin/uapi" /usr/local/bin/
openssl req -x509 -newkey rsa:2048 -nodes -days 5 -subj /CN=server.example.com -keyout /etc/panelkeel/tls/panel.pem -out /tmp/panel.crt 2>/dev/null
cat /tmp/panel.crt >> /etc/panelkeel/tls/panel.pem
chgrp panelkeel-web /etc/panelkeel/tls/panel.pem; chmod 0640 /etc/panelkeel/tls/panel.pem
printf 'PANELKEEL_WEB_UID=%s\nPANELKEEL_SHARED_IP=%s\nPANELKEEL_CHECK_SECONDS=2\n' "$(id -u panelkeel-web)" $address > /etc/panelkeel/panelkeel.env
install -m 0644 deploy/panelkeel-{broker,web,gate,watch@,addresses}.service deploy/panelkeel-{gate,watch}.socket /etc/systemd/system/
systemctl daemon-reload; systemctl enable -q --now panelkeel-gate.socket panelkeel-watch.socket panelkeel-addresses; systemctl enable -q panelkeel-broker panelkeel-web; systemctl start panelkeel-broker panelkeel-web
until_ 10 test -S /run/panelkeel/broker.sock
good "an account" whm createacct username=alice domain=alice.example password=correct-horse-9
good "an address for messages" whm update_contact_email contact_email=admin@outside.example

# --- Services.
is "the web server runs" "$(state httpd)" "1 1 1"
is "mailboxes run" "$(state imap)" "1 1 1"
is "SSH starts with its socket or service" "$(state sshd | cut -c1)" 1
is "a missing service" "$(state nscd)" "0 0 -"
is "this panel" "$(state cpsrvd)" "1 1 1"
is "the way to PHP is open" "$(whm panelkeel_services | python3 -c 'import json,sys; print([s["running"] for s in json.load(sys.stdin)["service"] if s["name"] == "panelkeel-gate"])')" "[1]"
if command -v pg_lsclusters >/dev/null; then
    # The copy starts without it.
    systemctl unmask -q postgresql.service; systemctl daemon-reload; systemctl enable -q --now postgresql.service
    is "PostgreSQL runs" "$(state postgresql | cut -d' ' -f1,3)" "1 1"
    whm configureservice service=postgresql enabled=1 monitored=1 >/dev/null
    systemctl kill -s KILL 'postgresql@*.service'
    good "a dead PostgreSQL comes back" until_ 15 runuser -u postgres -- psql -XAtc "SELECT 1"
    good "with its message" until_ 10 told "PostgreSQL was restarted"
    good "PostgreSQL off" whm configureservice service=postgresql enabled=0 monitored=0
    is "stays off" "$(sleep 3; state postgresql) $(systemctl is-active postgresql@*.service)" "0 0 - "
fi
good "the way to PHP is stopped" systemctl stop panelkeel-gate.socket
good "and comes back" until_ 15 systemctl is-active panelkeel-gate.socket
good "with a message" until_ 15 told "[server.example.com] Way to PHP was restarted"
# A check that comes meanwhile can already start it again.
systemctl stop apache2 || true
good "a stopped web server comes back" until_ 15 systemctl is-active apache2
good "and the administrator gets a message" until_ 15 told "[server.example.com] Web server was restarted"
setting tcp_check_failure_threshold 1
pid=$(systemctl show -p MainPID --value spamd); kill -STOP "$pid"
good "a spam filter that hangs is restarted" until_ 25 bash -c "p=\$(systemctl show -p MainPID --value spamd); [ \$p != $pid ] && [ \$p != 0 ]"
setting tcp_check_failure_threshold 3
echo 'NotADirective' > /etc/apache2/conf-enabled/broken.conf
has "a wrong configuration is explained" "$(whm restartservice service=httpd 2>&1 || true)" NotADirective
good "and the web server goes on" systemctl is-active apache2
rm /etc/apache2/conf-enabled/broken.conf
run=$(systemctl show -p InvocationID --value apache2)
good "a restart" whm restartservice service=httpd
bad "is a real one" test "$run" = "$(systemctl show -p InvocationID --value apache2)"
(exec 3<>/dev/tcp/127.0.0.1/80; printf 'GET / HTTP/1.1\r\n' >&3; sleep 40) & slow=$!
sleep 0.5; start=$SECONDS
good "a restart while a slow visitor is there" whm restartservice service=httpd
good "does not wait for them for long" test $((SECONDS - start)) -le 15
kill $slow 2>/dev/null || true
run=$(systemctl show -p InvocationID --value apache2)
good "the script for it" script restartsrv_httpd --restart --hard
bad "is a real one too" test "$run" = "$(systemctl show -p InvocationID --value apache2)"
good "--check of what runs" script restartsrv_exim --check
good "--start changes nothing then" script restartsrv_exim --start
bad "a service that is not here" script restartsrv_nscd
good "unless that is fine" script restartsrv_nscd --notconfigured-ok
bad "--stop is refused" script restartsrv_httpd --stop
good "so the web server goes on" systemctl is-active apache2
systemctl stop spamd; bad "--check of what does not run" script restartsrv_spamd --check
good "--start starts it" script restartsrv_spamd --start
good "and it runs" systemctl is-active spamd
good "switch the scheduled tasks off" whm configureservice service=crond enabled=0
sleep 5
is "they stay off" "$(systemctl is-active cron || true) $(systemctl is-enabled cron || true)" "inactive disabled"
good "and on again" whm configureservice service=crond enabled=1
is "at the next start too" "$(systemctl is-active cron) $(systemctl is-enabled cron)" "active enabled"
bad "the panel cannot be switched off" whm configureservice service=cpsrvd enabled=0
pid=$(systemctl show -p MainPID --value panelkeel-web)
good "the panel restarts itself" whm restartservice service=cpsrvd
good "a moment later" until_ 15 bash -c "p=\$(systemctl show -p MainPID --value panelkeel-web); [ \$p != $pid ] && [ \$p != 0 ]"

# --- Health.
has "disks" "$(whm getdiskusage)" '"mount": "/"'
setting system_diskusage_warn_percent 0.01
good "a disk above the limit is reported" until_ 15 told "The disk / is filling up"
is "once" "$(sleep 5; subjects | grep -c 'The disk / is')" 1
health=$(whm panelkeel_health)
has "processes" "$health" '"name": "'
hasnt "without their arguments" "$health" "libexec"
has "no restart is needed" "$(whm system_needs_reboot)" '"needs_reboot": 0'
good "a test message" whm panelkeel_send_test_message
good "is in the queue" told "Test message"

# --- Host name and time.
files() { cat /etc/hostname /etc/hosts /etc/panelkeel-mail/hostname /etc/panelkeel-mail/server.conf; hostname; }
before=$(files)
cp -p /etc/panelkeel-mail/server.conf /tmp/server.conf; echo 'nonsense here' >> /etc/panelkeel-mail/server.conf
broken=$(files)
bad "a host name that the mail server refuses" whm sethostname hostname=panel.example.net
is "changes nothing" "$(files)" "$broken"
cat /tmp/server.conf > /etc/panelkeel-mail/server.conf
is "(as before)" "$(files)" "$before"
bad "an account's domain is not free" whm sethostname hostname=www.alice.example
good "a new host name" whm sethostname hostname=panel.example.net
is "in the kernel" "$(hostname)" panel.example.net
has "in the hosts file" "$(cat /etc/hosts)" "panel.example.net panel"
has "in the mail server" "$(exim4 -bP primary_hostname)" panel.example.net
until_ 10 bash -c 'exec 3<>/dev/tcp/127.0.0.1/25' || true
has "which greets with it" "$(exec 3<>/dev/tcp/127.0.0.1/25; read -r -t 20 line <&3; echo "$line")" panel.example.net
is "and stays after a start" "$(cat /etc/hostname)" panel.example.net
good "a time zone" whm panelkeel_set_time_zone zone=Europe/Athens
is "for new programs" "$(date -d 2026-07-01T00:00:00Z +%H)" 03
bad "a path is not a time zone" whm panelkeel_set_time_zone zone=../../../etc/passwd

# --- Name servers. Two small ones run outside.
cat > /tmp/dns.py <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], 53))
while True:
    q, a = s.recvfrom(512)
    s.sendto(q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:] + b"\0\0\2\0\1\0\0\0\1\0\3\1a\0", a)
PY
ip -n outside addr add 198.51.100.2/24 dev eth0
for ip in 198.51.100.1 198.51.100.2; do ip netns exec outside python3 /tmp/dns.py $ip & done; sleep 0.5
good "name servers that answer" whm setresolvers nameserver1=198.51.100.1 nameserver2=198.51.100.2
has "are used" "$(cat /etc/resolv.conf)" "nameserver 198.51.100.2"
before=$(cat /etc/resolv.conf)
has "one that does not is named" "$(whm setresolvers nameserver1=198.51.100.1 nameserver2=198.51.100.77 2>&1 || true)" "198.51.100.77: it does not answer"
is "and not used" "$(cat /etc/resolv.conf)" "$before"

# --- Addresses.
v4() { ip -4 -o addr show dev eth0; }
is "the main address" "$(whm listips | python3 -c 'import json,sys; print([(i["ip"],i["mainaddr"]) for i in json.load(sys.stdin)["ip"]])')" "[('$address', 1)]"
good "more addresses" whm addips ips=198.51.100.16/29 netmask=255.255.255.0 excludes=198.51.100.17
is "are active" "$(v4 | grep -c 'eth0:pk')" 5
bad "the same again" whm addips ips=198.51.100.18 netmask=255.255.255.0
ip addr del 198.51.100.18/24 dev eth0
good "one that another program removed comes back" until_ 15 bash -c "ip -4 -o addr show dev eth0 | grep -q 198.51.100.18"
good "an account moves there" whm setsiteip user=alice ip=198.51.100.18
has "and has it" "$(whm accountsummary user=alice)" '"ip": "198.51.100.18"'
bad "so it cannot be removed" whm delip ip=198.51.100.18
good "back" whm setsiteip user=alice ip=$address
good "now it can" whm delip ip=198.51.100.18
hasnt "and is gone" "$(v4)" 198.51.100.18/
ip addr del 198.51.100.19/24 dev eth0; systemctl restart panelkeel-addresses
has "the others come with every start" "$(v4)" 198.51.100.19/
hasnt "and only they" "$(v4)" 198.51.100.18/
bad "the main address stays" whm delip ip=$address

# --- The helper that sees the network, and an account that attacks.
as() { setpriv --reuid=alice --regid=alice --clear-groups env -i PATH=/usr/bin:/bin HOME=/home/alice "$@"; }
cat > /tmp/ask.py <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n")
print(s.makefile().readline().strip())
PY
watch=/run/panelkeel-watch.sock
has "root may ask the helper" "$(python3 /tmp/ask.py $watch '{"services":["httpd","../x"]}')" '{"services":[["httpd",""]]}'
is "it answers nothing else" "$(python3 /tmp/ask.py $watch '{"run":"id"}')" ""
bad "an account may not ask it" as python3 /tmp/ask.py $watch '"addresses"'
bad "nor the broker's own socket" as python3 /tmp/ask.py /run/panelkeel/broker.sock '{}'
user=/run/panelkeel/user.sock
for op in '{"restart":{"name":"httpd","later":false}}' '{"reboot":{"force":true}}' '"identity"' '{"services":{"name":null}}' \
    '{"log":{"text":null,"problems":false,"seconds":60,"last":5}}' '{"set_hostname":{"name":"evil.alice.example"}}' '"addresses"'; do
    has "an account may not: ${op:0:30}" "$(as python3 /tmp/ask.py $user "{\"auth\":\"local_user\",\"op\":{\"server\":$op}}")" access_denied
done
has "it sees how the server is doing" "$(as /usr/local/bin/uapi --output=json ServerInformation get_information)" '"name":"httpd"'
bad "it cannot change the list of addresses" as sh -c 'echo x >> /etc/panelkeel/addresses.batch'
bad "or read the log" as cat /var/log/panelkeel/*
exposure=$(systemd-analyze security --no-pager panelkeel-watch@x.service 2>/dev/null | tail -n 1 | grep -oE '[0-9]+\.[0-9]+ [A-Z]+')
has "systemd rates the helper's isolation" "$exposure" OK

# --- The log on the screen.
has "what was done is in the log" "$(whm panelkeel_log text=panel.example.net)" SetHostname
good "detailed notes on" whm panelkeel_set_debug_log enabled=1
good "and off" whm panelkeel_set_debug_log enabled=0
hasnt "no error of the panel's own" "$(whm panelkeel_log problems=1 seconds=3600 | python3 -c 'import json,sys; [print(e["readable"]) for e in json.load(sys.stdin)["entries"] if e["level"]=="error"]' | grep -v 'clamd does not come back\|host name\|httpd: \|apache2ctl' || true)" "e"

# --- Last, because everything ends with it.
good "restart the server" whm reboot
good "a moment later it stops" until_ 15 bash -c '[ "$(systemctl is-system-running)" = stopping ]'

[ $failed = 0 ] || { "$bin/panelkeel-log" --problems | tail -n 20; exit 1; }
echo "all good"
