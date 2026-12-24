#!/bin/bash
# Guesses passwords over SSH, mail and HTTPS from other addresses, tries to leave the customers' shell, and attacks websites behind ModSecurity.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/security.sh [target/debug]
# Changes this machine's sshd, PAM, Apache, Exim and Dovecot while it runs, and puts their files back.
# Build first: cargo build --workspace. Needs sshpass and iproute2.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/jailshell" ] && [ -x "$bin/panelkeel-login-guard" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
command -v sshpass >/dev/null && command -v ip >/dev/null || { echo "install sshpass and iproute2" >&2; exit 1; }
[ ! -d /run/systemd/system ] || { echo "this test starts the services itself, so it needs a machine without systemd, such as a container" >&2; exit 1; }
users="secone sectwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
made="/etc/panelkeel /etc/panelkeel-mail /etc/panelkeel-waf /etc/valiases /etc/vfilters /etc/vdomainaliases /etc/userdomains /etc/localdomains /etc/manualmx
    /etc/secondarymx /etc/exim4/exim4.conf /etc/spamassassin/90-panel.cf /var/spool/panelkeel-mail /run/panelkeel /usr/libexec/panelkeel
    /etc/ssh/sshd_config.d/00-panelkeel.conf /etc/pam.d/sshd.before-panel /etc/dovecot/dovecot.conf.before-panel
    /etc/apache2/mods-available/security2.conf.before-panel /etc/apparmor.d/panelkeel-jailshell"
for f in $made; do [ ! -e "$f" ] || { echo "$f already exists" >&2; exit 1; }; done
changed="/etc/pam.d/sshd /etc/shells /etc/dovecot/dovecot.conf /etc/default/exim4 /etc/default/spamd /etc/apache2/mods-available/security2.conf"
server=198.51.100.1 ssh_port=22 imaps=993 submission=587
for port in $ssh_port $imaps $submission 80 2083; do
    ! (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null || { echo "port $port is in use" >&2; exit 1; }
done
! pgrep -f "php-fpm: master" >/dev/null || { echo "stop PHP-FPM first, this test starts its own" >&2; exit 1; }
dir=$(mktemp -d); chmod 755 "$dir"; broker=; started=()
install -m 755 "$bin/panelkeel-broker" "$bin/panelkeel-function" "$bin/panelkeel-web" "$dir/"
# The setup scripts restart services with it. Here, this script does.
mkdir "$dir/path"; printf '#!/bin/sh\nexit 0\n' > "$dir/path/systemctl"; chmod 755 "$dir/path/systemctl"
export PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=$server PANELKEEL_NETWORK=/proc/$$/ns/net
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 15 "$dir"/*.log >&2 || true
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    [ -z "$broker" ] || { kill "$broker"; wait "$broker"; } 2>/dev/null || true
    # Only what this script started.
    for pid in "${started[@]}"; do { kill "$pid"; wait "$pid"; } 2>/dev/null || true; done
    apache2ctl stop >/dev/null 2>&1 || true
    [ -z "${gate:-}" ] || stop_gate
    nft delete table inet panelkeel_guard 2>/dev/null || true
    ip netns del secaway 2>/dev/null || true
    for u in $users; do
        rm -f /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    for f in $changed; do [ ! -e "$dir/old$f" ] || cp -p "$dir/old$f" "$f"; done
    # shellcheck disable=SC2086
    rm -rf "$dir" $made
}
trap finish EXIT

failed=0
ok() { echo "ok   $1${PANELKEEL_TEST_TIME:+ ($SECONDS)}"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:400}"; failed=1; [ -z "${PANELKEEL_TEST_STOP:-}" ] || exit 1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3] in [$2]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"]) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
as() { local u=$1; shift; HOME=/home/$u setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --init-groups "$@" 9>&-; }
away() { ip netns exec secaway "$@" 9>&-; }

# ---- the services ----
# Before the setup scripts change files that these packages bring.
if command -v apt-get >/dev/null; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server libapache2-mod-security2 modsecurity-crs \
        exim4-daemon-heavy dovecot-imapd dovecot-pop3d dovecot-lmtpd dovecot-sieve spamassassin spamd >/dev/null 2>&1
fi
for f in $changed; do [ ! -e "$f" ] || { mkdir -p "$dir/old${f%/*}"; cp -p "$f" "$dir/old$f"; }; done
rm -f /etc/exim4/exim4.conf
setup() { env PATH="$dir/path:$PATH" "${@:2}" sh -eu "deploy/setup/$1" >/dev/null 2>>"$dir/setup.log" || { cat "$dir/setup.log" >&2; exit 1; }; }
setup 10-web.sh
setup 50-mail.sh mail_listen=0.0.0.0 smtp_ports="2525 2465 $submission" imap_ports="2143 $imaps 2110 2995" mail_relay=127.0.0.1::9 mail_dns=no
install -d -m 0755 /usr/libexec/panelkeel
install -m 0755 "$bin/panelkeel-login-guard" "$bin/jailshell" /usr/libexec/panelkeel/
setup 60-security.sh
before=$(cat /etc/pam.d/sshd)
setup 60-security.sh
is "a second setup changes nothing in PAM" "$(cat /etc/pam.d/sshd)" "$before"
is "sshd accepts its settings" "$(sshd -t 2>&1)" ""

ip netns add secaway
ip link add secsrv type veth peer name seccli netns secaway
ip addr add $server/24 dev secsrv; ip link set secsrv up
ip -n secaway link set lo up; ip -n secaway link set seccli up
for n in 7 8 9 10 11 12 13; do ip -n secaway addr add 198.51.100.$n/24 dev seccli; done

export PANELKEEL_GUARD_UID=$(id -u panelkeel-guard) PANELKEEL_WEB_UID=$(id -u nobody)
start_broker() {
    install -d -m 0755 /run/panelkeel
    # Without a network of its own, like its unit.
    unshare --net "$dir/panelkeel-broker" 2>>"$dir/broker.log" 9>&- & broker=$!
    for _ in $(seq 100); do [ -S /run/panelkeel/user.sock ] && break; sleep 0.1; done
}
stop_broker() { kill "$broker"; wait "$broker" 2>/dev/null || true; broker=; rm -f /run/panelkeel/*.sock; }
start_broker
PANELKEEL_POLICY_KEY_FILE=/etc/panelkeel/policy.key setpriv --reuid panelkeel-guard --regid panelkeel-guard --clear-groups \
    --inh-caps +net_bind_service --ambient-caps +net_bind_service /usr/libexec/panelkeel/panelkeel-login-guard serve 2>"$dir/guard.log" 9>&- & started+=($!)
install -d -m 0755 /run/dovecot /run/sshd
dovecot -F >"$dir/dovecot.log" 2>&1 9>&- & started+=($!)
exim4 -bdf -q1m >"$dir/exim.log" 2>&1 9>&- & started+=($!)
/usr/sbin/sshd -D -e -o "ListenAddress=$server" -o ListenAddress=127.0.0.1 2>"$dir/sshd.log" 9>&- & started+=($!)
# shellcheck source=tests/gate.sh
. tests/gate.sh
for v in /usr/sbin/php-fpm*; do "$v" -F >"$dir/php.log" 2>&1 9>&- & started+=($!); done
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
chown nobody "$dir/key.pem";
PANELKEEL_TLS_CERT=$dir/cert.pem PANELKEEL_TLS_KEY=$dir/key.pem PANELKEEL_CUSTOMER_ADDRESS=$server:2083 PANELKEEL_ADMIN_ADDRESS=$server:2087 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=$server:2082 PANELKEEL_ADMIN_PLAIN_ADDRESS=$server:2086 \
    PANELKEEL_DATABASE_ADDRESS=$server:2085 PANELKEEL_WEBMAIL_ADDRESS=$server:2096 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=$server:2095 \
    PANELKEEL_WEBDISK_ADDRESS=$server:2078 PANELKEEL_WEBDISK_PLAIN_ADDRESS=$server:2077 PANELKEEL_CALENDARS_ADDRESS=$server:2080 PANELKEEL_CALENDARS_PLAIN_ADDRESS=$server:2079 \
    setpriv --reuid nobody --regid nogroup --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & started+=($!)
apache2ctl start 2>"$dir/apache.log" 9>&-
for port in $ssh_port $imaps $submission 80 579; do for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && break; sleep 0.1; done; done

p1=main-secret-1 p2=main-secret-2
good "an account with a shell" whm createacct username=secone domain=secone.example password=$p1
good "which is the restricted one" whm modifyacct user=secone HASSHELL=1
good "an account without a shell" whm createacct username=sectwo domain=sectwo.example password=$p2
is "the shell is the panel's" "$(getent passwd secone | cut -d: -f7)" /usr/libexec/panelkeel/jailshell
good "a mailbox" uapi secone Email/add_pop email=box password=box-secret-1
sleep 1.2

known() { ssh-keyscan -T 5 $server 2>/dev/null > "$dir/known"; [ -s "$dir/known" ]; }
good "the server's key" known
sshopts=(-F none -o UserKnownHostsFile="$dir/known" -o StrictHostKeyChecking=yes -o NumberOfPasswordPrompts=1 -o PreferredAuthentications=password -o PubkeyAuthentication=no -o ConnectTimeout=5 -o LogLevel=ERROR)
# in_from LAST_PART USER PASSWORD COMMAND...: signs in from 198.51.100.LAST_PART.
in_from() { local from=$1 user=$2 pass=$3; shift 3; away sshpass -p "$pass" ssh "${sshopts[@]}" -b 198.51.100.$from "$user@$server" "$@" </dev/null; }
cat > "$dir/mail.py" <<'P'
# imap|smtp FROM LOGIN PASSWORD: signs in from this address.
import imaplib, smtplib, socket, ssl, sys
kind, source, login, password = sys.argv[1:]
c = ssl._create_unverified_context()
class Imap(imaplib.IMAP4_SSL):
    def _create_socket(self, timeout): return c.wrap_socket(socket.create_connection((self.host, self.port), 6, (source, 0)))
try:
    if kind == "imap": Imap("198.51.100.1", IMAPS).login(login, password)
    else:
        s = smtplib.SMTP("198.51.100.1", SUBMISSION, timeout=15, source_address=(source, 0)); s.starttls(context=c); s.ehlo()
        s.user, s.password = login, password; s.auth("PLAIN", s.auth_plain)
    print("in")
except (imaplib.IMAP4.error, smtplib.SMTPException, OSError) as e: print("refused", e); sys.exit(1)
P
sed -i "s/IMAPS/$imaps/; s/SUBMISSION/$submission/" "$dir/mail.py"
mail() { away python3 -I "$dir/mail.py" "$1" "198.51.100.$2" "$3" "$4"; }
box=box@secone.example
lift() { whm flush_cphulk_login_history >/dev/null; }
blocked() { whm get_cphulk_brutes | grep -c "198.51.100.$1\"" || true; }

echo "== guessing over SSH"
is "the right password" "$(in_from 7 secone $p1 echo in)" in
hasnt "leaves no failure behind" "$(whm get_cphulk_failed_logins)" 198.51.100.7
for n in 1 2 3 4 5; do in_from 7 secone wrong-$n true >/dev/null 2>&1 & guess[n]=$!; done; wait "${guess[@]}" || true
is "five wrong ones block the address" "$(blocked 7)" 1
bad "then the right password does not help" in_from 7 secone $p1 true
bad "nor for another user" in_from 7 sectwo $p2 true
is "another address still gets in" "$(in_from 8 secone $p1 echo in)" in
bad "the blocked address cannot read mail either" mail imap 7 $box box-secret-1
bad "nor send it" mail smtp 7 $box box-secret-1
ssh-keygen -q -t ed25519 -N '' -f "$dir/key"
as secone mkdir -m 700 /home/secone/.ssh; as secone tee /home/secone/.ssh/authorized_keys < "$dir/key.pub" >/dev/null
keyed() { away ssh -o PubkeyAuthentication=yes -o PreferredAuthentications=publickey "${sshopts[@]}" -i "$dir/key" -b 198.51.100.7 secone@$server "$@" </dev/null; }
is "a key still works there, which nobody can guess" "$(keyed echo in 2>&1)" in
lift
is "lifting the block opens the address" "$(in_from 7 secone $p1 echo in)" in

echo "== guessing passwords of mailboxes"
is "the right password reads" "$(mail imap 9 $box box-secret-1)" in
is "and sends" "$(mail smtp 9 $box box-secret-1)" in
is "neither counts as a failure" "$(whm get_cphulk_failed_logins | grep -c 198.51.100.9 || true)" 0
for n in 1 2 3; do mail imap 9 $box wrong-$n >/dev/null 2>&1 & guess[n]=$!; done
for n in 4 5; do mail smtp 9 $box wrong-$n >/dev/null 2>&1 & guess[n]=$!; done; wait "${guess[@]}" || true
is "wrong ones for reading and sending count together" "$(blocked 9)" 1
bad "the right one is refused for reading" mail imap 9 $box box-secret-1
bad "and for sending" mail smtp 9 $box box-secret-1
bad "and over SSH" in_from 9 secone $p1 true
is "other addresses still read" "$(mail imap 10 $box box-secret-1)" in
lift
# A mail program with an old password asks again and again.
for n in 1 2 3 4 5 6 7; do mail imap 9 $box same-wrong >/dev/null 2>&1 & guess[n]=$!; done; wait "${guess[@]}" || true
is "the same wrong password again counts once" "$(blocked 9)" 0
lift

echo "== guessing at the panel, and codes from a phone"
login() { local from=$1; shift; away curl -s --noproxy '*' -k --interface 198.51.100.$from -m 10 "$@" https://$server:2083/login/; }
entered() { login "$@" -o /dev/null -w '%{http_code}'; }
is "the right password" "$(entered 7 -d user=secone -d pass=$p1)" 303
for n in 1 2 3 4 5; do entered 7 -d user=secone -d pass=wrong-$n >/dev/null & guess[n]=$!; done; wait "${guess[@]}" || true
is "five wrong ones block it" "$(entered 7 -d user=secone -d pass=$p1)" 403
bad "and SSH from there" in_from 7 secone $p1 true
is "not other addresses" "$(entered 8 -d user=secone -d pass=$p1)" 303
lift
# totp SECRET [STEPS]: the code of an app, STEPS half minutes from now.
totp() { python3 -c 'import base64,hmac,struct,sys,time
h = hmac.new(base64.b32decode(sys.argv[1] + "=" * (-len(sys.argv[1]) % 8)), struct.pack(">Q", int(time.time()) // 30 + int(sys.argv[2])), "sha1").digest(); o = h[19] & 15
print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000))' "$1" "${2:-0}"; }
secret=$(uapi secone TwoFactorAuth/generate_user_configuration | python3 -c 'import json,sys; print(json.load(sys.stdin)["secret"])')
good "turn on codes" uapi secone TwoFactorAuth/set_user_configuration secret=$secret tfa_token="$(totp $secret -1)"
page=$(login 7 -D - -d user=secone -d pass=$p1)
has "the password leads to a question for the code" "$page" 'autocomplete="one-time-code"'
hasnt "and to no session" "$page" et-cookie
ticket() { sed -n 's/.*name="ticket" value="\([^"]*\)".*/\1/p' <<<"$1"; }
t1=$(ticket "$page")
is "a wrong code" "$(entered 7 -d "ticket=$t1" -d code=000000)" 403
is "another address with this step" "$(entered 8 -d "ticket=$t1" -d code="$(totp $secret)")" 403
page=$(login 7 -d user=secone -d pass=$p1); t1=$(ticket "$page")
now=$(totp $secret)
is "the right code" "$(entered 7 -d "ticket=$t1" -d code=$now)" 303
is "the step works once" "$(entered 7 -d "ticket=$t1" -d code=$now)" 403
t1=$(ticket "$(login 7 -d user=secone -d pass=$p1)")
is "and so does the code" "$(entered 7 -d "ticket=$t1" -d code=$now)" 403
is "a password alone does nothing in programs" "$(away curl -s --noproxy '*' -k --interface 198.51.100.7 -u secone:$p1 https://$server:2083/execute/DomainInfo/list_domains | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')" 0
good "an administrator turns it off" whm twofactorauth_remove_user_config user=secone
is "then the password is enough" "$(entered 7 -d user=secone -d pass=$p1)" 303
lift

echo "== long attacks and the firewall"
whm set_cphulk_config_key key=mark_as_brute value=6 >/dev/null
whm set_cphulk_config_key key=max_failures_byip value=50 >/dev/null
for n in 1 2 3 4 5 6; do in_from 11 secone day-$n true >/dev/null 2>&1 & guess[n]=$!; done; wait "${guess[@]}" || true
has "many failures block for a day" "$(whm get_cphulk_excessive_brutes)" '"ip": "198.51.100.11"'
has "in the firewall too" "$(nft list table inet panelkeel_guard)" 198.51.100.11
has "so mail does not even connect" "$(mail imap 11 $box box-secret-1 || true)" "timed out"
has "SSH answers, for a key" "$(away ssh-keyscan -T 5 $server 2>/dev/null)" ssh-
is "others connect" "$(mail imap 10 $box box-secret-1)" in
stop_broker; start_broker
# It does this beside its other work, so not at once.
for _ in $(seq 100); do [[ "$(nft list table inet panelkeel_guard 2>/dev/null)" == *198.51.100.11* ]] || break; sleep 0.1; done
hasnt "a restart of the panel ends the firewall's blocks" "$(nft list table inet panelkeel_guard 2>/dev/null)" "198.51.100.11"
whm set_cphulk_config_key key=mark_as_brute value=30 >/dev/null
whm set_cphulk_config_key key=max_failures_byip value=5 >/dev/null

echo "== lists, and the way back"
good "refuse an address" whm create_cphulk_record list_name=black ip=198.51.100.12
bad "it does not get in" in_from 12 secone $p1 true
bad "nor to mail" mail imap 12 $box box-secret-1
bad "the server itself cannot be refused" whm create_cphulk_record list_name=black ip=127.0.0.1
rescue() { PATH=$bin:$PATH deploy/security/panelkeel-rescue "$@"; }
good "root's rescue command" rescue 198.51.100.12
is "lets it in again" "$(in_from 12 secone $p1 echo in)" in
for n in 1 2 3 4 5 6; do in_from 12 secone allowed-$n true >/dev/null 2>&1 & guess[n]=$!; done; wait "${guess[@]}" || true
is "and it is never blocked" "$(in_from 12 secone $p1 echo in)" in
stop_broker
is "without the panel, SSH works as before" "$(in_from 10 secone $p1 echo in)" in
is "and so does mail" "$(mail imap 10 $box box-secret-1)" in
bad "with the right password only" in_from 10 secone nonsense true
start_broker; lift

echo "== attacks on the protection itself"
policy() { curl -s --noproxy '*' -m 5 -o /dev/null -w '%{http_code}' "$@" -d '{"login":"root","remote":"198.51.100.10","success":false,"policy_reject":false}' "http://127.0.0.1:579/?command=report"; }
is "an account cannot use the mail guard's address" "$(as secone bash -c "$(declare -f policy); policy")" 403
is "nor with a wrong key" "$(as secone bash -c "$(declare -f policy); policy -H 'X-PanelKeel-Key: wrong'")" 403
bad "nor read the key" as secone cat /etc/panelkeel/policy.key
bad "nor find it in Dovecot's settings" as secone cat /etc/panelkeel-mail/dovecot-guard.conf
bad "nor open the socket" as secone python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect("/run/panelkeel/guard.sock")'
# Wrong passwords from the server itself: another account must not lock everyone out.
for n in $(seq 16); do as sectwo sshpass -p local-$n ssh "${sshopts[@]}" secone@127.0.0.1 true >/dev/null 2>&1 & guess[n]=$!; done; wait "${guess[@]}" || true
is "guesses from this server do not block its address" "$(whm get_cphulk_brutes)" '{"brutes": []}'
is "and visitors still get in to that account" "$(in_from 10 secone $p1 echo in)" in
lift

echo "== the customers' shell"
jail() { in_from 10 secone $p1 "$@" 2>&1; }
as sectwo bash -c 'echo SECRET > ~/open.txt; chmod 644 ~/open.txt'; chmod 755 /home/sectwo
is "only one home directory" "$(jail ls /home)" secone
hasnt "no other user's files" "$(jail cat /home/sectwo/open.txt)" SECRET
is "no list of other users" "$(jail 'grep -c "sectwo\|sectwo.example" /etc/passwd /etc/group 2>/dev/null | cut -d: -f2 | sort -u')" 0
hasnt "no other way to it" "$(jail 'getent passwd sectwo; cat /proc/1/root/home/sectwo/open.txt /proc/self/root/home/sectwo/open.txt; ls -d /etc/apache2 /etc/userdomains /etc/panelkeel* /var/log /root /srv /boot')" sectwo.example
is "nor the folders of the server" "$(jail 'ls -d /etc/apache2 /etc/userdomains /etc/panelkeel* /etc/php/*/fpm /var/log /root /srv /boot /var/spool 2>/dev/null')" ""
sleep 300 9>&- & sleeper=$!; started+=($sleeper)
is "no other program is visible" "$(jail 'ps -e -o comm= | sort -u | grep -vE "^(bwrap|bash|ps|sort|grep)$"')" ""
hasnt "nor one of the same user" "$(as secone sleep 20 & jail 'ps ax | grep -c "[s]leep 20"')" 1
has "the system is read-only" "$(jail 'touch /usr/bin/x /etc/x /x; mkdir /home/other')" "Read-only file system"
is "programs cannot gain rights" "$(jail 'grep NoNewPrivs /proc/self/status | cut -f2')" 1
has "no namespaces inside, a way to attack the kernel" "$(jail 'unshare -Ur id')" "unshare failed"
is "the panel's command works" "$(jail uapi --version >/dev/null 2>&1; jail 'python3 -c "
import socket; s = socket.socket(socket.AF_UNIX); s.connect(\"/run/panelkeel/user.sock\"); print(\"in\")"')" in
has "but not the socket for root" "$(jail 'python3 -c "
import socket; s = socket.socket(socket.AF_UNIX); s.connect(\"/run/panelkeel/broker.sock\")"')" "Permission denied"
is "files stay after the end" "$(jail 'echo kept > ~/kept.txt'; jail cat kept.txt)" kept
is "and belong to the account" "$(stat -c %U /home/secone/kept.txt)" secone
is "PHP and MariaDB's program are there" "$(jail 'command -v php mariadb | wc -l')" 2
printf 'echo RC > ~/rc-ran\n' | as secone tee /home/secone/.ssh/rc >/dev/null
jail true >/dev/null; is "sshd starts no program of the account outside it" "$(ls /home/secone/rc-ran 2>/dev/null)" ""
copy() { away sshpass -p $p1 sftp -q -o BatchMode=no "${sshopts[@]}" -o BindAddress=198.51.100.10 -b - "secone@$server" 2>&1; }
has "file transfer works" "$(echo 'ls kept.txt' | copy)" kept.txt
is "and shows the same" "$(echo 'ls -1 /home' | copy | grep -v '^sftp>')" /home/secone
tunnel() { away sshpass -p $p1 ssh "${sshopts[@]}" -b 198.51.100.10 -o ExitOnForwardFailure=yes "$@" secone@$server </dev/null 2>&1; }
hasnt "no tunnel to services of the server" "$(tunnel -W 127.0.0.1:$submission | head -c 200)" 220
hasnt "no tunnel to a socket outside" "$(tunnel -W /run/dovecot/auth-exim | head -c 200)" VERSION
has "no open port for others" "$(tunnel -N -R 127.0.0.1:7799:127.0.0.1:1)" "forwarding"
bad "without a shell, no commands" in_from 10 sectwo $p2 id
hasnt "and no tunnel" "$(away sshpass -p $p2 ssh "${sshopts[@]}" -b 198.51.100.10 -W 127.0.0.1:$submission sectwo@$server </dev/null 2>&1 | head -c 200)" 220
good "root gives a full shell" whm modifyacct user=secone shell=/bin/bash
has "which sees the server" "$(jail ls /etc)" apache2
good "and takes it back" whm modifyacct user=secone shell=/usr/libexec/panelkeel/jailshell
hasnt "at once" "$(jail ls /etc)" apache2

echo "== blocked visitors"
visit() { local from=$1 host=$2 path=${3:-/}; shift; shift; [ $# = 0 ] || shift; away curl -s --noproxy '*' --interface 198.51.100.$from -m 10 -o /dev/null -w '%{http_code}' -H "Host: $host" "$@" "http://$server$path"; }
for u in $users; do echo hello | as $u tee /home/$u/public_html/index.html >/dev/null; done
for _ in $(seq 50); do [ "$(visit 7 secone.example)" != 200 ] || break; sleep 0.1; done
is "a page" "$(visit 7 secone.example)" 200
good "block a range" uapi secone BlockIP/add_ip ip=198.51.100.7-198.51.100.8
sleep 0.5
is "the first address is refused" "$(visit 7 secone.example)" 403
is "the last one too" "$(visit 8 secone.example)" 403
is "the next one is not" "$(visit 9 secone.example)" 200
is "the other account's site is open" "$(visit 7 sectwo.example)" 200
is "a header does not help" "$(visit 7 secone.example / -H 'X-Forwarded-For: 198.51.100.9')" 403
bad "a name is not an address" uapi secone BlockIP/add_ip ip="$(printf '192.0.2.1\nInclude /etc/passwd')"
good "unblock it" uapi secone BlockIP/remove_ip ip=198.51.100.7-198.51.100.8
sleep 0.5
is "the page is back" "$(visit 7 secone.example)" 200

echo "== ModSecurity"
echo '<?php http_response_code(201);' | as secone tee /home/secone/public_html/run.php >/dev/null
attack='/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--%20'
is "an attack is refused" "$(visit 9 secone.example "$attack" -H 'Cookie: session=TOPSECRET')" 403
is "a usual request is not" "$(visit 9 secone.example '/?q=hello+world')" 200
is "nor to a page in PHP" "$(visit 9 secone.example "/run.php${attack#/}")" 403
is "nor in what a form sends to it" "$(visit 9 secone.example /run.php --data-urlencode "id=1' UNION SELECT password FROM users-- ")" 403
is "which works otherwise" "$(visit 9 secone.example /run.php -d id=1)" 201
sleep 0.3
has "the log names the site" "$(whm modsec_get_log)" secone.example
hasnt "and keeps no cookies" "$(cat /var/log/apache2/modsec_audit.log)" TOPSECRET
bad "customers cannot read the log" as secone cat /var/log/apache2/modsec_audit.log
good "turn it off for one site" uapi secone ModSecurity/disable_domains domains=secone.example
sleep 0.5
is "there the request passes" "$(visit 9 secone.example "$attack")" 200
is "elsewhere it does not" "$(visit 9 sectwo.example "$attack")" 403
bad "nobody turns it off for others" uapi sectwo ModSecurity/disable_domains domains=secone.example
good "turn it on again" uapi secone ModSecurity/enable_all_domains
rule() { whm modsec_add_rule config=modsec2.user.conf "rule=$1"; }
good "an own rule" rule 'SecRule ARGS:x "@streq bad" "id:77,phase:1,deny,status:406"'
is "waits" "$(visit 9 secone.example '/?x=bad')" 200
good "until it is deployed" whm modsec_deploy_rule_changes config=modsec2.user.conf
sleep 0.5
is "then it works" "$(visit 9 secone.example '/?x=bad')" 406
bad "Apache's own test refuses nonsense" rule 'SecRule ARGS "@nosuchoperator x" "id:78"'
bad "no rule starts a program" rule 'SecRule ARGS "@inspectFile /tmp/x" "id:79"'
bad "no other directive" rule 'Include /etc/passwd'
good "turn one rule off" whm modsec_disable_rule config=modsec_vendor_configs/OWASP/REQUEST-942-APPLICATION-ATTACK-SQLI.conf id=942100
good "and deploy that" whm modsec_deploy_all_rule_changes
is "Apache still accepts everything" "$(apache2ctl -t 2>&1 | tail -1)" "Syntax OK"
is "no error in the panel's log" "$(grep -c '"level":"error"\| ERROR ' "$dir/broker.log" || true)" 0

[ $failed = 0 ] && echo "all passed" || exit 1
