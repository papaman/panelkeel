#!/bin/bash
# Changes the settings of a REAL Exim, Dovecot and SpamAssassin on 127.0.0.1, asks them as a stranger from other countries, and attacks them from an account.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/mailserver.sh [target/debug]
# Nothing leaves the machine: mail for other servers goes to small servers of this script.
# Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
own_dns "$0" "$@"
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}") part=${2:-all}
[ -x "$bin/uapi" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
failed=0
# The firewall and the services need systemd: a copy of this machine has it. It is made while this one is unchanged.
if [ "$part" = all ] && ! systemd; then tests/with-systemd.sh "$PWD/tests/mailserver.sh" "$bin" firewall 9>&- || failed=1; fi
users="setone settwo"
if [ "$part" = firewall ]; then
    # The distribution starts its own.
    systemctl stop spamd exim4 dovecot named 2>/dev/null || true
    for file in 10-web 20-dns; do address=198.51.100.10 sh -eu deploy/setup/$file.sh >/tmp/setup.log 2>&1 || { cat /tmp/setup.log; exit 1; }; done
fi
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
mail_is_free
dir=$(mktemp -d); chmod 755 "$dir"; started=(); broker=
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
# uapi ACCOUNT MODULE/FUNCTION key=value...: prints the data or the error.
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"],ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
one() { local f=$1; shift; uapi setone "$f" "$@"; }
two() { local f=$1; shift; uapi settwo "$f" "$@"; }
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 25 "$dir"/*.log /var/log/exim4/mainlog /var/log/exim4/paniclog >&2 || true
    # The copy ends with this script.
    [ "$part" = all ] || return
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    for pid in "$broker" "${started[@]}"; do [ -z "$pid" ] || { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; done
    mail_stop
    for u in $users; do
        rm -f /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    rm -rf "$dir"
}
trap finish EXIT

ok() { echo "ok   $1${PANELKEEL_TEST_TIME:+ ($SECONDS)}"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:400}"; failed=1; [ -z "${PANELKEEL_TEST_STOP:-}" ] || exit 1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3] in [$2]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
as() { local u=$1; shift; HOME=/home/$u setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }

# ---- the servers ----
# shellcheck source=tests/mail-tools.sh
. tests/mail-tools.sh
mail_start; start_broker
host=$(cat /etc/panelkeel-mail/hostname) pass=main-secret-1 own=/etc/panelkeel-mail
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=$pass; done
if [ "$part" = firewall ]; then
    # In a copy of this machine with systemd, with a network of its own.
    ip netns exec outside python3 -I -c 'import socketserver, sys
class H(socketserver.StreamRequestHandler):
    def handle(self): self.wfile.write(b"220 outside\r\n"); self.rfile.readline()
class S(socketserver.ThreadingTCPServer): allow_reuse_address = True
S(("198.51.100.1", int(sys.argv[1])), H).serve_forever()' 25 9>&- & started+=($!)
    ip netns exec outside python3 -I -m http.server --bind 198.51.100.1 8025 >/dev/null 2>&1 9>&- & started+=($!)
    greet() { timeout 5 python3 -I -c 'import socket, sys; s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 3); print(s.recv(99) if sys.argv[2] != "8025" else "open")' "$@" 2>&1 | tail -1 || true; }
    account() { as setone bash -c "$(declare -f greet); greet $1 $2"; }
    for _ in $(seq 30); do [[ "$(greet 198.51.100.1 25)" == *outside* && "$(greet 198.51.100.1 8025)" == *open* ]] && break; sleep 0.1; done
    has "a program of an account cannot send mail itself" "$(account 198.51.100.1 25)" "No route"
    has "other ports are open to it" "$(account 198.51.100.1 8025)" open
    has "so is this server" "$(account 127.0.0.1 $smtp)" ESMTP
    has "the mail server can send" "$(setpriv --reuid Debian-exim --regid Debian-exim --clear-groups bash -c "$(declare -f greet); greet 198.51.100.1 25")" outside
    has "a program cannot be started as the mail server" "$(as setone setpriv --reuid Debian-exim true 2>&1 || true)" "not permitted"
    good "allow it" whm set_tweaksetting module=Mail key=smtpmailgidonly value=0
    has "then an account can" "$(account 198.51.100.1 25)" outside
    good "forbid it again" whm set_tweaksetting module=Mail key=smtpmailgidonly value=1
    has "it cannot any more" "$(account 198.51.100.1 25)" "No route"
    nft delete table inet panelkeel_smtp; kill $broker; wait $broker 2>/dev/null || true; start_broker
    # A moment after it answers.
    for _ in $(seq 100); do ! nft list table inet panelkeel_smtp >/dev/null 2>&1 || break; sleep 0.1; done
    has "a start of the panel puts the rule back" "$(account 198.51.100.1 25)" "No route"
    # The program that asks Exim where addresses lead, with the limits of its unit.
    install -D -m 0755 "$bin/panelkeel-mailroute" /usr/libexec/panelkeel/panelkeel-mailroute
    # As for Exim itself, the DNS of this test.
    install -D -m 0644 /run/systemd/system/exim4.service.d/panelkeel-test.conf /run/systemd/system/panelkeel-mailroute@.service.d/panelkeel-test.conf
    cp deploy/panelkeel-mailroute* /etc/systemd/system/; systemctl daemon-reload; systemctl start panelkeel-mailroute.socket
    has "the way of an address" "$(whm panelkeel_mail_route user=setone address=setone@setone.example)" '"type": "local_delivery"'
    has "a name without a mailbox goes to the default address" "$(whm panelkeel_mail_route user=setone address=nobody@setone.example)" /etc/valiases/setone.example
    is "accounts cannot ask" "$(as setone python3 -I -c 'import socket; socket.socket(socket.AF_UNIX).connect("/run/panelkeel-mailroute.sock")' 2>&1 | tail -1)" "PermissionError: [Errno 13] Permission denied"
    is "no question failed" "$(systemctl --failed --no-legend | grep mailroute || true)" ""
    old=$(systemctl show -p MainPID --value spamd)
    good "other processes for the spam filter" whm save_spamd_config maxchildren=2
    is "it was started again" "$([ "$(systemctl show -p MainPID --value spamd)" != "$old" ] && systemctl is-active spamd)" active
    has "with them" "$(tr '\0' ' ' < /proc/"$(systemctl show -p MainPID --value spamd)"/cmdline)" "2"
    old=$(systemctl show -p MainPID --value exim4)
    good "an option of Exim" whm panelkeel_set_mail_server_options message_size_mb=7
    is "it did not stop for that" "$(systemctl show -p MainPID --value exim4)" "$old"
    soon "and uses it" "SIZE 7340032" python3 -I -c "import smtplib; print('SIZE', smtplib.SMTP('127.0.0.1', $smtp).ehlo()[1].decode().split('SIZE ')[1])"
    [ $failed = 0 ] && exit 0 || exit 1
fi
good "a mailbox" one Email/add_pop email=info password=box-secret-1
good "and one of the other account" two Email/add_pop email=ann password=box-secret-1
good "unknown addresses do not exist" one Email/set_default_address domain=setone.example fwdopt=fail failmsgs=unknown
seen() { sleep 1.1; }
seen
set_() { whm panelkeel_set_mail_server_options "$@"; }
# A change reaches Exim by a signal.
settled() { sleep 0.4; }
# x IP LINE...: a stranger's session with this address, as Exim would answer it. It delivers nothing.
x() {
    local ip=$1; shift
    { for l in "$@"; do printf '%s\r\n' "$l"; done; printf 'QUIT\r\n'; } |
        setpriv --reuid Debian-exim --regid Debian-exim --clear-groups exim4 -oMi 127.0.0.1.$smtp -bh "$ip" 2>&1 | grep -aE '^[0-9]{3} ' || true
}
from() { x "$1" "EHLO mail.far.example" "MAIL FROM:<${2:-a@far.example}>"; }
echo "far.example MX 10 mail.far.example
near.far.example MX 10 mail.far.example
mail.far.example A 192.0.2.50" >> "$dns"

# ---- options ----
has "all options, with their limits" "$(whm panelkeel_mail_server_options)" '"key": "max_recipients"'
has "a value outside the limits is refused" "$(set_ max_recipients=0 || true)" "max_recipients"
has "an unknown one too" "$(set_ nonsense=1 || true)" "nonsense"
has "and text that would become configuration" "$(set_ relay_host=$'a.example\nacl_smtp_rcpt = accept' || true)" "not the name of a server"
has "or a user name that would" "$(set_ relay_host=a.example relay_user='x${run{/bin/id}}' relay_password=y || true)" "user name"
hasnt "nothing of it was written" "$(cat $own/options.conf)" "a.example"

good "limits for size, recipients and connections" set_ message_size_mb=1 max_recipients=2 connections_per_mailbox=2
settled
has "a large message is refused at once" "$(x 192.0.2.1 "EHLO mail.far.example" "MAIL FROM:<a@far.example> SIZE=2000000")" "552"
has "so is the third recipient" "$(send info@setone.example postmaster@setone.example ann@settwo.example || true)" "partly"
cat > "$dir/many.py" <<'P'
# Holds N IMAP connections of one mailbox and prints how many were let in.
import imaplib, ssl, sys
c = ssl._create_unverified_context(); held = []
for _ in range(int(sys.argv[3])):
    try: i = imaplib.IMAP4_SSL("127.0.0.1", int(sys.argv[1]), ssl_context=c, timeout=20); i.login(sys.argv[2], "box-secret-1"); held.append(i)
    except imaplib.IMAP4.error: pass
print(len(held))
P
is "a mailbox has two connections and no third" "$(python3 -I "$dir/many.py" $imaps info@setone.example 3)" 2
good "back to what was" whm panelkeel_reset_mail_server_options
has "with the usual size" "$(cat $own/options.conf)" "O_SIZE = 50M"

tls() { timeout 5 openssl s_client -connect 127.0.0.1:"$1" "$2" </dev/null 2>/dev/null | grep -c '^    Protocol\|^New, TLS' || true; }
good "only TLS 1.3" set_ tls_minimum=1.3
settled
for port in $smtps $imaps; do
    out=$(timeout 5 openssl s_client -connect 127.0.0.1:$port -tls1_2 </dev/null 2>&1 || true); has "TLS 1.2 is refused on $port" "$out" "Cipher is (NONE)"
    out=$(timeout 5 openssl s_client -connect 127.0.0.1:$port -tls1_3 </dev/null 2>&1 || true); has "TLS 1.3 works" "$out" "TLSv1.3, Cipher is TLS"
done

# ---- who may connect ----
good "block some addresses, trust others" set_ tls_minimum=1.2 blocked_hosts="203.0.113.0/24, 2001:db8:5::1" trusted_hosts=203.0.113.9
settled
has "a blocked network" "$(from 203.0.113.7)" "does not accept connections"
has "a blocked IPv6 address" "$(from 2001:db8:5::1)" "does not accept connections"
has "its neighbour" "$(from 2001:db8:5::2)" "250 OK"
has "a trusted address in the blocked network" "$(from 203.0.113.9)" "250 OK"
has "a stranger with the name of this server" "$(x 192.0.2.1 "EHLO $host" "MAIL FROM:<a@far.example>")" "not this server"
has "one without a name" "$(x 192.0.2.1 "MAIL FROM:<a@far.example>")" "503"
guess() { x "$1" "EHLO mail.far.example" "MAIL FROM:<a@far.example>" "RCPT TO:<a1@setone.example>" "RCPT TO:<a2@setone.example>" "RCPT TO:<a3@setone.example>" "RCPT TO:<a4@setone.example>" "RCPT TO:<info@setone.example>"; }
has "who guesses addresses is thrown out" "$(guess 192.0.2.1)" "Too many unknown"
has "but not a trusted server" "$(guess 203.0.113.9)" "250 Accepted"
has "a trusted server is no way to other servers" "$(x 203.0.113.9 "EHLO m.far.example" "MAIL FROM:<a@far.example>" "RCPT TO:<b@other.example>")" "does not relay"

echo "9.2.0.192.bl.example A 127.0.0.2" >> "$dns"
good "a public blocklist" set_ dns_blocklists=bl.example
settled
has "refuses who is on it" "$(from 192.0.2.9)" "on the list bl.example"
has "and nobody else" "$(from 192.0.2.8)" "250 OK"

rcpt() { x 192.0.2.8 "EHLO mail.far.example" "MAIL FROM:<$1>" "RCPT TO:<info@setone.example>"; }
# Without the way that all mail of these tests takes, senders are looked up like on any server.
# In one step: Exim may be reading the file because it was just told to start again.
good_again() { cp -p "$dir/good.conf" /etc/exim4/exim4.conf.new; mv /etc/exim4/exim4.conf.new /etc/exim4/exim4.conf; }
cp -p /etc/exim4/exim4.conf "$dir/good.conf"; sed -i 's/^relay:/&\n    no_verify_sender/' /etc/exim4/exim4.conf
has "a sender's domain that does not exist" "$(rcpt a@nowhere.example)" "550"
has "and one that does" "$(rcpt a@far.example)" "250 Accepted"
good "also with another server for outgoing mail" set_ relay_host=relay.example
has "it is still looked up" "$(rcpt a@nowhere.example)" "550"
set_ relay_host= >/dev/null; good_again
good "ask the sender's server" set_ verify_sender_by_asking=1
settled
sender() { send -f "$1" info@setone.example || true; }
# The server of the rest of the world refuses this name and accepts others.
has "whose sender does not exist there" "$(sender refused@far.example)" "refused"
has "and one that does" "$(sender anna@far.example)" "sent"
has "which needs the other check" "$(set_ verify_sender=0 || true)" "no effect"
good "no checks of senders" set_ verify_sender=0 verify_sender_by_asking=0 dns_blocklists= blocked_hosts= trusted_hosts=
settled
has "any sender is good" "$(rcpt a@nowhere.example)" "250 Accepted"
good "check them again" set_ verify_sender=1

# ---- countries and domains ----
if [ -e /usr/share/GeoIP/GeoIPv6.dat ]; then
has "countries that are known" "$(whm panelkeel_mail_countries)" '"GR"'
has "no such country" "$(whm block_incoming_email_from_country country_code=QQ || true)" "QQ"
good "block two" whm block_incoming_email_from_country country_code=GR country_code-1=US
has "both are listed" "$(whm list_blocked_incoming_email_countries)" '{"country_code": "GR"}, {"country_code": "US"}'
has "an address of one" "$(from 8.8.8.8)" "your country"
has "an IPv6 address of the other" "$(from 2a02:587::1)" "your country"
has "an address elsewhere" "$(from 5.9.1.1)" "250 OK"
good "people here still send" send -a info@setone.example -f info@setone.example ann@settwo.example
good "and receive from this machine" send info@setone.example
good "open one again" whm unblock_incoming_email_from_country country_code=US
has "its mail is welcome" "$(from 8.8.8.8)" "250 OK"
good "open the other" whm unblock_incoming_email_from_country country_code=GR
is "no network is left" "$(ls $own/blocked-networks)" ""
else
has "countries are refused without a list of them" "$(whm block_incoming_email_from_country country_code=GR || true)" "no list of addresses by country"
fi

good "block domains" whm block_incoming_email_from_domain domain=bad.example domain-1='*.worse.example'
has "the sender's domain" "$(send -f a@bad.example info@setone.example || true)" "refused"
has "in capitals" "$(from 192.0.2.8 a@BAD.example)" "does not accept mail from"
has "a name below it is another domain" "$(from 192.0.2.8 a@sub.bad.example)" "250 OK"
has "a star is for all names below" "$(from 192.0.2.8 a@x.y.worse.example)" "does not accept mail from"
has "and not for the domain itself" "$(from 192.0.2.8 a@worse.example)" "250 OK"
has "the point is no wildcard" "$(from 192.0.2.8 a@badxexample.example)" "250 OK"
has "nor can it hide in From" "$(send -f a@far.example -F 'Good <a@bad.example>' info@setone.example || true)" "refused"
has "everything cannot be blocked" "$(whm block_incoming_email_from_domain domain='*' || true)" "not a domain"
has "nor can configuration be a domain" "$(whm block_incoming_email_from_domain domain=$'a.example\n*' || true)" "not a domain"
good "open them again" whm unblock_incoming_email_from_domain domain=bad.example domain-1='*.worse.example'

# ---- what comes in ----
gtube='XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X'
good "judge the mail of an account" one Email/enable_spam_assassin
good "refuse spam, programs and broken signatures" set_ spam_reject_score=50 outgoing_spam_reject_score=50 reject_program_attachments=1 reject_broken_dkim=1
settled
has "sure spam does not come in" "$(send -b "$gtube" info@setone.example || true)" "looks like spam"
has "nor go out" "$(send -a info@setone.example -f info@setone.example -b "$gtube" x@out.example || true)" "looks like spam"
out=$(printf 'To: x@out.example\nSubject: bad\n\n%s\n' "$gtube" | as setone exim4 -oep -t 2>&1 || true)
has "nor from a program of an account" "$out" "looks like spam"
good "other mail does" send -a info@setone.example -f info@setone.example -s fine-mail x@out.example
soon "and arrives" fine-mail world
attach() { send -H 'MIME-Version: 1.0' -H 'Content-Type: multipart/mixed; boundary=q' -s "$2" -b $'--q\r\nContent-Type: text/plain\r\n\r\nhi\r\n--q\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; '"$1"$'\r\n\r\nMZ\r\n--q--' info@setone.example || true; }
has "a program is refused" "$(attach 'filename="photo.jpg.EXE"' a)" "programs"
has "with an encoded name too" "$(attach "filename*=utf-8''a%2Eexe" b)" "programs"
has "a picture is not" "$(attach 'filename="photo.jpg"' picture)" "sent"
broken='DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=far.example; s=k; h=from:to; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA'
echo "k._domainkey.far.example TXT v=DKIM1;k=rsa;p=MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMBLxyI6Yk1Vh6nrDzDkGUIBpVbc9Zb8zPHSPOwe3sLgOVEW3oz1zQS9NHXpwc9wM5rXxkeTnQH7nBl4BBGzOosCAwEAAQ==" >> "$dns"
has "a signature that does not fit is refused" "$(send -H "$broken" info@setone.example || true)" "signature"
good "allow all that again" set_ spam_reject_score=0 outgoing_spam_reject_score=0 reject_program_attachments=0 reject_broken_dkim=0
settled
has "then it comes in" "$(send -H "$broken" -s unbroken info@setone.example)" "sent"
soon "to the mailbox" unbroken inbox info@setone.example box-secret-1

# ---- a full mailbox ----
good "a small mailbox" one Email/add_pop email=small password=box-secret-1 quota=1
seen
head -c 900000 /dev/zero | tr '\0' 'x' | fold -w 900 > "$dir/big"
cat > "$dir/big.py" <<'P'
import smtplib, sys
try: smtplib.SMTP("127.0.0.1", int(sys.argv[1]), timeout=30).sendmail("stranger@out.example", "small@setone.example", "Subject: big\n\n" + open(sys.argv[2]).read()); print("sent")
except smtplib.SMTPException as e: print(e); sys.exit(1)
P
good "is filled" python3 -I "$dir/big.py" $smtp "$dir/big"
settle_() { for _ in $(seq 60); do [ -z "$(queued)" ] && break; sleep 0.1; done; sleep 0.3; }
settle_
has "more is refused for good" "$(python3 -I "$dir/big.py" $smtp "$dir/big" || true)" "The mailbox is full"
good "let it wait instead" set_ full_mailbox_waits=1
settled
cat > "$dir/code.py" <<'P'
import smtplib, sys
s = smtplib.SMTP("127.0.0.1", int(sys.argv[1]), timeout=20); s.ehlo("x.example"); s.docmd("MAIL FROM:<stranger@out.example> SIZE=900000")
print(s.docmd("RCPT TO:<small@setone.example>")[0])
P
has "then it is to come later" "$(python3 -I "$dir/code.py" $smtp)" "45"
good "days in the trash" set_ full_mailbox_waits=0 expunge_trash_days=7 expunge_spam_days=9
# Version 2.4 prints what was written, the one before its own words for it.
has "Dovecot knows them" "$(doveconf -n | sed "s|1 weeks|7d|")" "autoexpunge = 7d"
has "and still has the folder's other settings" "$(doveconf -n | grep -A4 'mailbox Trash')" "auto = "

# ---- another server for the mail that goes out ----
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$dir/relay.key" -out "$dir/relay.crt" -days 2 -subj /CN=relay.example -addext subjectAltName=DNS:relay.example 2>/dev/null
cat > "$dir/relay.py" <<'P'
# A server that takes mail with TLS and a password. Writes down who signed in and what came.
import base64, socketserver, ssl, sys
log = open(sys.argv[2], "ab", 0); c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[3], sys.argv[4])
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request; f = s.makefile("rb"); secure = signed = False
        say = lambda t: s.sendall(t + b"\r\n")
        say(b"220 relay")
        while line := f.readline():
            word = line.split()[0].upper() if line.split() else b""
            if word == b"EHLO": say(b"250-relay\r\n250 " + (b"AUTH PLAIN" if secure else b"STARTTLS"))
            elif word == b"STARTTLS": say(b"220 go"); s = c.wrap_socket(s, server_side=True); f = s.makefile("rb"); secure = True
            elif word == b"AUTH": log.write(b"signed in " + base64.b64decode(line.split()[2]).replace(b"\0", b"|") + b"\n"); signed = True; say(b"235 ok")
            elif word == b"MAIL" and not signed: say(b"530 sign in"); log.write(b"without a password\n")
            elif word == b"DATA":
                say(b"354 go on")
                while (part := f.readline()) != b".\r\n": log.write(part)
                say(b"250 ok")
            elif word == b"QUIT": say(b"221 bye"); break
            else: say(b"250 ok")
class Server(socketserver.ThreadingTCPServer): allow_reuse_address = True; daemon_threads = True
Server(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
P
: > "$dir/relay.txt"
python3 -I "$dir/relay.py" 2527 "$dir/relay.txt" "$dir/relay.crt" "$dir/relay.key" 2>"$dir/relay.log" 9>&- & started+=($!)
echo "relay.example A 127.0.0.1" >> "$dns"
relayed() { cat "$dir/relay.txt"; }
has "a user name without a password" "$(set_ relay_host=relay.example relay_port=2527 relay_user=me@relay.example || true)" "both"
good "all mail through another server" set_ relay_host=relay.example relay_port=2527 relay_user=me@relay.example relay_password='relay^sec;ret-9'
settled
hasnt "the password is in no answer" "$(whm panelkeel_mail_server_options; whm panelkeel_mail_server_text)" "ret-9"
is "nor open to accounts" "$(stat -c '%U %a' $own/relay-password)" "root 640"
good "a mail to elsewhere" send -a info@setone.example -f info@setone.example -s not-trusted x@out.example
soon "the server's certificate is not trusted" "certificate" tail -n 5 /var/log/exim4/mainlog
is "so it does not get the password" "$(relayed)" ""
# Only for this script: a view of the trusted certificates that nobody else has.
store=$(realpath /etc/ssl/certs/ca-certificates.crt); cat "$store" "$dir/relay.crt" > "$dir/store"; chmod 644 "$dir/store"; mount --bind "$dir/store" "$store"
rm -f /var/spool/exim4/db/retry*
good "another, now that it is trusted" send -a info@setone.example -f info@setone.example -s through-relay x@out.example
soon "goes that way" through-relay relayed
has "with the name and the password" "$(relayed)" '|me@relay.example|relay^sec;ret-9'
hasnt "and not directly" "$(world)" through-relay
good "mail within the server does not" send -a info@setone.example -f info@setone.example -s stays-here ann@settwo.example
soon "it arrives here" stays-here inbox ann@settwo.example box-secret-1
hasnt "the relay has not seen it" "$(relayed)" stays-here
good "no other server any more" set_ relay_host= relay_user= relay_password=
is "the password is gone" "$(cat $own/relay-password)" ""

# ---- the check ----
is "the configuration is in order" "$(whm exim_configuration_check)" OK
has "and says so" "$(whm validate_current_installed_exim_config)" "is valid"
has "what this Exim can do" "$(whm validate_exim_configuration_syntax)" '"dkim": 1'
has "a broken text, with its line" "$(whm validate_exim_configuration_syntax cfg_text=$'begin acl\nx:\n  denyy')" '"error_line": 3'
echo leaked-secret-1 > "$dir/private"; chmod 600 "$dir/private"
hasnt "a text cannot read root's files" "$(whm validate_exim_configuration_syntax cfg_text=".include $dir/private" || true)" "leaked"
whm validate_exim_configuration_syntax cfg_text="spool_directory = \${run{/usr/bin/touch $dir/ran}}" >/dev/null || true
is "or run programs as root" "$(ls -l "$dir/ran" 2>/dev/null | cut -c1-10)" ""
cp -p /etc/exim4/exim4.conf "$dir/good.conf"; before=$(cat $own/options.conf)
echo "nonsense here" >> /etc/exim4/exim4.conf
has "a configuration broken by hand is noticed" "$(whm validate_current_installed_exim_config)" "nonsense"
bad "no option can be changed then" set_ max_recipients=77
is "and the files stay as they were" "$(cat $own/options.conf)" "$before"
hasnt "nor is the option kept" "$(whm panelkeel_mail_server_options)" '"value": "77"'
good_again
echo "O_SIZE = nonsense" > $own/options.conf
is "the check repairs the panel's own files" "$(whm exim_configuration_check >/dev/null; cat $own/options.conf)" "$before"
is "nothing of the trials is left" "$(find $own /etc/default /etc/dovecot -name '*.try-*')" ""
good "no edit is left open" whm remove_in_progress_exim_config_edit

# ---- the spam filter's service ----
good "its processes" whm save_spamd_config maxchildren=3 timeoutchild=200
has "are written" "$(cat /etc/default/spamd)" "3"
has "it is for this server alone" "$(whm save_spamd_config allowedips=0.0.0.0/0 || true)" "127.0.0.1"
has "and takes numbers" "$(whm save_spamd_config maxchildren='3 --allowed-ips=0.0.0.0/0' || true)" "whole number"

# ---- phones ----
profile=$(whm generate_mobileconfig account=info@setone.example use_ssl=1 | python3 -c 'import base64,json,plistlib,sys; p=plistlib.loads(base64.b64decode(json.load(sys.stdin)["payload"])); print(p["PayloadContent"][0]["IncomingMailServerUsername"])')
is "a profile that a phone can read" "$profile" info@setone.example

# ---- attacks from an account ----
bad "an account cannot read the password for the other server" as setone cat $own/relay-password
bad "or which networks are blocked" as setone ls $own/blocked-networks
bad "or write options" as setone sh -c "echo x > $own/options.conf"
has "Exim does not read it for the account" "$(as setone exim4 -be "\${readfile{$own/relay-password}}" 2>&1 || true)" "ailed"
bad "the functions for the server are not for customers" as setone env PANELKEEL_SOCKET="$PANELKEEL_USER_SOCKET" "$bin/whmapi1" panelkeel_reset_mail_server_options
ask() { python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n"); print(s.makefile().readline().strip() or "closed")' "$1" "$2"; }
for op in '"text"' '{"block":{"what":"country","names":["DE"],"on":true}}' '{"set_options":{"values":{"max_recipients":"9"},"password":null}}'; do
    has "nor over the open socket" "$(as setone bash -c "$(declare -f ask); ask \"\$1\" \"\$2\"" bash "$PANELKEEL_USER_SOCKET" "{\"auth\":\"local_user\",\"op\":{\"mail_server\":$op}}" 2>&1)" access_denied
done
token=$(whm api_token_create token_name=some acl-1=create-acct acl-2=track-email | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
for op in '"text"' '"options"' '{"check":{"repair":true}}' '{"try":"x"}'; do
    has "an administrator with some rights cannot use $op" "$(ask "$PANELKEEL_SOCKET" "{\"auth\":{\"token\":{\"user\":\"root\",\"token\":\"$token\",\"ip\":\"127.0.0.1\"}},\"op\":{\"mail_server\":$op}}")" missing_privilege
done
is "no secret in the broker's log" "$(grep -cE 'secret-[0-9]|ret-9' "$dir/broker.log" || true)" 0
is "Exim had no serious trouble" "$(grep -v nonsense /var/log/exim4/paniclog || true)" ""
[ $failed = 0 ] && echo "all tests of the mail server's settings passed" || exit 1
