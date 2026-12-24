#!/bin/bash
# Runs a REAL Exim, Dovecot and SpamAssassin on 127.0.0.1, sends mail between two accounts, and attacks one from the other.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/mail.sh [target/debug]
# Nothing leaves the machine: mail for other servers goes to a small server of this script.
# Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
own_dns "$0" "$@"
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/uapi" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
users="mailone mailtwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
mail_is_free
dir=$(mktemp -d); chmod 755 "$dir"; started=(); broker= chosen=
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
# uapi ACCOUNT MODULE/FUNCTION key=value...: prints the data or the error.
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"],ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
one() { local f=$1; shift; uapi mailone "$f" "$@"; }
two() { local f=$1; shift; uapi mailtwo "$f" "$@"; }
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 25 "$dir"/*.log /var/log/exim4/mainlog /var/log/exim4/paniclog >&2 || true
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    for pid in "$broker" "${started[@]}"; do [ -z "$pid" ] || { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; done
    mail_stop
    [ -z "$chosen" ] || ip addr del $chosen/32 dev lo || true
    for u in $users; do
        rm -f /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    rm -rf "$dir"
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
as() { local u=$1; shift; HOME=/home/$u setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }

# ---- the servers ----
# shellcheck source=tests/mail-tools.sh
. tests/mail-tools.sh
start_broker
good "an account can be made without a mail server" whm createacct username=mailone domain=mailone.example password=main-secret-1
has "which is not hidden" "$(one Email/add_pop email=info password=box-secret-1 || true)" "No mail server"

mail_start
host=$(cat /etc/panelkeel-mail/hostname) pass=main-secret-2
# State 0A is a listening socket, 0100007F is 127.0.0.1.
is "no port is open to others" "$(awk '$4 == "0A" {print $2}' <(cat /proc/net/tcp*) | grep -E "$(printf ':%04X$|' $smtp $smtps $submission $imap $imaps $pop3 $pop3s 783 | sed 's/|$//')" | grep -v '^0100007F:' || true)" ""

# The broker writes the files of the accounts that exist when it starts.
kill $broker; wait $broker 2>/dev/null || true
start_broker
for _ in $(seq 50); do [ -e /etc/valiases/mailone.example ] && break; sleep 0.1; done
# The broker may have just started the mail server again with its own settings.
for _ in $(seq 50); do (: <"/dev/tcp/127.0.0.1/$smtp") 2>/dev/null && break; sleep 0.1; done
good "the older account has mail now" send mailone@mailone.example
good "a new account" whm createacct username=mailtwo domain=mailtwo.example password=$pass
soon "the older one's main mailbox receives" hello inbox mailone main-secret-1

good "sign the older account's mail" one EmailAuth/enable_dkim domain=mailone.example
good "say which servers send it" one EmailAuth/install_spf_records domain=mailone.example record="v=spf1 +a -all"
good "and what to do with the rest" one EmailAuth/apply_dmarc domain=mailone.example policy="v=DMARC1; p=none;"

# ---- mailboxes ----
for box in info shut small held; do good "add the mailbox $box" one Email/add_pop email=$box@mailone.example password=box-secret-1 quota=5; done
good "add a mailbox to the other account" two Email/add_pop email=ann@mailtwo.example password=box-secret-1
# Dovecot looks at its files once a second.
seen() { sleep 1.1; }
seen
good "mail from a stranger" send -s first info@mailone.example
soon "it arrives" first inbox info@mailone.example box-secret-1
bad "a wrong password" inbox info@mailone.example wrong-secret
good "mail to box+folder" send -s plus info+Lists@mailone.example
soon "goes to the inbox, because folders are not made" first,plus inbox info@mailone.example box-secret-1
good "make folders" one Email/enable_mailbox_autocreate email=info@mailone.example
seen
good "mail to box+folder again" send -s infolder info+Lists@mailone.example
soon "goes to the folder" infolder inbox info@mailone.example box-secret-1 INBOX.Lists
is "messages belong to the account" "$(stat -c %U%a "$(find /home/mailone/mail/mailone.example/info/ -type f -path '*/cur/*' -o -type f -path '*/new/*' | head -1)" | cut -c1-9)" "mailone60"
has "its size is measured" "$(one Email/list_pops_with_disk email=info)" '"mtime": 1'
has "and its folders are listed" "$(one Mailboxes/get_mailbox_status_list account=info@mailone.example)" '"mailbox": "INBOX.Lists", "messages": 1'
good "change the password" one Email/passwd_pop email=info domain=mailone.example password=box-secret-2
seen
bad "the old one is refused" inbox info@mailone.example box-secret-1
good "the new one works" inbox info@mailone.example box-secret-2
is "and is recognised" "$(one Email/verify_password email=info@mailone.example password=box-secret-2)" 1
good "back" one Email/passwd_pop email=info domain=mailone.example password=box-secret-1
seen
good "a full mailbox: fill it" send -b "$(head -c 60000 /dev/zero | tr '\0' x | fold -w 900)" small@mailone.example
python3 - "$dir/big.txt" <<'P'
import sys; open(sys.argv[1], "w").write(("y" * 900 + "\r\n") * 6000)
P
big() { python3 -I - $smtp "$dir/big.txt" <<'P'
import smtplib, sys
s = smtplib.SMTP("127.0.0.1", int(sys.argv[1]), timeout=30); s.ehlo(); size = 5400000
code, text = s.mail("x@out.example", ["SIZE=%d" % size]); code, text = s.rcpt("small@mailone.example"); print(code, text.decode()); sys.exit(code != 250)
P
}
has "a message above the quota is refused at once" "$(big || true)" "mailbox is full"
seen
good "suspend a login" one Email/suspend_login email=shut@mailone.example
bad "it is refused" inbox shut@mailone.example box-secret-1
bad "for sending too" send -a shut@mailone.example -f shut@mailone.example x@out.example
good "mail still arrives" send -s kept shut@mailone.example
good "allow it again" one Email/unsuspend_login email=shut@mailone.example
seen
soon "nothing was lost" kept inbox shut@mailone.example box-secret-1
good "suspend incoming mail" one Email/suspend_incoming email=shut@mailone.example
has "it is refused" "$(send shut@mailone.example || true)" "does not accept mail"
has "strangers cannot use the server for others" "$(send someone@out.example || true)" "does not relay"
has "unknown domains neither" "$(send x@mailthree.example || true)" "does not relay"

# ---- forwarders ----
good "forward, and keep a copy" one Email/add_forwarder domain=mailone.example email=info fwdopt=fwd fwdemail=copy@out.example
good "forward an address without a mailbox" one Email/add_forwarder domain=mailone.example email=sales fwdopt=fwd fwdemail=info@mailone.example,sales@out.example
good "refuse an address" one Email/add_forwarder domain=mailone.example email=gone fwdopt=fail failmsgs="Moved: ask 'info', please, \"now\" \${run{/bin/id}}"
good "discard an address" one Email/add_forwarder domain=mailone.example email=hole fwdopt=blackhole
printf '#!/bin/sh\n{ id -un; id -Gn; echo "$@"; cat; } > "$HOME/piped"\n' > "$dir/run.sh"; install -o mailone -g mailone -m 755 "$dir/run.sh" /home/mailone/run.sh
good "pipe to a program" one Email/add_forwarder domain=mailone.example email=run fwdopt=pipe pipefwd="run.sh one two"
good "write to all of them" send -s forwarded sales@mailone.example hole@mailone.example run@mailone.example
soon "the mailbox has it" forwarded inbox info@mailone.example box-secret-1
soon "the other server too" "RCPT TO:<sales@out.example>" world
soon "also through the second forwarder" "RCPT TO:<copy@out.example>" world
soon "the program ran as the account" "$(printf 'mailone\nmailone\none two\n')" cat /home/mailone/piped
has "the refusal is shown as text" "$(send gone@mailone.example || true)" "Moved: ask 'info', please, \"now\" \${run{/bin/id}}"
good "stop the copy" one Email/delete_forwarder address=info@mailone.example forwarder=copy@out.example
good "unknown addresses go to the account" send -s unknown nobody@mailone.example
soon "there it is" unknown inbox mailone main-secret-1
good "refuse them" one Email/set_default_address domain=mailone.example fwdopt=fail failmsgs="Nobody here"
has "they are refused" "$(send nobody@mailone.example || true)" "Nobody here"
good "forward the domain" two Email/add_domain_forwarder domain=mailtwo.example destdomain=mailone.example
good "a mailbox there still works" send -s own ann@mailtwo.example
soon "it arrives" own inbox ann@mailtwo.example box-secret-1
good "another name goes to the other domain" send -s moved info@mailtwo.example
soon "it arrives there" moved inbox info@mailone.example box-secret-1
good "no longer" two Email/delete_domain_forwarder domain=mailtwo.example

# ---- filters, automatic answers and spam ----
good "a filter of the account" one Email/store_filter filtername=drop 'part1=$header_subject:' match1=contains 'val1=drop "$me" \N{1}' action1=save dest1=/dev/null
good "a filter of a mailbox" one Email/store_filter account=info@mailone.example filtername=sort 'part1=$header_from:' match1=matches 'val1=^list@.*\.example$' opt1=and 'part2=$message_body' match2=contains val2=weekly action1=save dest1=mail/mailone.example/info/.Weekly action2=finish
good "write to both" send -s 'x drop "$me" \N{1} x' info@mailone.example
good "and" send -f list@out.example -s sorted -b "the weekly news" info@mailone.example
soon "it is sorted" sorted inbox info@mailone.example box-secret-1 INBOX.Weekly
has "the test of a filter" "$(one Email/trace_filter_data account=info@mailone.example msg="$(printf 'From: list@out.example\n\nweekly')")" 'Save message to: /home/mailone/mail/mailone.example/info/.Weekly/'
hasnt "shows no path of the server" "$(one Email/trace_filter_data account=info@mailone.example msg=x)" "/etc/"
has "a broken expression is refused" "$(one Email/store_filter filtername=x 'part1=$header_to:' match1=matches 'val1=(' action1=finish || true)" "does not accept"
has "also as the second of two" "$(one Email/store_filter filtername=x 'part1=$header_to:' match1=is val1=y opt1=and 'part2=$header_to:' match2=matches 'val2=(' action1=finish || true)" "does not accept"
good "a filter that refuses" one Email/store_filter account=info@mailone.example filtername=refuse 'part1=$header_subject:' match1=contains val1=unwanted action1=fail
has "says so in a trial" "$(one Email/trace_filter_data account=info@mailone.example msg="$(printf 'Subject: unwanted\n\nx')")" fail
good "somebody writes" send -f friend@out.example -s unwanted-1 info@mailone.example
soon "and gets it back" "refused by a filter" world
hasnt "it did not arrive" "$(inbox info@mailone.example box-secret-1)" unwanted-1
good "without it" one Email/delete_filter account=info@mailone.example filtername=refuse
answer() { one Email/add_auto_responder domain=mailone.example email="$1" from='Ann "A" Ä' subject='Away $h_x: ${run{/bin/id}}' body='Dear %from%, "%subject%" ${run{/bin/id}} \ $1' is_html=0 interval="$2" start=0 stop=0; }
good "answer automatically" answer info 24
good "write" send -f friend@out.example -s question1 info@mailone.example
soon "an answer comes" 'Dear friend@out.example, "question1" ${run{/bin/id}} \ $1' world
hasnt "nothing was run" "$(world)" "uid="
good "write again" send -f friend@out.example -s question2 info@mailone.example
settle
hasnt "one answer is enough" "$(world)" '"question2"'
good "answer every time" answer shut 0
seen
good "allow its mail" one Email/unsuspend_incoming email=shut@mailone.example
good "write twice" send -f often@out.example -s question3 shut@mailone.example
good "again" send -f often@out.example -s question4 shut@mailone.example
soon "the first" '"question3"' world
soon "and the second are answered" '"question4"' world
good "a mailing list writes" send -f news@out.example -H "List-Id: <x.out.example>" -s question5 shut@mailone.example
gtube='XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X'
good "spam" send -f spammer@out.example -s spammy -b "$gtube" shut@mailone.example
soon "goes to its own folder" spammy inbox shut@mailone.example box-secret-1 INBOX.spam
settle
hasnt "neither list" "$(world)" '"question5"'
hasnt "nor spam gets an answer" "$(world)" '"spammy"'
good "empty the spam folders" one SpamAssassin/clear_spam_box
is "it is empty" "$(inbox shut@mailone.example box-secret-1 INBOX.spam)" ""
good "delete spam" one Email/add_spam_filter required_score=10
good "more spam" send -f spammer@out.example -s spam2 -b "$gtube" shut@mailone.example
good "the settings are the account's own" one SpamAssassin/update_user_preference preference=blacklist_from value=*@bad.example
good "a sender who is not wanted" send -f x@bad.example -s spam3 shut@mailone.example
good "is welcome elsewhere" send -f x@bad.example -s welcome ann@mailtwo.example
soon "there it is" welcome inbox ann@mailtwo.example box-secret-1
settle
hasnt "deleted" "$(inbox shut@mailone.example box-secret-1 INBOX.spam; inbox shut@mailone.example box-secret-1)" spam
good "no filter for spam" one Email/disable_spam_assassin
good "then it comes in" send -f x@bad.example -s spam4 shut@mailone.example
soon "to the inbox" spam4 inbox shut@mailone.example box-secret-1
good "filter again" one Email/enable_spam_assassin
good "delete some messages" one Mailboxes/expunge_mailbox_messages account=shut@mailone.example mailbox=INBOX query="subject spam4"
hasnt "they are gone" "$(inbox shut@mailone.example box-secret-1)" spam4

# ---- sending, and the records that prove it ----
good "send as a mailbox" send -a info@mailone.example -f info@mailone.example -s signed far@out.example
soon "it is signed" "d=mailone.example; s=default" world
has "the records are in order" "$(one EmailAuth/validate_current_dmarcs)" '"state": "VALID"'
python3 -I - "$dir" "$(one EmailAuth/validate_current_dkims domain=mailone.example)" <<'P' && ok "the published key fits the signature" || no "the published key fits the signature"
# Checks the signature with openssl alone: relaxed headers, and the hash of the body.
import base64, hashlib, json, re, subprocess, sys
dir, checks = sys.argv[1], json.loads(sys.argv[2])
key = re.search(r"p=([^;]+)", checks[0]["records"][0]["current"])[1]
mail = next(m for m in open(dir + "/outside.txt", "rb").read().split(b"=====\n") if b"Subject: signed" in m)
mail = mail[mail.index(b"DKIM-Signature:"):]
head, body = mail.split(b"\r\n\r\n", 1)
fields = [(f.split(b":", 1)[0].strip().lower(), f) for f in re.split(rb"\r\n(?![ \t])", head)]
relaxed = lambda f: re.sub(rb"[ \t]+", b" ", f.split(b":", 1)[1].replace(b"\r\n", b"")).strip()
sig = relaxed(fields[0][1]); tag = {k.strip(): v for k, v in (t.split(b"=", 1) for t in sig.split(b";") if b"=" in t)}
lines = [re.sub(rb"[ \t]+", b" ", l).rstrip(b" ") for l in body.split(b"\r\n")]
while lines and not lines[-1]: lines.pop()
assert base64.b64decode(tag[b"bh"]) == hashlib.sha256(b"\r\n".join(lines) + b"\r\n").digest(), "body"
rest = fields[1:]; text = b""
for name in tag[b"h"].split(b":"):
    at = next((i for i in range(len(rest) - 1, -1, -1) if rest[i][0] == name.strip().lower()), None)
    if at is not None: n, f = rest.pop(at); text += n + b":" + relaxed(f) + b"\r\n"
text += b"dkim-signature:" + re.sub(rb"(\bb=)[^;]*", rb"\1", sig)
open(dir + "/key.pem", "w").write("-----BEGIN PUBLIC KEY-----\n" + "\n".join(re.findall(".{1,64}", key)) + "\n-----END PUBLIC KEY-----\n")
open(dir + "/sig", "wb").write(base64.b64decode(tag[b"b"])); open(dir + "/text", "wb").write(text)
subprocess.run(["openssl", "dgst", "-sha256", "-verify", dir + "/key.pem", "-signature", dir + "/sig", dir + "/text"], check=True, stdout=subprocess.DEVNULL)
P
good "stop signing" one EmailAuth/disable_dkim domain=mailone.example
good "send once more" send -a info@mailone.example -f info@mailone.example -s unsigned far@out.example
soon "it arrives" "Subject: unsigned" world
is "without a signature" "$(world | awk '/^MAIL FROM/ {signed=0} /^DKIM-Signature/ {signed=1} /^Subject: unsigned/ {print signed}')" 0
good "sign again" one EmailAuth/enable_dkim domain=mailone.example
good "hold a mailbox's mail" one Email/hold_outgoing email=held@mailone.example
good "it can send" send -a held@mailone.example -f held@mailone.example -s waiting far@out.example
is "the message waits" "$(one Email/get_held_message_count email=held@mailone.example)" 1
has "the administrator sees it" "$(whm fetch_mail_queue)" '"recipients": ["far@out.example"], "sender": "held@mailone.example"'
good "let it go" one Email/release_outgoing email=held@mailone.example
! systemd || { is "the queue runs every five minutes" "$(tr '\0' ' ' </proc/"$(systemctl show -P MainPID exim4)"/cmdline | grep -c -- -q5m)" 1; exim4 -q; }
soon "it arrives" "Subject: waiting" world
good "hold again" one Email/hold_outgoing email=held@mailone.example
good "send" send -a held@mailone.example -f held@mailone.example -s never far@out.example
is "delete it" "$(one Email/delete_held_messages email=held@mailone.example)" 1
good "stop an account's mail" whm suspend_outgoing_email user=mailone
has "it cannot send" "$(send -a info@mailone.example -f info@mailone.example far@out.example || true)" "cannot send mail"
good "but inside the server" send -a info@mailone.example -f info@mailone.example -s inside ann@mailtwo.example
good "allow it" whm unsuspend_outgoing_email user=mailone
good "the settings for mail programs" one Email/dispatch_client_settings account=info@mailone.example to=phone@out.example
# With systemd the queue runs every five minutes.
! systemd || exim4 -q
soon "are sent" "Mail settings for info@mailone.example" world
good "mail is for another server" one Email/set_always_accept domain=mailone.example mxcheck=remote
send -a ann@mailtwo.example -f ann@mailtwo.example -s elsewhere info@mailone.example >/dev/null || true
soon "it goes there" "RCPT TO:<info@mailone.example>" world
good "and back" one Email/set_always_accept domain=mailone.example mxcheck=auto

# ---- more domains ----
good "a package with more domains" whm addpkg name=mailtest maxpark=1 maxsub=1
good "for the other account" whm changepackage user=mailtwo pkg=mailtest
good "add a domain" two Park/park domain=mailmore.example
good "with a mailbox" two Email/add_pop email=joe@mailmore.example password=box-secret-1
bad "which others cannot have" one Email/add_pop email=eve@mailmore.example password=box-secret-1
seen
good "write to it" send -s more joe@mailmore.example
soon "it arrives" more inbox joe@mailmore.example box-secret-1
good "write from it" send -a joe@mailmore.example -f joe@mailmore.example -s frommore far@out.example
soon "with its own signature" "d=mailmore.example; s=default" world
good "remove the domain" two Park/unpark domain=mailmore.example
seen
bad "nobody signs in" inbox joe@mailmore.example box-secret-1
has "and its mail is refused" "$(send joe@mailmore.example || true)" "does not relay"
is "the messages are still there" "$(find /home/mailtwo/mail/mailmore.example/joe/ -type f -path '*S=*' | wc -l)" 1

# ---- one account attacks the other ----
login="-a info@mailone.example"
# shellcheck disable=SC2086
spoof() { local n=$1; shift; bad "$n" send $login "$@" victim@out.example; }
spoof "another account's sender" -f ann@mailtwo.example -F info@mailone.example
for from in ann@mailtwo.example "info@mailone.example, ann@mailtwo.example" '"info@mailone.example" <ann@MAILTWO.example>' "mailtwo@$host" \
    '=?utf-8?q?info=40mailone.example?= <ann@mailtwo.example>' 'g: info@mailone.example, ann@mailtwo.example;' "ann@mailtwo.example <x"; do
    spoof "From: $from" -f info@mailone.example -F "$from"
done
spoof "a second From" -f info@mailone.example -H "From: ann@mailtwo.example"
spoof "From with a space" -f info@mailone.example -H "From : ann@mailtwo.example"
spoof "Sender" -f info@mailone.example -H "Sender: ann@mailtwo.example"
local_mail() { local u=$1; shift; printf "$1" | as "$u" /usr/sbin/sendmail "${@:2}"; }
bad "From in a program's mail" local_mail mailone 'From: ann@mailtwo.example\nSubject: spoofed1\n\nx\n' victim@out.example
local_mail mailone 'Subject: spoofed2\n\nx\n' -f ann@mailtwo.example victim@out.example || true
settle
# What the victim got: who it was from, by the envelope and by the header.
got() { world | awk '/^MAIL FROM/ {from=$0; to=0; head=1} /^RCPT TO:<victim@/ {to=1} /^\r?$/ {head=0} to && head && /^(From|Sender):/ {print from, $0}'; }
hasnt "none of it reached the victim as somebody else" "$(got)" "mailtwo"
hasnt "nor at all, where the header was wrong" "$(world)" "Subject: spoofed1"
good "a program's own mail" local_mail mailone 'Subject: fromscript\n\nx\n' victim@out.example
soon "goes out" "Subject: fromscript" world
local_mail mailone 'Subject: odd\n\nx\n' '../ann@mailtwo.example' '"|/bin/id"@mailtwo.example' '"/tmp/x"@mailone.example' >/dev/null 2>&1 || true
settle
is "odd names do not stay in the queue" "$(queued)" ""

two_file=$(find /home/mailtwo/mail/ -type f -path '*/new/*' | head -1)
for f in /etc/panelkeel-mail/accounts /etc/panelkeel-mail/logins /etc/panelkeel-mail/users /etc/panelkeel-mail/tls.key /etc/panelkeel-mail/dkim/mailtwo.example /etc/valiases/mailtwo.example /etc/userdomains "$two_file" "$dir/state/state.json"; do
    bad "read ${f##*/}" as mailone cat "$f"
done
bad "list the other accounts" as mailone ls /etc/panelkeel-mail/filters
bad "read the queue" as mailone exim4 -bp
bad "ask Exim for forwarders" as mailone exim4 -bt nobody@mailtwo.example
bad "ask Exim for its files" as mailone exim4 -be '${readfile{/etc/panelkeel-mail/accounts}}'
bad "Exim with settings of one's own" sh -c "echo 'log_file_path = /tmp/x' > $dir/own.conf; chmod 644 $dir/own.conf; $(declare -f as); as mailone exim4 -C $dir/own.conf -bP log_file_path | grep /tmp/x"
bad "ask Dovecot for users" as mailone doveadm user '*'
for f in add_pop:email=x@mailtwo.example:password=box-secret-1 delete_pop:email=ann@mailtwo.example passwd_pop:email=ann@mailtwo.example:password=box-secret-3 \
    add_forwarder:domain=mailtwo.example:email=x:fwdopt=blackhole suspend_login:email=ann@mailtwo.example set_default_address:domain=mailtwo.example:fwdopt=blackhole \
    add_domain_forwarder:domain=mailtwo.example:destdomain=mailone.example; do
    IFS=: read -ra parts <<<"$f"; bad "${parts[0]} for the other account" one "Email/${parts[0]}" "${parts[@]:1}"
done
bad "read the other's folders" one Mailboxes/get_mailbox_status_list account=ann@mailtwo.example
bad "a pipe outside the home directory" one Email/add_forwarder domain=mailone.example email=x fwdopt=pipe pipefwd=/bin/sh
bad "a filter that writes elsewhere" one Email/store_filter filtername=x 'part1=$header_to:' match1=is val1=x action1=save dest1=/home/mailtwo/mail/x
bad "a line break in a subject" one Email/add_auto_responder domain=mailone.example email=x from=x subject="$(printf 'a\nBcc: x@out.example')" body=x is_html=0 interval=1 start=0 stop=0
bad "a setting that loads code" one SpamAssassin/update_user_preference preference=loadplugin value="X /home/mailone/x.pm"

# Links from one's own mail directory into the other's: every program works there as the account.
as mailone ln -s /home/mailtwo/mail/mailtwo.example/ann /home/mailone/mail/mailone.example/info/.Stolen
bad "read through a link" inbox info@mailone.example box-secret-1 INBOX.Stolen
one Mailboxes/expunge_mailbox_messages account=info@mailone.example mailbox=INBOX.Stolen query=all >/dev/null 2>&1 || true
hasnt "sizes through a link" "$(one Email/get_disk_usage user=info domain=mailone.example)" null
good "a mailbox to delete" one Email/add_pop email=trap password=box-secret-1
as mailone sh -c 'rm -rf ~/mail/mailone.example/trap; ln -s /home/mailtwo/mail ~/mail/mailone.example/trap'
one Email/delete_pop email=trap@mailone.example >/dev/null 2>&1 || true
has "the other's mail is still there" "$(inbox ann@mailtwo.example box-secret-1)" own
as mailone sh -c 'mv ~/mail/mailone.example/shut ~/away; mkdir ~/mail/mailone.example/shut; ln -s /etc ~/mail/mailone.example/shut/new'
send -s intoetc shut@mailone.example >/dev/null 2>&1 || true
settle
is "mail through a link does not reach the system" "$(find /etc -maxdepth 1 -newer "$dir/away" -name '*,S=*' 2>/dev/null || true)" ""
for id in $(queued); do exim4 -Mrm "$id" >/dev/null; done

for _ in 1 2; do send -a ann@mailtwo.example:wrong-secret -f x x@out.example >/dev/null 2>&1 || true; done
good "wrong passwords from this server lock nobody out" send -a ann@mailtwo.example -f ann@mailtwo.example -s stillin far@out.example

# ---- another mail server for a domain ----
chosen=198.51.100.60; ip addr add $chosen/32 dev lo; : > "$dir/chosen.txt"
python3 -I "$dir/outside.py" 25 "$dir/chosen.txt" $chosen 2>"$dir/chosen.log" 9>&- & started+=($!)
chosen() { cat "$dir/chosen.txt"; }
echo "mx.chosen.example A $chosen" > "$dns"; echo "inside.chosen.example A 127.0.0.1" >> "$dns"
is "nothing was set before" "$(one Email/set_manual_mx_redirects domain=mailone.example mx_host=mx.chosen.example)" '{"mailone.example": null}'
good "a stranger writes to the domain" send -s chosen-1 info@mailone.example
soon "the message goes to the chosen server" chosen-1 chosen
soon "with the address as it was" "RCPT TO:<info@mailone.example>" chosen
good "somebody else here writes too" send -a mailtwo:$pass -f mailtwo@"$host" -s chosen-2 nobody@mailone.example
soon "and that goes there as well" chosen-2 chosen
bad "another account cannot redirect the domain" two Email/set_manual_mx_redirects domain=mailone.example mx_host=mx.chosen.example
bad "nor end it" two Email/unset_manual_mx_redirects domain=mailone.example
for to in 127.0.0.1 10.0.0.1 ::1 169.254.169.254 "127.0.0.1 byname" "x; 127.0.0.1" '${run{/bin/id}}' "a:25"; do
    bad "not to $to" one Email/set_manual_mx_redirects domain=mailone.example "mx_host=$to"
done
good "a name can lead inside" one Email/set_manual_mx_redirects domain=mailone.example mx_host=inside.chosen.example
has "a stranger is asked to try again later" "$(send -s chosen-inside info@mailone.example || true)" "try later"
good "somebody else here writes" send -a mailtwo:$pass -f mailtwo@"$host" -s chosen-inside info@mailone.example
soon "the message waits" info@mailone.example exim4 -bpr
hasnt "and reaches nothing inside" "$(world)" chosen-inside
for id in $(queued); do exim4 -Mrm "$id" >/dev/null; done
is "the administrator decides instead, also for a domain that is not here" "$(whm set_manual_mx_redirects domain=mailone.example mx_host=$chosen domain-1=far.example mx_host-1=$chosen)" \
    '{"payload": {"far.example": null, "mailone.example": "inside.chosen.example"}}'
bad "which the owner cannot change" one Email/unset_manual_mx_redirects domain=mailone.example
good "mail for the domain elsewhere" send -a mailtwo:$pass -f mailtwo@"$host" -s chosen-3 ann@far.example
soon "goes to the chosen server" chosen-3 chosen
bad "a stranger cannot use that to send" send -s chosen-4 ann@far.example
printf '# broken by hand\n' > /etc/userdomains; good "write the files again" whm updateuserdomains
has "and they are right" "$(cat /etc/userdomains)" "mailone.example: mailone"
good "end both" whm unset_manual_mx_redirects domain=mailone.example domain-1=far.example
is "nothing is left" "$(cat /etc/manualmx /etc/panelkeel-mail/redirects)" ""
good "a stranger writes again" send -s back-home info@mailone.example
soon "and the message stays here" back-home inbox info@mailone.example box-secret-1
: > "$dns"

# ---- somebody else's domain ----
# 240.0.0.1 is an address that nothing can connect to, so mail for it stays in the queue.
cat > "$dns" <<'D'
claimed.example MX 5 mx.claimed.example
mx.claimed.example A 240.0.0.1
addressed.example A 240.0.0.1
here.example MX 0 mx.here.example
here.example MX 10 mx.claimed.example
mx.here.example A 198.51.100.7
backup.example MX 0 mx.claimed.example
backup.example MX 10 mx.here.example
broken.example FAIL
D
good "allow more domains" whm modifyacct user=mailtwo MAXPARK=unlimited
for d in claimed addressed here backup broken unknown; do good "add $d.example without asking anybody" whm create_parked_domain_for_user username=mailtwo domain=$d.example web_vhost_domain=mailtwo.example; done
good "and choose that its mail stays here" two Email/set_always_accept domain=claimed.example mxcheck=local
mine() { send -a info@mailone.example -f info@mailone.example "$@"; }
for d in claimed addressed backup broken; do
    good "another customer writes to $d.example" mine -s private-$d boss@$d.example
    soon "and the message waits for the real server" boss@$d.example exim4 -bpr
done
for d in here unknown; do
    good "another customer writes to $d.example" mine -s wanted-$d boss@$d.example
    soon "which is delivered here" wanted-$d inbox mailtwo $pass
done
good "a program of another customer writes too" as mailone sh -c 'printf "To: script@claimed.example\nSubject: private-script\n\nx\n" | exim4 -t'
soon "and that waits as well" script@claimed.example exim4 -bpr
good "a forwarder of another customer leads there" one Email/add_forwarder domain=mailone.example email=ahead fwdopt=fwd fwdemail=ahead@claimed.example
good "a stranger writes to it" send -s private-ahead ahead@mailone.example
# The queue names the first address.
soon "and that waits as well" ahead@mailone.example exim4 -bpr
good "a stranger writes to the claimed domain" send -s stranger-claimed boss@claimed.example
soon "it is not passed on, or anybody could send through this server" stranger-claimed inbox mailtwo $pass
hasnt "nothing private reached the customer who added the domains" "$(inbox mailtwo $pass)" private
good "an account that may not send" whm suspend_outgoing_email user=mailtwo
has "cannot send to a server elsewhere by adding its domain" "$(send -a mailtwo:$pass -f mailtwo@"$host" x@claimed.example || true)" "cannot send"
bad "nor with a program" as mailtwo sh -c 'printf "To: x@claimed.example\n\nx\n" | exim4 -t'
good "but still to people here" send -a mailtwo:$pass -f mailtwo@"$host" ann@mailtwo.example
good "allow it again" whm unsuspend_outgoing_email user=mailtwo
# A message that is being delivered just then cannot be removed.
for id in $(queued); do exim4 -Mrm "$id" >/dev/null || { sleep 2; exim4 -Mrm "$id" >/dev/null || true; }; done
: > "$dns"

# ---- a change that fails, a suspension and the end ----
before=$(md5sum /etc/panelkeel-mail/* /etc/valiases/* 2>/dev/null || true)
mv /etc/vdomainaliases "$dir/moved"; : > /etc/vdomainaliases
bad "a change that cannot be written" one Email/add_domain_forwarder domain=mailone.example destdomain=out.example
rm /etc/vdomainaliases; mv "$dir/moved" /etc/vdomainaliases
is "is undone" "$(md5sum /etc/panelkeel-mail/* /etc/valiases/* 2>/dev/null || true)" "$before"
is "and not recorded" "$(one Email/list_domain_forwarders)" "[]"
rm -f /home/mailone/piped
good "suspend the account" whm suspendacct user=mailone
bad "nobody signs in" inbox info@mailone.example box-secret-1
bad "nor to the main mailbox" inbox mailone main-secret-1
bad "nor to send" send -a info@mailone.example -f info@mailone.example x@out.example
good "mail still arrives" send -s whileaway info@mailone.example run@mailone.example
settle
is "but its programs do not run" "$(ls /home/mailone/piped 2>&1 | grep -c 'No such')" 1
good "unsuspend" whm unsuspendacct user=mailone
seen
soon "nothing was lost" whileaway inbox info@mailone.example box-secret-1
good "a new password for the account" whm passwd user=mailone password=main-secret-3
seen
good "opens its main mailbox" inbox mailone main-secret-3
bad "and the old one does not" inbox mailone main-secret-1
# A shared process of Dovecot must not keep the account's user, or it cannot be removed.
good "the last mail from a stranger is for this account" send -s lastone info@mailone.example
soon "it arrives" lastone inbox info@mailone.example box-secret-1
good "delete a mailbox" one Email/delete_pop email=info@mailone.example
is "its messages are gone" "$(ls -d /home/mailone/mail/mailone.example/info 2>/dev/null || true)" ""
good "remove the account" whm removeacct username=mailone
has "its domain is not taken" "$(send info@mailone.example || true)" "does not relay"
is "nothing of it is left" "$(grep -rl mailone /etc/panelkeel-mail /etc/valiases /etc/vfilters /etc/vdomainaliases /etc/userdomains /etc/localdomains 2>/dev/null; ls /var/spool/panelkeel-mail)" "mailtwo"
good "the other one still works" inbox ann@mailtwo.example box-secret-1

# ---- away and back again ----
kept=$(inbox ann@mailtwo.example box-secret-1); forwards=$(two Email/list_forwarders domain=mailtwo.example)
"$bin/pkgacct" mailtwo /root >"$dir/pack.out" 2>&1 && ok "an archive of the account" || no "an archive of the account" "$(cat "$dir/pack.out")"
good "remove it" whm removeacct username=mailtwo
seen
bad "its mailbox is gone" inbox ann@mailtwo.example box-secret-1
good "restore it" "$bin/restorepkg" /root/cpmove-mailtwo.tar.gz; rm -f /root/cpmove-mailtwo.tar.gz
seen
is "the mailbox has its password and its mail" "$(inbox ann@mailtwo.example box-secret-1)" "$kept"
is "and the forwarders are back" "$(two Email/list_forwarders domain=mailtwo.example)" "$forwards"
good "new mail arrives" send -s afterwards ann@mailtwo.example
soon "in the restored mailbox" afterwards inbox ann@mailtwo.example box-secret-1
is "no secret in the broker's log" "$(grep -cE 'secret-[0-9]|PRIVATE KEY|\$6\$' "$dir/broker.log" || true)" 0
is "Exim had no serious trouble" "$(cat /var/log/exim4/paniclog)" ""
[ $failed = 0 ] && echo "all mail tests passed" || exit 1
