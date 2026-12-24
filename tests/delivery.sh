#!/bin/bash
# Sends mail through a REAL Exim and Dovecot on 127.0.0.1, reads the delivery reports, and tries to see or forge those of another account.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/delivery.sh [target/debug]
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
failed=0
users="repone reptwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
mail_is_free
dir=$(mktemp -d); chmod 755 "$dir"; started=(); broker=
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
# uapi ACCOUNT MODULE/FUNCTION key=value...: prints the data or the error.
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"],ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
one() { local f=$1; shift; uapi repone "$f" "$@"; }
two() { local f=$1; shift; uapi reptwo "$f" "$@"; }
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 25 "$dir"/*.log /var/log/exim4/mainlog /var/log/exim4/paniclog >&2 || true
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    for pid in "$broker" "${started[@]}"; do [ -z "$pid" ] || { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; done
    rm -f /run/panelkeel-mailroute.sock; mail_stop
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
mail_start; start_broker; start_mailroute
host=$(cat /etc/panelkeel-mail/hostname) pass=main-secret-1
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=$pass; done
for box in info small; do good "mailbox $box" one Email/add_pop email=$box password=box-secret-1; done
good "a mailbox of the other account" two Email/add_pop email=ann password=box-secret-1
good "a forwarder to it" one Email/add_forwarder domain=repone.example email=fw fwdopt=fwd fwdemail=ann@reptwo.example
good "one from there to somewhere else" two Email/add_forwarder domain=reptwo.example email=ann fwdopt=fwd fwdemail=hidden@far.example
good "an address that is refused" one Email/add_forwarder domain=repone.example email=gone fwdopt=fail failmsgs="Moved away"
good "one that is thrown away" one Email/add_forwarder domain=repone.example email=hole fwdopt=blackhole
for d in one two; do $d Email/set_default_address domain=rep$d.example fwdopt=fail failmsgs=unknown >/dev/null; done
sleep 1.1
send info@repone.example fw@repone.example >/dev/null
send ann@reptwo.example >/dev/null
send -a info@repone.example -f info@repone.example refused@far.example later@far.example fine@far.example hole@repone.example >/dev/null
send -a info@repone.example -f info@repone.example gone@repone.example >/dev/null || true
send -a ann@reptwo.example -f ann@reptwo.example secret-partner@far.example >/dev/null
printf 'To: program@far.example\nSubject: p\n\nhi\n' | as repone exim4 -t
soon "the last of them left" program@far.example world; sleep 0.5

# rows FILTER...: one line for each delivery the account sees: type sender recipient deliveredto user
lines() { python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get("records",[]) if isinstance(d,dict) else d; print("\n".join(sorted(" ".join(str(r[k]) or "-" for k in ("type","sender","recipient","deliveredto","user")) for r in d)))'; }
mine() { one PanelKeelMail/deliveries "$@" | lines; }
theirs() { two PanelKeelMail/deliveries "$@" | lines; }
all() { whm emailtrack_search "$@" | lines; }

# ---- what the sender sees ----
seen=$(mine)
has "delivered elsewhere" "$seen" "success info@repone.example fine@far.example fine@far.example repone"
has "refused by the other server" "$seen" "failure info@repone.example refused@far.example refused@far.example repone"
has "waiting" "$seen" "defer info@repone.example later@far.example later@far.example repone"
has "refused here" "$seen" "failure info@repone.example gone@repone.example"
has "from a program" "$seen" "program@far.example"
has "from outside" "$seen" "success stranger@out.example info@repone.example info@repone.example -"
has "the other server's reason" "$(one PanelKeelMail/deliveries recipient=refused@)" "nobody here"
has "only what failed" "$(mine failure=1 | cut -d' ' -f1 | sort -u | tr '\n' ,)" "failure,"
hasnt "and nothing else" "$(mine failure=1)" "success"
is "the newest one of a kind" "$(mine success=1 max_results_by_type=1 | wc -l)" 1
is "only for one recipient" "$(mine recipient=fine@far.example | wc -l)" 1
is "nothing from before the mail" "$(mine endtime=1000)" ""
has "the reports can be asked" "$(one Email/stats_db_status)" active

# ---- what others may see ----
hasnt "the other account's mail is not shown" "$seen" "secret-partner"
hasnt "nor where it forwards to" "$seen" "hidden@far.example"
hasnt "also not in the details" "$(one PanelKeelMail/deliveries)" "hidden"
has "the other account sees that" "$(theirs)" "hidden@far.example"
hasnt "but not the first one's mail" "$(theirs)" "fine@far.example"
hasnt "a wide question changes nothing" "$(two PanelKeelMail/deliveries user=repone deliverytype=all)" "fine@far.example"
has "the administrator sees both" "$(all)" "secret-partner@far.example"
has "of one account" "$(all user=reptwo)" "secret-partner@far.example"
hasnt "without the other" "$(all user=reptwo)" "fine@far.example"

# ---- lines that somebody writes into the log ----
now=$(date '+%Y-%m-%d %H:%M:%S')
forged="$now 1aaaaa-000000001AA-0000 <= boss@reptwo.example U=reptwo P=local S=1 for forged@far.example"
send -a info@repone.example -f info@repone.example -s "x"$'\n'"$forged" forger@far.example >/dev/null || true
python3 -I - "$smtp" "$forged" <<'P'
import socket, sys
def say(*lines):
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 10); f = s.makefile("rb"); f.readline()
    for line in lines: s.sendall(line + b"\r\n"); f.readline()
    s.close()
f = sys.argv[2].encode()
say(b"EHLO x) [1.2.3.4]\n" + f, b"QUIT")
say(b"EHLO x", b"MAIL FROM:<\"a\\\n" + f + b"\"@out.example>", b"QUIT")
say(b"EHLO x", b"MAIL FROM:<a@out.example>", b"RCPT TO:<\"x for forged\"@repone.example>", b"QUIT")
P
printf 'To: b@far.example\nSubject: p\nMessage-ID: <a b=c>\n R=forged T=remote_smtp\n\nhi\n' | as repone exim4 -t || true
sleep 0.6
hasnt "nobody writes reports for others" "$(all recipient=forged@far.example)" "boss@reptwo.example"
hasnt "nor does the other account see any" "$(theirs)" "forged"

# ---- the way of an address ----
trace() { one Email/trace_delivery recipient="$1"; }
has "to a mailbox" "$(trace info@repone.example)" '"mailbox"'
has "through a forwarder" "$(trace fw@repone.example)" "ann@reptwo.example"
hasnt "but not on from there" "$(trace fw@repone.example)" "hidden"
has "to nobody" "$(trace gone@repone.example)" '"bounce"'
has "with its text" "$(trace gone@repone.example)" "Moved away"
has "away" "$(trace hole@repone.example)" '"discard"'
has "to another server" "$(trace x@far.example)" '"remote_delivery"'
hasnt "not another account's way" "$(trace ann@reptwo.example || true)" "hidden"
has "the administrator sees the whole" "$(whm panelkeel_mail_route address=fw@repone.example)" "hidden@far.example"
for bad in '-bV' '-C/etc/passwd' 'a@b.example c@d.example' $'a@b.example\n-bp' '"|/bin/id"@repone.example' '/etc/passwd'; do
    has "no address: ${bad:0:20}" "$(trace "$bad" || true)" "not a complete email address"
done
has "text for Exim is an address like any other" "$(trace "\${run{/bin/id}}@repone.example" || true)" "bounce"
bad "an account cannot ask Exim's helper itself" as repone python3 -I -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect("/run/panelkeel-mailroute.sock")'
is "the helper is not root" "$(stat -c %U /run/panelkeel-mailroute.sock)" root
bad "nor read the log" as repone cat /var/log/exim4/mainlog

# ---- numbers ----
end=$(($(date +%s) + 60))
has "how much was sent" "$(whm emailtrack_stats)" '"SENDCOUNT"'
has "by whom" "$(whm emailtrack_user_stats)" '"USER": "reptwo"'
has "to how many addresses" "$(whm get_unique_recipient_count_per_sender_for_user user=repone start_time=1 end_time=$end)" '"sender": "info@repone.example"'
has "for each account" "$(whm get_unique_sender_recipient_count_per_user start_time=1 end_time=$end)" '"user": "repone"'
has "the whole server" "$(whm panelkeel_mail_summary)" '"transports"'

# ---- after a time ----
gzip -c /var/log/exim4/mainlog > /var/log/exim4/mainlog.2.gz; cp /var/log/exim4/mainlog "$dir/log"; : > /var/log/exim4/mainlog
has "a rotated and packed log counts" "$(mine)" "fine@far.example"
cp "$dir/log" /var/log/exim4/mainlog; chown Debian-exim:adm /var/log/exim4/mainlog; rm /var/log/exim4/mainlog.2.gz
ln -s /etc/shadow /var/log/exim4/mainlog.3
good "a link among the logs is left alone" one PanelKeelMail/deliveries; rm /var/log/exim4/mainlog.3
good "remove the account" whm removeacct username=repone
good "and make another with its name and domain" whm createacct username=repone domain=repone.example password=$pass
sleep 1
hasnt "which does not see the old one's mail" "$(mine)" "far.example"
is "no secret in the broker's log" "$(grep -cE 'secret-1' "$dir/broker.log" || true)" 0
is "Exim had no serious trouble" "$(cat /var/log/exim4/paniclog)" ""
[ $failed = 0 ] && echo "all tests of the delivery reports passed" || exit 1
