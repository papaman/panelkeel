#!/bin/bash
# Sends mail through a REAL Exim and Dovecot on 127.0.0.1 that keep copies of it, reads the archives, and attacks them from another account.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/archive.sh [target/debug]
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
users="arcone arctwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
mail_is_free
dir=$(mktemp -d); chmod 755 "$dir"; started=(); broker=
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
# uapi ACCOUNT MODULE/FUNCTION key=value...: prints the data or the error.
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"],ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
one() { local f=$1; shift; uapi arcone "$f" "$@"; }
two() { local f=$1; shift; uapi arctwo "$f" "$@"; }
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 25 "$dir"/*.log /var/log/exim4/mainlog /var/log/exim4/paniclog >&2 || true
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    whm killpkg pkgname=arctest >/dev/null 2>&1 || true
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
export PANELKEEL_ARCHIVE_SECONDS=1
mail_start; start_broker
pass=main-secret-1
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=$pass; done
for box in info other; do good "mailbox $box" one Email/add_pop email=$box password=box-secret-1; done
good "a mailbox of the other account" two Email/add_pop email=ann password=box-secret-1
good "a forwarder inside the domain" one Email/add_forwarder domain=arcone.example email=in fwdopt=fwd fwdemail=info@arcone.example
good "a filter that throws away" one Email/store_filter filtername=drop 'part1=$header_subject:' match1=contains val1=unwanted action1=save dest1=/dev/null
sleep 1.1
# kept ACCOUNT DOMAIN KIND: the subjects of what is kept, sorted, one for each copy.
kept() { find "/home/$1/mail/archive" -path "*/$2/$3.*" -type f \( -path '*/new/*' -o -path '*/cur/*' \) -exec grep -hm1 '^Subject: ' {} + 2>/dev/null | cut -d' ' -f2- | tr -d '\r' | sort | paste -sd,; }
arc() { python3 -c 'import json,sys; [print(r["domain"], *(r.get("archive_%s_retain_days" % k) for k in ("incoming","outgoing","mailman")), int(r["diskused"])>0) for r in json.load(sys.stdin)]'; }

# ---- what is kept ----
send -s before info@arcone.example >/dev/null
good "keep what comes in and goes out" one Email/set_archiving_configuration domains=arcone.example incoming=30 outgoing=0
is "only that was changed" "$(cat /etc/panelkeel-mail/archives)" "arcone.example: incoming=1 outgoing=1"
sleep 1.1
send -s two-here info@arcone.example other@arcone.example >/dev/null
send -s forwarded in@arcone.example >/dev/null
send -s unwanted info@arcone.example >/dev/null
send -s far -a info@arcone.example -f info@arcone.example a@far.example b@far.example c@elsewhere.example later@far.example >/dev/null
send -s inside -a info@arcone.example -f info@arcone.example other@arcone.example ann@arctwo.example >/dev/null
send -s stranger ann@arctwo.example >/dev/null
printf 'To: x@far.example\nSubject: program\n\nhi\n' | as arcone exim4 -t -f info@arcone.example
soon "everything has left" "Subject: program" world; sleep 0.6
is "one copy of each message that came in" "$(kept arcone arcone.example incoming)" "forwarded,inside,two-here,unwanted"
is "one of each that went out" "$(kept arcone arcone.example outgoing)" "far,inside,program"
exim4 -qff; sleep 0.5
is "a second try for a slow server makes no second copy" "$(kept arcone arcone.example outgoing)" "far,inside,program"
is "the other account keeps nothing" "$(ls -A /home/arctwo/mail | grep -c archive || true)" 0
soon "the message itself arrived too" two-here inbox info@arcone.example box-secret-1
kind=$(find /home/arcone/mail/archive -type f -path '*/new/*' | head -1)
is "copies are the account's alone" "$(stat -c %U:%a "$kind") $(stat -c %U:%a "${kind%/new/*}")" "arcone:600 arcone:700"
has "with the envelope" "$(grep -rhA1 '^Envelope-to' /home/arcone/mail/archive/arcone.example/incoming.*)" "other@arcone.example"
is "the panel shows days and size" "$(one Email/get_archiving_configuration | arc)" "arcone.example 30 0 None True"
is "that is not the main mailbox's" "$(one Email/get_main_account_disk_usage_bytes)" "$(one Email/get_main_account_disk_usage_bytes | tr -dc 0-9)"
send -s bounced -f '<>' info@arcone.example >/dev/null 2>&1 || true
queue_text=$(exim4 -bp)
hasnt "nothing of the archive waits" "$queue_text" "incoming"

# ---- reading ----
day=$(date -u +%Y-%m-%d)
folder=archive/arcone.example/incoming.$day
has "the account reads it with its mail program" "$(inbox arcone $pass "$folder")" "two-here"
has "a mailbox has no such folder" "$(inbox info@arcone.example box-secret-1 "$folder" || true)" "no such folder"
has "nor has the other account" "$(inbox arctwo $pass "$folder" || true)" "no such folder"
has "the file manager shows it" "$(one Email/browse_mailbox dir=archive/arcone.example)" "incoming.$day"
bad "the other account sets it" two Email/set_archiving_configuration domains=arcone.example incoming=1
bad "a domain with a path" one Email/set_archiving_configuration domains=../arctwo.example incoming=1
python3 -I - "$imaps" $pass <<'P' && ok "folders are listed only on request" || no "folders are listed only on request"
import imaplib, ssl, sys
i = imaplib.IMAP4_SSL("127.0.0.1", int(sys.argv[1]), ssl_context=ssl._create_unverified_context()); i.login("arcone", sys.argv[2])
found = lambda what: "incoming." in str(i.list('""', what))
sys.exit(found('"*"') or not found('"archive/*"'))
P

# ---- how long ----
old() { as arcone mkdir -p "/home/arcone/mail/archive/arcone.example/$1/cur"; as arcone touch "/home/arcone/mail/archive/arcone.example/$1/cur/x"; }
there() { ls /home/arcone/mail/archive/arcone.example | paste -sd' '; }
last=$(date -u -d '-30 days' +%Y-%m-%d) gone=$(date -u -d '-31 days' +%Y-%m-%d)
for name in incoming.$last incoming.$gone incoming.2001-01-01 outgoing.2001-01-01 mailman.2001-01-01 incoming.notes; do old "$name"; done
as arcone mkdir -p "/home/arcone/mail/archive/.control/arcone.example/incoming.$gone"
for _ in $(seq 50); do [[ "$(there)" == *"incoming.$gone"* ]] || break; sleep 0.1; done
is "old days go, what is kept forever and anything else stays" "$(there)" "$(printf '%s\n' incoming.$last incoming.$day incoming.notes mailman.2001-01-01 outgoing.2001-01-01 outgoing.$day | sort | paste -sd' ')"
hasnt "with the notes about them" "$(ls /home/arcone/mail/archive/.control/arcone.example)" "$gone"
good "no longer keep what comes in" one Email/set_archiving_configuration domains=arcone.example incoming=
sleep 1.1
send -s after info@arcone.example >/dev/null; soon "mail arrives" after inbox info@arcone.example box-secret-1
hasnt "and is not kept" "$(kept arcone arcone.example incoming)" after
has "the older copies stay" "$(kept arcone arcone.example incoming)" two-here

# ---- attacks ----
good "keep it again, for a day" one Email/set_archiving_configuration domains=arcone.example incoming=1
send -s victim ann@arctwo.example >/dev/null; soon "a message of the other account" victim inbox ann@arctwo.example box-secret-1
as arctwo sh -c 'mkdir -p ~/mail/precious/incoming.2001-01-01/cur; touch ~/mail/precious/incoming.2001-01-01/cur/x; chmod -R o+rwx ~/mail/precious'
as arcone sh -c 'mv ~/mail/archive ~/was1; mkdir ~/mail/archive; ln -s /home/arctwo/mail/precious ~/mail/archive/arcone.example'
sleep 2.5
is "cleaning through a link removes nothing" "$(ls -A /home/arctwo/mail/precious/incoming.2001-01-01/cur)" x
as arcone sh -c 'mv ~/mail/archive/arcone.example ~/was2; mkdir ~/mail/archive/arcone.example; ln -s /home/arctwo/mail/precious/incoming.2001-01-01 ~/mail/archive/arcone.example/incoming.2001-01-01'
sleep 2.5
is "nor does a link in place of a day" "$(ls -A /home/arctwo/mail/precious/incoming.2001-01-01/cur)" x
as arcone sh -c 'mv ~/mail/archive ~/was3; ln -s /etc ~/mail/archive'
send -s intoetc info@arcone.example >/dev/null; soon "a message arrives although its copy cannot be written" intoetc inbox info@arcone.example box-secret-1
is "and nothing is written elsewhere" "$(ls -d /etc/arcone.example 2>/dev/null || true)" ""
hasnt "nobody gets a message about it" "$(world; inbox info@arcone.example box-secret-1; inbox arcone $pass)" "failed"
as arcone sh -c 'mv ~/mail/archive ~/was4'
exim4 -qff; sleep 0.5
is "the copy is written once it can be" "$(kept arcone arcone.example incoming)" intoetc
as arcone sh -c 'mv ~/mail/archive ~/was5; ln -s /home/arctwo/mail ~/mail/archive'
hasnt "the archive's folders do not lead to the other account" "$(inbox arcone $pass archive/arctwo.example/ann || true)" victim
as arcone sh -c 'mv ~/mail/archive ~/was6'

# ---- permissions ----
as arcone sh -c 'chmod -R a+rwX ~/mail; echo mine > ~/plain; chmod 644 ~/plain; ln -s ~/plain ~/mail/.Link; ln -s /home/arctwo/mail ~/mail/.Other'
touch /home/arcone/mail/foreign; chmod 644 /home/arcone/mail/foreign
modes=$(stat -c %a /home/arctwo/mail/precious)
fixed=$(whm panelkeel_repair_mail_permissions user=arcone)
has "a file of somebody else is counted" "$fixed" '"foreign": 1'
is "all is for the account alone" "$(find /home/arcone/mail ! -type l ! -name foreign -perm /077)" ""
is "links lead nowhere" "$(stat -c %a /home/arcone/plain /home/arctwo/mail/precious | xargs)" "644 $modes"
is "the foreign file is as it was" "$(stat -c '%U %a' /home/arcone/mail/foreign)" "root 644"
has "a second time there is nothing to do" "$(whm panelkeel_repair_mail_permissions user=arcone)" '"changed": 0'
rm /home/arcone/mail/foreign

# ---- the setting, new domains and a copy of the account ----
good "for new domains" one Email/set_archiving_default_configuration outgoing=5
good "a package with more domains" whm addpkg name=arctest maxpark=1
good "for the account" whm changepackage user=arcone pkg=arctest
good "a domain" whm create_parked_domain_for_user username=arcone domain=arcmore.example web_vhost_domain=arcone.example
has "has it from the start" "$(cat /etc/panelkeel-mail/archives)" "arcmore.example: outgoing=1"
send -s packed info@arcone.example >/dev/null; soon "one more" packed inbox info@arcone.example box-secret-1
before=$(one Email/get_archiving_configuration | arc)
good "pack the account" "$bin/pkgacct" arcone /root
good "remove it" whm removeacct username=arcone
is "no longer kept" "$(cat /etc/panelkeel-mail/archives)" ""
good "restore it" "$bin/restorepkg" /root/cpmove-arcone.tar.gz; rm -f /root/cpmove-arcone.tar.gz
is "the settings are back" "$(one Email/get_archiving_configuration | arc)" "$before"
is "and the copies" "$(kept arcone arcone.example incoming)" packed
good "switch it off for the server" whm set_tweaksetting key=emailarchive value=0
is "nothing is kept" "$(cat /etc/panelkeel-mail/archives)" ""
has "and the account is told" "$(one Email/get_archiving_configuration || true)" "switched off"
is "Exim had no serious trouble" "$(cat /var/log/exim4/paniclog)" ""
[ $failed = 0 ] && echo "all tests of the mail archives passed" || exit 1
