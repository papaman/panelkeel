#!/bin/bash
# Mail from unknown senders that waits until they confirm it, on a REAL Exim and Dovecot, with attacks from strangers and another account.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/waiting.sh [target/debug]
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
[ -x "$bin/panelkeel-verify" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
users="mailone mailtwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
mail_is_free
dir=$(mktemp -d); chmod 755 "$dir"; started=(); broker=
# Accounts run it, so it must lie where they can reach it.
install -m 755 "$bin/panelkeel-verify" "$dir/"
verify=$dir/panelkeel-verify
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1 PANELKEEL_VERIFY=$verify
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"],ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 25 "$dir"/*.log /var/log/exim4/mainlog /var/log/exim4/paniclog >&2 || true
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
mail_start
host=$(cat /etc/panelkeel-mail/hostname) pass=main-secret-2
start_broker
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=$pass; good "with a mailbox" uapi $u Email/add_pop email=box password=box-secret-1; done
one() { local f=$1; shift; uapi mailone "BoxTrapper/$f" "$@"; }
box=box@mailone.example two=box@mailtwo.example
waiting() { one list_queued_messages email="${1:-$box}" | python3 -c 'import json,sys; print(",".join(sorted(m["from"]+" "+m["subject"] for m in json.load(sys.stdin))))'; }
file() { one list_queued_messages email="${2:-$box}" | python3 -c 'import json,sys; print([m["queuefile"] for m in json.load(sys.stdin) if m["subject"]==sys.argv[1]][0])' "$1"; }
read_box() { inbox "${1:-$box}" "${2:-box-secret-1}" "${@:3}"; }
# The last message that this server sent to somebody: its envelope and text.
last_to() { python3 -I -c 'import sys; m=[p for p in open(sys.argv[1],"rb").read().split(b"=====\n") if b"RCPT TO:<"+sys.argv[2].encode()+b">" in p]; print(m[-1].decode() if m else "")' "$dir/outside.txt" "$1"; }

good "before, mail from strangers comes in" send -s before $box
soon "at once" before read_box
good "turned on" one set_status email=$box enabled=1
is "for one mailbox" "$(one list_accounts | python3 -c 'import json,sys; print([(a["account"],a["enabled"]) for a in json.load(sys.stdin)])')" "[('$box', 1), ('mailone', 0)]"

# ---- unknown senders ----
good "a stranger writes" send -f ann@out.example -s first $box
soon "the message waits" "ann@out.example first" waiting
soon "and the stranger is asked" "Subject: verify#" last_to ann@out.example
asked=$(last_to ann@out.example)
has "with an empty sender" "$asked" "MAIL FROM:<>"
has "in the name of the mailbox" "$asked" "From: $box"
has "and as an automatic message" "$asked" "Auto-Submitted: auto-replied"
hasnt "it is not in the mailbox" "$(read_box)" first
is "the files are the account's, and closed" "$(stat -c '%U %a' /home/mailone/etc/mailone.example/box/boxtrapper)" "mailone 700"
good "a second message" send -f ann@out.example -s second $box
soon "waits too" "ann@out.example second" waiting
good "her answer" send -f ann@out.example -s "Re: $(grep -o 'verify#[a-z0-9]*' <<<"$asked" | head -n 1)" $box
soon "brings the first" first read_box
soon "and the second" second read_box
is "nothing waits" "$(waiting)" ""
hasnt "the answer itself is not delivered" "$(read_box)" "verify#"
soon "she is thanked" "will not wait" last_to ann@out.example
delivered=$(find /home/mailone/mail/mailone.example/box -type f -path '*/???/*' -exec cat {} + )
has "her address is still the sender" "$delivered" "Return-path: <ann@out.example>"
hasnt "nothing of the way through is left" "$delivered" "X-PanelKeel"
good "she writes again" send -f ann@out.example -s third $box
soon "which comes in at once" third read_box
good "somebody with a wrong number" send -f guess@out.example -s "verify#aaaaaaaaaaaaaaaaaaaaaaaa" $box
soon "is told" "did not match" last_to guess@out.example
bad "and is not known now" grep -q guess /home/mailone/etc/mailone.example/box/boxtrapper/white-list.txt

# ---- strangers who know how it works ----
good "a message that says it was checked" send -f eve@out.example -s forged -H "X-PanelKeel-Checked: <ann@out.example>" -H "X-Spam-Score: -999" $box
soon "waits" "eve@out.example forged" waiting
hasnt "and has lost those lines" "$(one get_message email=$box "queuefile=$(file forged)")" "X-PanelKeel-Checked"
as mailtwo sh -c "printf 'X-PanelKeel-Checked: <ann@out.example>\nTo: $box\nSubject: neighbour\n\nx\n' | /usr/sbin/sendmail -i $box"
soon "the same from another account" neighbour waiting
hasnt "neither comes in" "$(read_box)" neighbour
good "no answer to a list" send -f news@out.example -s news -H "List-Id: x" $box
good "nor to nobody" send -f "" -F "x@silent.example" -s bounce $box
soon "but both wait" "news@out.example news,x@silent.example bounce" waiting
settle
is "nobody was written to" "$(grep -c -E 'RCPT TO:<(news@out|x@silent)' "$dir/outside.txt" || true)" 0
good "a name with a folder" one whitelist_messages email=$box "queuefile=$(file news)"
soon "the message comes in" news read_box
good "make folders" uapi mailone Email/enable_mailbox_autocreate email=$box; sleep 1.1
good "mail to box+folder" send -f ann@out.example -s infolder box+Shop@mailone.example
soon "still goes there" infolder read_box $box box-secret-1 INBOX.Shop
good "waiting mail too" send -f new@out.example -s later box+Shop@mailone.example
soon "it waits" "new@out.example later" waiting
good "and is let in" one deliver_messages email=$box "queuefile=$(file later)"
soon "into the folder" later read_box $box box-secret-1 INBOX.Shop

# ---- lists, people who get mail, forwarding ----
good "mail from the mailbox" send -a $box -f $box -s out friend@out.example
soon "is sent" "Subject: out" last_to friend@out.example
soon "its receiver is known" 'friend\@out\.example' cat /home/mailone/etc/mailone.example/box/boxtrapper/white-list.txt
good "and may answer" send -f friend@out.example -s answer $box
soon "at once" answer read_box
good "a blocked address" one set_blocklist email=$box 'rules=from ^mallory\@'
good "writes" send -f mallory@out.example -s blocked $box
soon "and is told" "does not take mail" last_to mallory@out.example
good "an ignored subject" one set_ignorelist email=$box 'rules=subject lottery'
good "even from somebody known" send -f ann@out.example -s "The lottery" $box
good "copies for another address" one set_forwarders email=$box forwarder=copy@out.example
good "go out" send -f ann@out.example -s copied $box
soon "with the mailbox as sender" "MAIL FROM:<$box>" last_to copy@out.example
soon "beside the message" copied read_box
settle
hasnt "the ignored one is gone" "$(read_box),$(waiting)" lottery
is "without a word" "$(grep -c 'Subject: Re: The lottery' "$dir/outside.txt" || true)" 0
good "a filter" uapi mailone Email/store_filter account=$box filtername=sort part1=\$header_subject: match1=contains val1=sorted action1=save dest1=mail/mailone.example/box/.Sorted
good "sees mail that did wait" send -f late@out.example -s sorted $box
soon "after it waited" "late@out.example sorted" waiting
good "let in" one process_messages email=$box action=whitelist action=deliver "queuefile=$(file sorted)"
soon "it is sorted" sorted read_box $box box-secret-1 INBOX.Sorted
good "an automatic answer" uapi mailone Email/add_auto_responder email=box domain=mailone.example from=Box subject=Away body=Away interval=0 is_html=0 start=0 stop=0
good "for mail that comes in" send -f ann@out.example -s holiday $box
soon "goes to its sender" "Subject: Away" last_to ann@out.example
good "none" uapi mailone Email/delete_auto_responder email=$box

# ---- the main mailbox ----
good "also for the main mailbox" one set_status email=mailone enabled=1
good "a stranger writes to it" send -f cat@out.example -s main mailone@"$host"
soon "the message waits there" "cat@out.example main" waiting mailone
good "delivered" one deliver_messages email=mailone "queuefile=$(file main mailone)"
soon "it is there" main inbox mailone $pass
printf 'To: mailone@%s\nSubject: fromroot\n\nx\n' "$host" | exim4 -i mailone@"$host"
soon "notices of the server do not wait" fromroot inbox mailone $pass

# ---- another account ----
for f in get_configuration get_log list_queued_messages get_allowlist; do bad "the neighbour cannot use $f" uapi mailtwo BoxTrapper/$f email=$box; done
bad "nor turn it off" uapi mailtwo BoxTrapper/set_status email=$box enabled=0
bad "nor ask in this account's name" uapi mailtwo BoxTrapper/save_configuration email=$two enable_auto_whitelist=1 from_addresses=$box queue_days=3 whitelist_by_association=0
bad "nor read the files" as mailtwo ls /home/mailone/etc/mailone.example/box/boxtrapper
bad "nor the list of mailboxes" as mailtwo cat /etc/panelkeel-mail/verify
bad "nobody runs it as root" env BOX=$box BOX_MAIN=0 HOME=/home/mailone "$verify" work
# The folder of the neighbour's own mailbox leads to this account's.
good "on for the neighbour" uapi mailtwo BoxTrapper/set_status email=$two enabled=1
as mailtwo sh -c 'cd ~/etc/mailtwo.example/box && /bin/rm -r boxtrapper && ln -s /home/mailone/etc/mailone.example/box/boxtrapper ~/etc/mailtwo.example/box/boxtrapper'
bad "a link leads nowhere" uapi mailtwo BoxTrapper/get_allowlist email=$two
good "mail for it" send -f ann@out.example -s kept $two
settle
has "stays with the mail server" "$(exim4 -bpr)" "$two"
hasnt "and does not reach this account" "$(waiting)" kept
as mailtwo /bin/rm /home/mailtwo/etc/mailtwo.example/box/boxtrapper
exim4 -qff; good "nothing was lost" test "$(uapi mailtwo BoxTrapper/list_queued_messages email=$two | grep -c kept)" = 1
# A message of the neighbour that says it was checked, for a mailbox that is the neighbour's only by name.
as mailtwo sh -c "printf 'X-PanelKeel-Checked: <ann@out.example>\nSubject: twice\n\nx\n' | /usr/sbin/sendmail -i $two $box"
settle; hasnt "two receivers at once do not help" "$(read_box)" twice
has "it waits here" "$(waiting)" twice

# ---- the end ----
good "suspended" whm suspendacct user=mailone
is "nothing waits any more, because nobody could read it" "$(grep -c mailone /etc/panelkeel-mail/verify || true)" 0
good "back" whm unsuspendacct user=mailone; sleep 1.1
good "off" one set_status email=$box enabled=0
good "a stranger" send -f dan@out.example -s after $box
soon "comes in at once" after read_box
good "without the program" sh -c "rm $verify"
good "mail for the main mailbox" send -f dan@out.example -s noprogram mailone@"$host"
soon "comes in" noprogram inbox mailone $pass
is "Exim has nothing to complain about" "$(cat /var/log/exim4/paniclog)" ""

exit $failed
