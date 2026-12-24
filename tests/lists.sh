#!/bin/bash
# Runs a REAL Mailman with the real mail servers on 127.0.0.1, uses lists as members and strangers do, and attacks them from another account.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/lists.sh [target/debug]
# Nothing leaves the machine: mail for other servers goes to a small server of this script.
# Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
own_dns "$0" "$@"
# Only for this script. Lists need a server name with a domain.
hostname server.example
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/uapi" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
users="listone listtwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
mail_is_free; lists_are_free
dir=$(mktemp -d); chmod 755 "$dir"; started=(); broker=
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
# uapi ACCOUNT MODULE/FUNCTION key=value...: prints the data or the error.
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"],ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
one() { local f=$1; shift; uapi listone "$f" "$@"; }
two() { local f=$1; shift; uapi listtwo "$f" "$@"; }
# own ACCOUNT FUNCTION LIST key=value...
own() { local u=$1 f=$2 l=$3; shift 3; uapi "$u" "PanelKeelLists/$f" list="$l" "$@"; }
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 25 "$dir"/*.log /var/log/exim4/mainlog /var/log/exim4/paniclog /var/log/mailman3/*.log >&2 || true
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    for pid in "$broker" "${started[@]}"; do [ -z "$pid" ] || { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; done
    lists_stop; mail_stop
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
# shellcheck source=tests/mail-tools.sh
. tests/mail-tools.sh
# Mailman tells the time in seconds of its queues.
patient() { local n=$1 want=$2; shift 2; local out; for _ in $(seq 60); do out=$("$@" 2>&1 || true); [[ "$out" != *"$want"* ]] || { ok "$n"; return; }; sleep 0.5; done; no "$n" "got [${out: -300}], wanted [$want] in it"; }
# The last message for the outside with this text: its envelope and content.
letter() { python3 -I -c 'import sys; print(next((m for m in reversed(open(sys.argv[1]).read().split("=====\n")) if sys.argv[2] in m), "none"))' "$dir/outside.txt" "$1"; }
count() { grep -c "$1" "$dir/outside.txt" || true; }
pick() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
news=news@listone.example; theirs=club@listtwo.example

# ---- the servers ----
mail_start
host=$(cat /etc/panelkeel-mail/hostname) pass=main-secret-2
start_broker
good "an account" whm createacct username=listone domain=listone.example password=main-secret-1
good "and another" whm createacct username=listtwo domain=listtwo.example password=$pass
has "without the program there are no lists" "$(one Email/add_list list=news domain=listone.example password=list-secret-1 || true)" "not installed"
lists_start
good "a mailbox" two Email/add_pop email=ann@listtwo.example password=box-secret-1
good "signatures for one domain" one EmailAuth/enable_dkim domain=listone.example
good "and for the other" two EmailAuth/enable_dkim domain=listtwo.example

# ---- a list and its members ----
good "make a list" one Email/add_list list=news domain=listone.example password=list-secret-1
good "make one for the other account" two PanelKeelLists/create_list list=$theirs joins=both
has "it is listed as documented" "$(one Email/list_lists)" '"listid": "news_listone.example"'
is "one account sees only its own" "$(two Email/list_lists | pick '[l["list"] for l in d]')" "['$theirs']"
bad "the same name again" one Email/add_list list=news domain=listone.example password=list-secret-1
bad "a list on another account's domain" two Email/add_list list=news domain=listone.example password=list-secret-1
has "a mailbox at one of its addresses" "$(one Email/add_pop email=news-request@listone.example password=box-secret-1 || true)" "belongs to the mailing list"
is "add members" "$(own listone add_members $news address=ann@listtwo.example address-1=joe@out.example address-2=Zed+x@out.example how=silent)" '{"refused": []}'
has "not twice" "$(own listone add_members $news address=JOE@out.example how=silent)" "already"
is "they are there" "$(own listone list_members $news | pick 'd["total"], sorted(m["address"] for m in d["members"])')" "3 ['ann@listtwo.example', 'joe@out.example', 'zed+x@out.example']"
is "search" "$(own listone list_members $news search=zed+ | pick 'd["total"]')" 1
sleep 1
is "they got no message about it" "$(count "RCPT TO:<joe@out.example>")" 0
good "change how it works" own listone change_list $news title="Our news" subject_prefix="[News]" description="What is new" reply_to_list=1
is "and read it" "$(one PanelKeelLists/list_lists | pick '[(l["members"], l["settings"]["title"], l["settings"]["subject_prefix"], l["settings"]["reply_to_list"]) for l in d]')" "[(3, 'Our news', '[News]', 1)]"

# ---- posts ----
good "a member writes to the list" send -a ann@listtwo.example -f ann@listtwo.example -T $news -s hello-all $news
patient "a member elsewhere gets it" hello-all letter "[News] hello-all"
patient "a member here too" "[News] hello-all" inbox ann@listtwo.example box-secret-1
text=$(letter "[News] hello-all")
has "it comes from the list" "$text" "MAIL FROM:<news-bounces"
has "says from which" "$text" "<news.listone.example>"
has "and how to leave it" "$text" "news-leave@listone.example"
has "it is signed for the list's domain" "$text" "d=listone.example"
hasnt "not for the author's" "$text" "d=listtwo.example"
hasnt "and tells nothing of the sign-in" "$text" "panelkeel-lists"
good "a member elsewhere writes" send -f joe@out.example -T $news -s from-joe $news
patient "which arrives here" from-joe inbox ann@listtwo.example box-secret-1

echo "_dmarc.strict.example TXT v=DMARC1;p=reject" >> "$dns"
good "add a member whose domain forbids others to send its mail" own listone add_members $news address=boss@strict.example how=silent
good "it writes" send -f boss@strict.example -T $news -s from-boss $news
patient "and it arrives" from-boss letter "[News] from-boss"
from=$(letter "[News] from-boss" | grep -A1 "^From:")
has "in the name of the list, so that no server refuses it" "$from" "<$news>"
hasnt "without that address" "$from" "<boss@"

good "a stranger writes to the list" send -T $news -s held-one -b "please let me in" $news
patient "the post waits" held-one own listone list_waiting $news
good "a second one" send -T $news -s held-two $news
patient "waits as well" held-two own listone list_waiting $news
is "nobody got them, nor did the possibly false sender get an answer" "$(count "held-")" 0
waiting=$(own listone list_waiting $news)
has "its text can be read" "$waiting" "please let me in"
post() { own listone list_waiting $news | pick "[p['id'] for p in d['posts'] if p['subject'] == '$1'][0]"; }
first=$(post held-one) second=$(post held-two)
bad "another account cannot see it" own listtwo list_waiting $news
bad "nor decide" own listtwo decide_post $news id="$first" decision=accept
bad "not even through its own list" own listtwo decide_post $theirs id="$first" decision=accept
good "accept it" own listone decide_post $news id="$first" decision=accept
patient "it goes out" held-one letter "[News] held-one"
good "discard the other" own listone decide_post $news id="$second" decision=discard
bad "only once" own listone decide_post $news id="$second" decision=accept
good "a post with the list's password" send -T $news -H "Approved: list-secret-1" -s with-password $news
patient "needs no permission" with-password letter "[News] with-password"
hasnt "and does not tell it" "$(letter "[News] with-password")" list-secret
good "one with a wrong password" send -T $news -H "Approved: list-secret-2" -s wrong-password $news
patient "waits" wrong-password own listone list_waiting $news

# ---- joining and leaving by mail ----
good "somebody asks to join" send -f zoe@out.example -T news-join@listone.example news-join@listone.example
patient "and is asked to confirm" "news-confirm+" world
token=$(grep -oE "news-confirm\+[A-Za-z0-9]+" "$dir/outside.txt" | tail -1)
is "but is no member yet" "$(own listone list_members $news search=zoe | pick 'd["total"]')" 0
good "confirms" send -f zoe@out.example -T "$token@listone.example" "$token@listone.example"
patient "and is a member" zoe@out.example own listone list_members $news
good "asks to leave" send -f zoe@out.example -T news-leave@listone.example news-leave@listone.example
is "ask to join a list that needs permission" "$(send -f yan@out.example -T club-join@listtwo.example club-join@listtwo.example)" sent
patient "which also asks first" "club-confirm+" world
token=$(grep -oE "club-confirm\+[A-Za-z0-9]+" "$dir/outside.txt" | tail -1)
good "confirm it" send -f yan@out.example -T "$token@listtwo.example" "$token@listtwo.example"
patient "and then waits for the owner" yan@out.example own listtwo list_waiting $theirs
is "not as a member" "$(own listtwo list_members $theirs | pick 'd["total"]')" 0
request=$(own listtwo list_waiting $theirs | pick 'd["applicants"][0]["token"]')
bad "another account cannot let somebody in through its own list" own listone decide_applicant $news token="$request" decision=accept
is "nothing happened" "$(own listtwo list_members $theirs | pick 'd["total"]')" 0
good "the owner can" own listtwo decide_applicant $theirs token="$request" decision=accept
patient "and there is a member" yan@out.example own listtwo list_members $theirs
good "invite somebody" own listone add_members $news address=ivy@out.example how=invite
patient "who gets a message" "RCPT TO:<ivy@out.example>" world
is "and is not a member yet" "$(own listone list_members $news search=ivy | pick 'd["total"]')" 0
good "write to the owner" send -T news-owner@listone.example -s for-the-owner news-owner@listone.example
patient "who is the account" for-the-owner inbox listone main-secret-1

# ---- members one by one ----
good "hold one member's posts" own listone set_member $news address=joe@out.example posts=hold
good "it writes" send -f joe@out.example -T $news -s joe-again $news
patient "and that waits" joe-again own listone list_waiting $news
good "remove a member" own listone remove_member $news address=joe@out.example
bad "only once" own listone remove_member $news address=joe@out.example
bad "a list keeps an owner" own listone remove_member $news role=owner address=listone@"$host"

# ---- attacks ----
for f in list_members change_list; do bad "another account cannot call $f" own listtwo $f $news; done
bad "nor add itself" own listtwo add_members $news address=ann@listtwo.example how=silent
bad "nor delete the list" two Email/delete_list list=$news
for way in rest lmtp; do
    has "accounts cannot open the program's $way socket" "$(as listtwo python3 -I -c "import socket; socket.socket(socket.AF_UNIX).connect('/run/panelkeel-lists/$way/sock')" 2>&1 || true)" "Permission denied"
done
is "the program listens nowhere else" "$(ls -l /proc/[0-9]*/exe >/dev/null 2>&1; for p in $(pgrep -u list); do for f in /proc/"$p"/fd/*; do readlink "$f"; done; done | grep -oE 'socket:\[[0-9]+' | cut -d[ -f2 | sort -u | grep -Fxf - <(awk '$4 == "0A" {print $10}' <(cat /proc/net/tcp*)) || true)" ""
for f in /etc/mailman3/mailman.cfg /etc/mailman3/panelkeel-key /etc/mailman3/panelkeel-smtp /etc/panelkeel-mail/lists-login /var/lib/mailman3/data/mailman.db; do
    bad "accounts cannot read $f" as listtwo cat $f
done
bad "guess the program's password" send -a panelkeel-lists:x -f $news -T $news x@out.example
bad "its password opens no mailbox" inbox panelkeel-lists "$(cat /etc/mailman3/panelkeel-smtp)"
has "another account cannot write as the list" "$(send -a ann@listtwo.example -f ann@listtwo.example -F "$news" -T $news -s as-the-list $news || true)" "another account"
has "nor with its bounce address" "$(send -a ann@listtwo.example -f news-bounces@listone.example $news || true)" refused
for word in "|touch /tmp/x" "/etc/passwd" ":fail:" '$(id)'; do bad "no member “$word”" own listone add_members $news address="$word" how=silent role=boss; done
is "nor as a list's member" "$(own listone add_members $news address='|id' how=silent | pick 'len(d["refused"])')" 1

# ---- handing over, and a copy of the lists ----
good "a mailbox" one Email/add_pop email=boss password=box-secret-1
good "hand the list to it" one Email/add_mailman_delegates list=$news delegates=boss@listone.example
has "a mailbox of another account cannot get it" "$(one Email/add_mailman_delegates list=$news delegates=ann@listtwo.example || true)" "has no domain"
bad "nor does the other account decide" two Email/add_mailman_delegates list=$news delegates=ann@listtwo.example
copy=$(one Email/export_lists | pick 'd["file"]')
is "the copy is a file of the account, and closed" "$(stat -c '%U %a' "/home/listone/${copy#/home/listone/}")" "listone 600"
has "with the members" "$(cat "/home/listone/${copy#/home/listone/}")" ann@listtwo.example
hasnt "and only its own lists" "$(cat "/home/listone/${copy#/home/listone/}")" "$theirs"

# ---- an account that may not send ----
good "the account may not send" whm suspend_outgoing_email user=listone
good "a member writes" send -a ann@listtwo.example -f ann@listtwo.example -T $news -s while-closed $news
patient "it stays on this server" while-closed inbox ann@listtwo.example box-secret-1
has "and goes nowhere else" "$(letter while-closed)" none
is "no member is lost by that" "$(own listone list_members $news search=zed | pick 'd["members"][0]["stopped"]')" 0
good "it may again" whm unsuspend_outgoing_email user=listone
good "a limit of one message per hour" whm modifyacct user=listone MAX_EMAIL_PER_HOUR=1
good "which does not count lists" send -a ann@listtwo.example -f ann@listtwo.example -T $news -s not-counted $news
patient "as long as the server's setting says so" not-counted letter "[News] not-counted"
good "the setting" whm set_tweaksetting module=Main key=email_send_limits_count_mailman value=1
good "then it does" send -a ann@listtwo.example -f ann@listtwo.example -T $news -s counted-now $news
patient "people here still get posts" counted-now inbox ann@listtwo.example box-secret-1
has "and others wait" "$(letter counted-now)" none
good "no limit again" whm modifyacct user=listone MAX_EMAIL_PER_HOUR=unlimited
good "and no counting" whm set_tweaksetting module=Main key=email_send_limits_count_mailman value=0
good "suspend the account" whm suspendacct user=listone
has "its list takes no mail" "$(send -T $news $news || true)" "does not accept mail"
good "and unsuspend it" whm unsuspendacct user=listone
good "then it does" send -a ann@listtwo.example -f ann@listtwo.example -T $news -s open-again $news
patient "as before" open-again letter "[News] open-again"

# ---- there and back in an archive ----
# Backups must lie where only root can change every folder on the way, so not in /tmp.
store=$(mktemp -d /srv/panelkeel-lists.XXXXXX)
good "a new member" own listone add_members $news address=hal@out.example how=silent
good "whose posts wait" own listone set_member $news address=hal@out.example posts=hold
good "a second owner" own listone add_members $news address=second@out.example role=owner how=silent
all() { one PanelKeelLists/list_lists | pick '[(l["list"], l["members"], l["settings"]) for l in d]'; for r in member owner; do own listone list_members $news role=$r | pick 'sorted((m["address"], m["posts"]) for m in d["members"])'; done; }
known=$(all)
good "pack the account" "$bin/pkgacct" listone "$store"
good "remove it" whm removeacct username=listone
good "restore it" "$bin/restorepkg" "$store/cpmove-listone.tar.gz"
rm -r "$store"
is "the list has its settings, owners and members" "$(all)" "$known"
has "with what one of them may do" "$known" "('hal@out.example', 'hold')"
sleep 1; is "nobody was told" "$(grep -c "RCPT TO:<second@out.example>" "$dir/outside.txt" || true)" 0
good "a member writes" send -a ann@listtwo.example -f ann@listtwo.example -T $news -s after-restore $news
patient "and the list works" after-restore letter "[News] after-restore"

# ---- memory and the end ----
echo "note Mailman uses $(for p in $(pgrep -u list); do awk '/^Pss:/ {print $2}' /proc/"$p"/smaps_rollup; done | awk '{n += $1} END {print int(n / 1024)}') MB"
bad "a list that the account does not have" one Email/delete_list list=$theirs
good "delete the list" one Email/delete_list list=$news
good "write to its address" send -s after-the-list $news
soon "which is as any other now" after-the-list inbox listone main-secret-1
good "make it again" one Email/add_list list=news domain=listone.example password=list-secret-3
is "nobody is on it" "$(own listone list_members $news | pick 'd["total"]')" 0
is "and nothing waits" "$(own listone list_waiting $news)" '{"applicants": [], "posts": [], "total": 0}'
good "remove the account" whm removeacct username=listone
has "its list is closed" "$(send $news || true)" refused
known() { python3 -I -c 'import sqlite3,sys; print(sqlite3.connect("file:/var/lib/mailman3/data/mailman.db?mode=ro", uri=True).execute(sys.argv[1]).fetchall())' "$1"; }
for _ in $(seq 40); do [ "$(known "select list_name from mailinglist")" != "[('club',)]" ] || break; sleep 0.5; done
is "and deleted in the program" "$(known "select list_name from mailinglist")" "[('club',)]"
is "with its domain" "$(known "select mail_host from domain")" "[('listtwo.example',)]"
cat > "$dir/forget.py" <<'P'
from mailman.core.initialize import initialize
initialize("/etc/mailman3/mailman.cfg")
import panelkeel_lists
panelkeel_lists.forget(days=0)
P
has "the program still knows the people of the lists that are gone" "$(known "select email from address")" joe@out.example
good "forget them" setpriv --reuid list --regid list --clear-groups env PYTHONPATH=/usr/share/panelkeel/lists "$(lists_python)" -P "$dir/forget.py"
is "and only them" "$(known "select email from address order by 1")" "[('listtwo@server.example',), ('yan@out.example',)]"
is "no secret in the broker's log" "$(grep -cE 'secret-[0-9]' "$dir/broker.log" || true)" 0
is "Exim had no serious trouble" "$(cat /var/log/exim4/paniclog)" ""
[ $failed = 0 ] && echo "all mailing list tests passed" || exit 1
