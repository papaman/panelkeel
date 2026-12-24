#!/bin/bash
# Uses calendars and address books of REAL accounts as phones do, shares them, and attacks one user from the others.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/calendars.sh [target/debug]
# Needs what deploy/setup/50-mail.sh installs. With Python's caldav (pip), also uses that program.
set -euo pipefail
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
own_dns "$0" "$@"
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}") users="cdone cdtwo"
mail_is_free
# shellcheck source=tests/panel-with-web.sh
. "$(dirname "$0")/panel-with-web.sh"
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the logs"; tail -n 20 "$dir"/*.log; }
    panel_stop; mail_stop; rm -rf "$dir"
}
trap finish EXIT
mail_start
panel_start

pw=Correct-Horse-7
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=$pw; done
for b in ann@cdone ben@cdone cat@cdtwo; do good "mailbox $b.example" uapi "${b#*@}" Email/add_pop email="$b.example" password=$pw; done
ann=ann@cdone.example ben=ben@cdone.example cat=cat@cdtwo.example
home=$(getent passwd cdone | cut -d: -f6)
xml='Content-Type: application/xml'
find() { req "$1:$pw" PROPFIND "$calendars$2" -H "Depth: ${3:-0}" -H "$xml" -d "${4:-<propfind xmlns=\"DAV:\"><allprop/></propfind>}"; }
event() { printf 'BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:%s\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:%s\r\nDTEND:%s\r\nSUMMARY:%s\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n' "$@" >"$dir/$1.ics"; }

echo "== how a phone finds the calendar"
code "the first address" 301 "$ann:$pw" PROPFIND "$calendars/.well-known/caldav"
is "who am I" "$(find $ann / 0 '<propfind xmlns="DAV:"><prop><current-user-principal/></prop></propfind>')" 207
has "a name" "$(body)" "/principals/$ann/"
is "where are my calendars" "$(find $ann /principals/$ann/ 0 '<propfind xmlns="DAV:"><prop><C:calendar-home-set xmlns:C="urn:ietf:params:xml:ns:caldav"/></prop></propfind>')" 207
has "here" "$(body)" "/calendars/$ann/"
is "which are there" "$(find $ann /calendars/$ann/ 1)" 207
has "the first one" "$(body)" "/calendars/$ann/calendar/"
is "it belongs to the account" "$(stat -c '%U' "$home/.caldav/$ann/calendar")" cdone

echo "== entries"
mine=$calendars/calendars/$ann/calendar
event one 20270310T090000Z 20270310T100000Z Dentist
event two 20270610T090000Z 20270610T100000Z Holiday
code "an event" 201 "$ann:$pw" PUT "$mine/one.ics" -H 'Content-Type: text/calendar' --data-binary "@$dir/one.ics"
code "another one" 201 "$ann:$pw" PUT "$mine/two.ics" -H 'Content-Type: text/calendar' --data-binary "@$dir/two.ics"
code "is read again" 200 "$ann:$pw" GET "$mine/one.ics"
has "as it was" "$(body)" Dentist
code "a change by somebody who has an old copy" 412 "$ann:$pw" PUT "$mine/one.ics" -H 'If-Match: "old"' --data-binary "@$dir/one.ics"
status=$(req "$ann:$pw" PUT "$mine/bad.ics" -H 'Content-Type: text/calendar' -d 'not a calendar')
[[ "$status" == 4* ]] && ok "something else is refused ($status)" || no "something else is refused" "$status"
query='<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><C:calendar-data/></D:prop><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20270301T000000Z" end="20270401T000000Z"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>'
code "what is in March" 207 "$ann:$pw" REPORT "$mine/" -H 'Depth: 1' -H "$xml" -d "$query"
has "the dentist" "$(body)" Dentist; hasnt "not the holiday" "$(body)" Holiday
code "a contact" 201 "$ann:$pw" PUT "$calendars/addressbooks/$ann/addressbook/eve.vcf" -H 'Content-Type: text/vcard' --data-binary $'BEGIN:VCARD\r\nVERSION:3.0\r\nUID:eve\r\nFN:Eve\r\nN:Eve;;;;\r\nEND:VCARD\r\n'
code "a calendar of its own" 201 "$ann:$pw" MKCALENDAR "$calendars/calendars/$ann/work/"
has "which the owner of the account sees" "$(uapi cdone CPDAVD/list_users)" '"work"'
if python3 -c 'import caldav' 2>/dev/null; then
    good "a calendar program works with it" python3 - "$calendars" "$ann" $pw <<'P'
import sys, datetime, caldav, warnings
warnings.filterwarnings("ignore")
at, user, password = sys.argv[1:]
me = caldav.DAVClient(url=at, username=user, password=password, ssl_verify_cert=False).principal()
made = me.make_calendar(name="Trip")
start = datetime.datetime(2027, 5, 1, 9, tzinfo=datetime.timezone.utc)
made.save_event(dtstart=start, dtend=start + datetime.timedelta(hours=1), summary="Train")
found = made.search(start=start - datetime.timedelta(days=1), end=start + datetime.timedelta(days=1), event=True)
assert len(found) == 1 and "Train" in found[0].data
found[0].delete(); assert not made.events(); made.delete()
assert "Trip" not in [c.name for c in me.calendars()]
P
else echo "skip a calendar program: Python's caldav is not installed"; fi

echo "== other users"
theirs() { # NAME WHO: nothing of Ann's opens
    local m s data
    for m in "GET one.ics" "PUT one.ics" "DELETE one.ics" "PROPFIND " "DELETE " "PROPPATCH " "REPORT "; do
        case $m in
            PROPFIND*) data='<propfind xmlns="DAV:"><allprop/></propfind>' ;;
            PROPPATCH*) data='<propertyupdate xmlns="DAV:"><set><prop><displayname>x</displayname></prop></set></propertyupdate>' ;;
            *) data=$query ;;
        esac
        s=$(req "$2:$pw" "${m% *}" "$mine/${m#* }" -H 'Depth: 0' -H "$xml" -d "$data")
        if [[ "$s" == 40[134] ]] && ! grep -q Dentist "$dir/body"; then ok "$1: no $m"; else no "$1: no $m" "$s $(body | head -c 200)"; fi
    done
}
theirs "a mailbox beside it" $ben
theirs "the account's own user" cdone
theirs "a mailbox of the other account" $cat
theirs "the other account" cdtwo
for p in "/calendars/$ben/../$ann/calendar/one.ics" "/calendars/$ben/%2e%2e/$ann/calendar/one.ics" "/calendars/$ben/..%2f$ann%2fcalendar/one.ics" "/calendars/$ben/$ann~calendar/one.ics" "/calendars/$ben/calendar/..%2f..%2f$ann%2fcalendar%2fone.ics"; do
    s=$(req "$ben:$pw" GET "$calendars$p"); if [[ "$s" == 4* ]] && ! grep -q Dentist "$dir/body"; then ok "nor through $p"; else no "nor through $p" "$s"; fi
done
is "all is still there" "$(ls "$home/.caldav/$ann/calendar" | grep -c ics)" 2
as cdone ln -s "$(getent passwd cdtwo | cut -d: -f6)" "$home/.caldav/$ann/calendar/link.ics"
s=$(req "$ann:$pw" GET "$mine/link.ics"); [[ "$s" == 4* ]] && ok "a link in the folder leads nowhere ($s)" || no "a link in the folder leads nowhere" "$s"

echo "== sharing"
bad "with the other account" uapi cdone CPDAVD/add_delegate delegator=$ann delegatee=$cat calendar=calendar readonly=1
bad "by the other account" uapi cdtwo CPDAVD/add_delegate delegator=$ann delegatee=$cat calendar=calendar readonly=1
good "with Ben, to read" uapi cdone CPDAVD/add_delegate delegator=$ann delegatee=$ben calendar=calendar readonly=1
find $ben /calendars/$ben/ 1 >/dev/null
has "it is among the calendars of Ben" "$(body)" "/calendars/$ben/$ann~calendar/"
shared="$calendars/calendars/$ben/$ann~calendar"
code "Ben reads" 200 "$ben:$pw" GET "$shared/one.ics"
code "and does not write" 403 "$ben:$pw" PUT "$shared/one.ics" --data-binary "@$dir/one.ics"
code "nor delete" 403 "$ben:$pw" DELETE "$shared/one.ics"
code "another calendar stays closed" 404 "$ben:$pw" PROPFIND "$calendars/calendars/$ben/$ann~work/" -H 'Depth: 0'
good "now to write" uapi cdone CPDAVD/update_delegate delegator=$ann delegatee=$ben calendar=calendar readonly=0
code "Ben writes" 204 "$ben:$pw" PUT "$shared/one.ics" --data-binary "@$dir/one.ics"
good "no more" uapi cdone CPDAVD/remove_delegate delegator=$ann delegatee=$ben calendar=calendar
code "Ben reads nothing" 404 "$ben:$pw" GET "$shared/one.ics"
good "one address book for all" uapi cdone DAV/enable_shared_global_addressbook
code "Ben sees it" 207 "$ben:$pw" PROPFIND "$calendars/addressbooks/$ben/cdone~addressbook/" -H 'Depth: 0'
code "and cannot change it" 403 "$ben:$pw" PUT "$calendars/addressbooks/$ben/cdone~addressbook/x.vcf" -d $'BEGIN:VCARD\r\nVERSION:3.0\r\nUID:x\r\nFN:X\r\nEND:VCARD\r\n'

echo "== who may sign in"
code "a wrong password" 401 $ann:wrong PROPFIND "$calendars/" -H 'Depth: 0'
code "a mailbox does not open the web disk" 401 "$ann:$pw" PROPFIND "$disk/" -H 'Depth: 0'
good "a web disk login" uapi cdone WebDisk/add_user user=wd domain=cdone.example homedir=wd password=$pw
code "does not open calendars" 401 "wd@cdone.example:$pw" PROPFIND "$calendars/" -H 'Depth: 0'
good "a held mailbox" uapi cdone Email/suspend_login email=$ann
code "is closed here too" 401 "$ann:$pw" GET "$mine/one.ics"
good "it is open again" uapi cdone Email/unsuspend_login email=$ann
code "also here" 200 "$ann:$pw" GET "$mine/one.ics"
good "the account is suspended" whm suspendacct user=cdone
code "and all calendars with it" 401 "$ann:$pw" GET "$mine/one.ics"
is "without encryption there is only the way to it" "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:20794/)" 307
is "no password is in a log or in the state" "$(grep -l "$pw" "$dir"/broker.log "$dir"/web.log "$dir"/state/* || true)" ""
exit $failed
