#!/bin/bash
# Cron jobs of REAL accounts, run by this machine's cron. Takes up to a minute and a half.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/cron.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
users="crnone crntwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
pids=()
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the logs"; tail -n 20 "$dir"/*.log; }
    for u in $users; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || { kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; }
    # If the panel could not remove an account: a PHP pool of a missing user would stop PHP for the whole machine.
    for u in $users; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || { crontab -u $u -r 2>/dev/null || true; userdel -r $u 2>/dev/null || true; }
    done
    stop_gate; rm -rf "$dir"
}
trap finish EXIT
# shellcheck source=tests/gate.sh
. "$(dirname "$0")/gate.sh"
# Outside the build folder, which other users may not be able to open.
install -m 755 "$bin"/{panelkeel-broker,panelkeel-function,whmapi1,cpapi2} "$dir/"
bin=$dir
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json
export PANELKEEL_WEB_UID=$(id -u nobody) PANELKEEL_SHARED_IP=127.0.0.1
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
for _ in $(seq 50); do [ -S "$PANELKEEL_USER_SOCKET" ] && break; sleep 0.1; done
pgrep -x cron >/dev/null || pgrep -x crond >/dev/null || { if command -v crond >/dev/null; then crond -n; else cron -f; fi 2>"$dir/cron.log" 9>&- & pids+=($!); }

failed=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1: ${2:-}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
good() { local n=$1 out; shift; if out=$("$@"); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@"); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["reason"]); sys.exit(1-m["result"])'; }
answer='import json,sys; a=json.load(sys.stdin)["cpanelresult"]; print(json.dumps(a["data"]) if a["event"]["result"] else a["error"]); sys.exit(1-a["event"]["result"])'
cron() { local u=$1; shift; "$bin/cpapi2" --output=json --user="$u" Cron "$@" | python3 -I -c "$answer"; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --init-groups "$@" 9>&-; }
always=(minute='*' hour='*' day='*' month='*' weekday='*')

good "an account" whm createacct username=crnone domain=crnone.example password=first-pass
good "a second account" whm createacct username=crntwo domain=crntwo.example password=second-pass
[ $failed = 0 ] || exit 1

echo "== the crontab"
as crnone crontab - <<<$'# my own line\n@yearly true'
good "a job is added" cron crnone add_line "${always[@]}" 'command=id -un > ran; pwd >> ran'
is "below the customer's own lines" "$(as crnone crontab -l)" $'# my own line\n@yearly true\n* * * * * id -un > ran; pwd >> ran'
bad "a second line in a command" cron crnone add_line "${always[@]}" $'command=true\n* * * * * id'
bad "another user's crontab with this one's name" as crntwo "$dir/cpapi2" --user=crnone Cron listcron
is "each account sees its own jobs" "$(cron crntwo listcron)" '[{"count": 1}]'
good "a job of the other account" cron crntwo add_line "${always[@]}" 'command=touch ran'

echo "== a suspended account"
good "suspend" whm suspendacct user=crntwo
# A minute can begin between the two lines above.
rm -f /home/crntwo/ran
bad "changes nothing" cron crntwo remove_line line=1

echo "== cron runs them"
since=$(date +%s)
for _ in $(seq 75); do [ -s /home/crnone/ran ] && break; sleep 1; done
is "as the customer, at home" "$(cat /home/crnone/ran 2>&1)" $'crnone\n/home/crnone'
# cron starts all jobs of a minute together.
sleep 3
is "not for the suspended account" "$(ls /home/crntwo | grep -c ran)" 0
is "whose job was there all the time" "$(crontab -u crntwo -l)" '* * * * * touch ran'
[ $(($(date +%s) - since)) -lt 80 ] || no "in time"

echo "== removal"
if command -v at >/dev/null; then
    for u in crnone crntwo; do echo true | (cd /; setpriv --reuid $u --regid $u --clear-groups env HOME=/home/$u USER=$u LOGNAME=$u at now + 2 days 2>/dev/null); done
    is "jobs for later are there" "$(atq | awk '{print $NF}' | sort | xargs)" "crnone crntwo"
fi
good "remove" whm removeacct username=crnone
is "leaves no crontab" "$(ls /var/spool/cron/crontabs/crnone /var/spool/cron/crnone 2>/dev/null)" ""
! command -v atq >/dev/null || is "and no job for later, except the other account's" "$(atq | awk '{print $NF}' | xargs)" crntwo

[ $failed = 0 ] && echo "ALL OK" || exit 1
