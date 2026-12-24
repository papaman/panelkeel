#!/bin/bash
# Counts the visits of REAL sites, uses up a traffic limit, and attacks the logs of one account from the other.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/statistics.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
. "$(dirname "$0")/gate.sh"
for u in victim1 attacker; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d)
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1 PANELKEEL_COUNT_SECONDS=1
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & broker=$!
api() { "$bin/whmapi1" --output=json "$@"; }
whm() { api "$@" | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["reason"]); sys.exit(1-m["result"])'; }
# A value in the answer of a customer's function, as a Python expression about its data, or "refused".
uapi() { local u=$1 want=$2; shift 2; "$bin/uapi" --user="$u" --output=json "$@" | W="$want" python3 -c 'import json,sys,os
r=json.load(sys.stdin)["result"]; d=r["data"]; print(eval(os.environ["W"]) if r["status"] else "refused")'; }
finish() {
    for u in victim1 attacker; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    kill $broker 2>/dev/null || true
    stop_gate
    rm -rf "$dir"
}
trap finish EXIT
for _ in $(seq 50); do [ -S "$PANELKEEL_SOCKET" ] && break; sleep 0.1; done
failed=0
get() { curl -s --noproxy '*' --max-time 10 -A Mozilla -H "Host: $1.example" "${@:3}" "http://127.0.0.1$2"; }
code() { get "$1" "$2" -o /dev/null -w '%{http_code}' "${@:3}"; }
is() { if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2], wanted [$3]"; failed=1; fi; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@"; }
write() { as "$1" tee "/home/$1/$2" >/dev/null; }
n=0
aside() { as "$1" mv -T "/home/$1/$2" "/home/$1/aside-$((n += 1))"; }
bytes() { api showbw | python3 -c 'import json,sys
for a in json.load(sys.stdin)["data"]["acct"]:
    if a["user"]==sys.argv[1]: print(a["totalbytes"])' "$1"; }
logs=/var/log/apache2/domlogs
logged() { cat "$@" 2>/dev/null | sed -E 's/^.*" [0-9]+ ([0-9]+) ".*" ".*"$/\1/' | awk '{s+=$1} END {print s+0}'; }
# Until the broker has counted everything that Apache wrote.
counted() { sleep 0.3; for _ in $(seq 60); do [ "$(bytes victim1)" = "$1" ] && return; sleep 0.1; done; }

# Until an account asks for it below: archives are made once a day, or when somebody turns them on.
whm set_tweaksetting key=default_archive-logs value=0 >/dev/null
whm createacct username=victim1 domain=victim1.example >/dev/null
whm createacct username=attacker domain=attacker.example >/dev/null
# This test has a website outside of public_html, which a new server does not allow.
whm set_tweaksetting key=publichtmlsubsonly value=0 >/dev/null
whm create_subdomain domain=shop.victim1.example document_root=shop >/dev/null; sleep 1
echo page | write victim1 public_html/index.html; echo shop | write victim1 shop/index.html
head -c 600000 /dev/zero | write victim1 public_html/big.bin

# ---- counting ----
get victim1 / >/dev/null; get victim1 '/?token=SECRET' -e 'https://www.friend.example/x?SECRET' >/dev/null
get victim1 /none.css >/dev/null; get victim1 / -A 'Googlebot/2.1' >/dev/null; get shop.victim1 / >/dev/null
# Strangers decide what is in these fields.
get victim1 '/a%22%0a%20b' -A 'x" 200 99999999 "-" "' -e '" 200 99999999 "' >/dev/null
get victim1 / -A $'\\' -H 'X: y' >/dev/null
all=$(logged $logs/victim1.example $logs/shop.victim1.example)
counted "$all"
is "every byte is counted" "$(bytes victim1)" "$all"
is "of each website" "$(uapi victim1 'd["shop.victim1.example"]' Bandwidth query grouping=domain)" "$(logged $logs/shop.victim1.example)"
day='sorted(list(d["stats"].values())[-1].items())'
is "visits of today" "$(uapi victim1 "[v for k,v in $day if k != 'bandwidth']" Stats get_stats_daily domain=victim1.example)" "[6, 3, 2]"
is "where visitors come from" "$(uapi victim1 '[r["name"] for r in d["referrers"]]' PanelKeel get_visits_summary domain=victim1.example)" "['friend.example']"
is "the newest visitors" "$(uapi victim1 'len(d), d[0]["ip"]' PanelKeel last_visitors domain=victim1.example)" "(6, '127.0.0.1')"
is "a field stays a field" "$(uapi victim1 '[v["agent"] for v in d if v["bytes"] > 9999999], sum("99999999" in v["agent"] for v in d)' PanelKeel last_visitors domain=victim1.example)" "([], 1)"
visits() { uapi victim1 'sum(v["hits"] for v in d["stats"].values())' Stats get_stats_daily domain=victim1.example; }
before=$(visits)
uapi victim1 d PanelKeel set_visit_counting domain=victim1.example counted=0 >/dev/null
uapi attacker d PanelKeel set_visit_counting domain=shop.victim1.example counted=0 >/dev/null 2>&1 || true
is "only the owner chooses" "$(uapi victim1 'sorted((w["website"], w["counted"]) for w in d)' PanelKeel list_visit_counting)" "[('shop.victim1.example', 1), ('victim1.example', 0)]"
get victim1 / >/dev/null; all=$(logged $logs/victim1.example $logs/shop.victim1.example); counted "$all"
is "traffic counts without visits" "$(bytes victim1) $(visits)" "$all $before"
uapi victim1 d PanelKeel set_visit_counting domain=victim1.example counted=1 >/dev/null
is "no addresses or secrets in the counts" "$(grep -c '127.0.0.1\|SECRET' "$dir/state/statistics/victim1.json" || true)" 0
is "only root reads the counts" "$(stat -c %a "$dir/state/statistics" "$dir/state/statistics/victim1.json" | tr '\n' ' ')" "700 600 "

# Logrotate moves the log while Apache still writes to it.
cat > "$dir/rotate" <<R
$logs/victim1.example {
    rotate 4
    olddir old
    createolddir 0750 root root
    compress
    delaycompress
}
R
logrotate -f -s "$dir/rotate.state" "$dir/rotate"
get victim1 / >/dev/null; apache2ctl graceful; sleep 1; get victim1 / >/dev/null
all=$(logged $logs/victim1.example $logs/old/victim1.example.1 $logs/shop.victim1.example)
counted "$all"; is "nothing is lost or counted twice after a rotation" "$(bytes victim1)" "$all"
kill $broker; wait $broker || true
get victim1 / >/dev/null
"$bin/panelkeel-broker" 2>>"$dir/broker.log" 9>&- & broker=$!
for _ in $(seq 50); do [ -S "$PANELKEEL_SOCKET" ] && api version >/dev/null 2>&1 && break; sleep 0.1; done
all=$(logged $logs/victim1.example $logs/old/victim1.example.1 $logs/shop.victim1.example)
counted "$all"; is "or after a restart" "$(bytes victim1)" "$all"

# ---- the limit ----
whm limitbw user=victim1 bwlimit=1 >/dev/null
is "below the limit" "$(code victim1 /)" 200
get victim1 /big.bin >/dev/null; get victim1 /big.bin >/dev/null
for _ in $(seq 40); do [ "$(code victim1 /)" = 503 ] && break; sleep 0.2; done
is "all websites stop at the limit" "$(code victim1 /) $(code shop.victim1 /)" "503 503"
is "others go on" "$(code attacker /none)" 404
is "the customer sees why" "$(uapi victim1 'd["stopped"]' PanelKeel get_traffic_summary)" 1
whm limitbw user=victim1 bwlimit=50 >/dev/null; sleep 1
is "a higher limit starts them" "$(code victim1 /) $(code shop.victim1 /)" "200 200"

# ---- logs ----
as victim1 ln -s /etc/passwd /home/victim1/public_html/link; code victim1 /link >/dev/null
is "the web server's errors" "$(uapi victim1 '"link" in d[-1]["entry"] and d[-1]["date"] > 1700000000' Stats get_site_errors domain=victim1.example)" True
is "not for another account" "$(uapi attacker d Stats get_site_errors domain=victim1.example)$(uapi attacker d PanelKeel last_visitors domain=victim1.example)$(uapi attacker d LogManager list_error_logs domain=victim1.example)" refusedrefusedrefused
month=$(LC_ALL=C date +%b-%Y)
uapi victim1 d LogManager set_settings archive_logs=1 >/dev/null
for _ in $(seq 40); do [ -s "/home/victim1/logs/victim1.example-$month.gz" ] && break; sleep 0.2; done; sleep 1
is "the archive has the log" "$(as victim1 zcat "/home/victim1/logs/victim1.example-$month.gz" | grep -c big.bin || true)$(stat -c ' %U' "/home/victim1/logs/victim1.example-$month.gz")" "2 victim1"
is "it is listed" "$(uapi victim1 'sorted(a["file"] for a in d)[-1]' LogManager list_archives)" "victim1.example-$month.gz"
is "and deleted" "$(uapi victim1 d LogManager delete_archive "file=victim1.example-$month.gz")$(ls /home/victim1/logs | grep -c "^victim1.*gz" || true)" None0

echo SECRET | write victim1 logs/mine.gz
aside attacker logs; as attacker ln -s /home/victim1/logs /home/attacker/logs
is "archives through a link" "$(uapi attacker d LogManager list_archives)$(uapi attacker d LogManager delete_archive file=mine.gz)" refusedrefused
is "errors through a link" "$(uapi attacker d LogManager view_error_log domain=attacker.example file_id=php_fpm_error_log)" refused
aside attacker logs; as attacker mkdir /home/attacker/logs
as attacker ln -s /home/victim1/logs/mine.gz "/home/attacker/logs/attacker.example-$month.gz"
get attacker / >/dev/null; uapi attacker d LogManager set_settings archive_logs=1 >/dev/null; sleep 2.5
is "an archive that is a link to another account" "$(cat /home/victim1/logs/mine.gz)" SECRET
as attacker mkfifo /home/attacker/error_log
begin=$SECONDS; got=$(uapi attacker d LogManager view_error_log domain=attacker.example file_id=homedir_error_log)
is "a pipe does not stop the panel" "$got $((SECONDS - begin < 4))" "refused 1"

# ---- removal ----
before=$(uapi victim1 'd["shop.victim1.example"]' Bandwidth query grouping=domain)
uapi victim1 d SubDomain delsubdomain domain=shop.victim1.example >/dev/null; sleep 1.5
is "a removed website: its traffic stays" "$(uapi victim1 'd["shop.victim1.example"]' Bandwidth query grouping=domain)" "$before"
is "its visits go" "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("shop.victim1.example" in d["visits"], d["gone"])' "$dir/state/statistics/victim1.json")" "False ['shop.victim1.example']"
is "its log goes" "$(ls $logs $logs/old | grep -c shop.victim1 || true)" 0
whm removeacct username=victim1 >/dev/null; sleep 2
is "nothing is left of a removed account" "$(ls "$dir/state/statistics" $logs $logs/old | grep -c victim1 || true)$(grep -c victim1 "$PANELKEEL_STATE" || true)" 00
[ $failed = 0 ] && echo "all checks passed" || { tail -20 "$dir/broker.log"; exit 1; }
