#!/bin/bash
# Uses FTP accounts of REAL accounts with the real server and real FTP programs, and attacks one from the other.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/ftp.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
for program in pure-ftpd curl lftp; do command -v $program >/dev/null || { echo "$program is missing" >&2; exit 1; }; done
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
users="ftpone ftptwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
! pgrep -x pure-ftpd >/dev/null || { echo "an FTP server is running already" >&2; exit 1; }
dir=$(mktemp -d); chmod 755 "$dir"
pids=()
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the logs"; tail -n 25 "$dir"/*.log; }
    for u in $users; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || { kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; }
    for u in $users; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    stop_gate; rm -rf "$dir"
}
trap finish EXIT
# shellcheck source=tests/gate.sh
. "$(dirname "$0")/gate.sh"
# Outside the build folder, which other users may not be able to open.
install -m 755 "$bin"/{panelkeel-broker,panelkeel-function,panelkeel-files,whmapi1,uapi} "$dir/"
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json
export PANELKEEL_SHARED_IP=127.0.0.1 PANELKEEL_FTP_PORT=20021 PANELKEEL_FTP_PID=$dir/ftp.pid
bin=$dir
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
for _ in $(seq 50); do [ -S "$PANELKEEL_USER_SOCKET" ] && break; sleep 0.1; done
# shellcheck source=tests/ftp-service.sh
. "$(dirname "$0")/ftp-service.sh"
ftp_start

failed=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1: ${2:-}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
# The server makes every wrong sign-in wait for seconds, so they go together. "together" waits for them.
wrong() { wrongs=$((wrongs + 1)); bad "$1" c "${@:2}" > "$dir/wrong.$(printf %03d $wrongs)" & waiting+=($!); }
together() {
    wait "${waiting[@]}" || true; cat "$dir"/wrong.*
    ! grep -q ^FAIL "$dir"/wrong.* || failed=1
    rm -f "$dir"/wrong.*; waiting=()
}
wrongs=0 waiting=()
whm() { "$bin/whmapi1" --output=json "$@" | python3 -I -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["reason"]); sys.exit(1-m["result"])'; }
ftp() { local u=$1; shift; "$bin/uapi" --output=json --user="$u" Ftp "$@" | python3 -I -c 'import json,sys
a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"]) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }
# c LOGIN PASSWORD PATH [OPTION...]: one session with curl.
c() { local l=$1 p=$2 path=$3; shift 3; curl -sS --noproxy '*' --max-time 20 --path-as-is -u "$l:$p" "ftp://127.0.0.1:20021/$path" "$@"; }
one=/home/ftpone two=/home/ftptwo
P='long pass:wörd 1'

good "an account" whm createacct username=ftpone domain=ftpone.example password=first-pass-1
good "a second account" whm createacct username=ftptwo domain=ftptwo.example password=second-pass-1
[ $failed = 0 ] || exit 1
as ftptwo sh -c "echo TWOSECRET > $two/secret; chmod 644 $two/secret"
state() { find $two -printf '%p %U %G %m %s\n' | sort; }
before=$(state)
echo ONE > "$dir/up"

echo "== the account's own login"
is "the server is known to run" "$(ftp ftpone get_ftp_daemon_info | cut -c1-14)" '{"enabled": 1,'
has "it works with the account's password" "$(c ftpone first-pass-1 "")" public_html
good "an upload" c ftpone first-pass-1 public_html/up.txt -T "$dir/up"
is "belongs to the customer" "$(stat -c '%U %G %a' $one/public_html/up.txt)" "ftpone ftpone 644"
good "with encryption" c ftpone first-pass-1 public_html/ --ssl-reqd --cacert "$dir/ftp-cert.pem" --resolve localhost:20021:127.0.0.1 -k
wrong "not with another password" ftpone wrong ""
wrong "not with the other account's" ftpone second-pass-1 ""
wrong "nobody without a login" anonymous me@example.com ""
wrong "not root" root "" ""
together
ftp ftpone set_welcome_message "message=Hello from ftpone" >/dev/null
has "a welcome message" "$(c ftpone first-pass-1 "" -v 2>&1)" "Hello from ftpone"

echo "== a login for one folder"
good "add it" ftp ftpone add_ftp user=web "pass=$P" homedir=public_html/shop quota=1
is "its folder is the customer's" "$(stat -c '%U %a' $one/public_html/shop)" "ftpone 755"
W=web@ftpone.example
good "it can upload" c $W "$P" a.txt -T "$dir/up"
is "into its folder" "$(cat $one/public_html/shop/a.txt)" ONE
is "and sees nothing else" "$(c $W "$P" "" -l | sort | xargs)" ". .. .ftpquota a.txt"
for path in ../up.txt ../../secret /../../../etc/passwd //etc/passwd //home/ftptwo/secret; do
    wrong "read $path" $W "$P" "$path"
done
together
is "climbing ends in the folder" "$(lftp -e 'set net:max-retries 1; set ssl:verify-certificate no; cd ../../..; cls; bye' -u "$W,$P" -p 20021 127.0.0.1 2>/dev/null | xargs)" ".ftpquota a.txt"
head -c 900000 /dev/zero > "$dir/most"; head -c 400000 /dev/zero > "$dir/more"
good "up to the limit" c $W "$P" most -T "$dir/most"
c $W "$P" more -T "$dir/more" >/dev/null 2>&1 || true
[ "$(du -sb $one/public_html/shop | cut -f1)" -lt 1200000 ] && [ ! -s $one/public_html/shop/more ] && ok "and not above" || no "and not above" "$(ls -l $one/public_html/shop)"
is "the panel shows the use" "$(ftp ftpone list_ftp_with_disk include_acct_types=sub | grep -o '"_diskused": "[^"]*"')" '"_diskused": "0.86"'
good "a new limit" ftp ftpone set_quota user=web quota=5
good "lets it in" c $W "$P" more -T "$dir/more"
good "a new password" ftp ftpone passwd user=web pass=other-password-2
wrong "ends the old one" $W "$P" ""
together
good "and works" c $W other-password-2 ""

echo "== links that lead away"
as ftpone sh -c "cd $one/public_html/shop; ln -s $two two; ln -s /etc etc; ln -s $two/secret near; ln -s / top"
away="two/secret near etc/passwd top/etc/passwd top$two/secret"
# The server of AlmaLinux is built to follow links out of the folder, with the account's rights only.
[ ! -e /etc/redhat-release ] || away="two/secret near top$two/secret etc/shadow top/etc/panelkeel/ftp.pem"
for path in $away; do
    wrong "read $path in the folder" $W other-password-2 $path
    wrong "read public_html/shop/$path" ftpone first-pass-1 public_html/shop/$path
done
together
for path in $away; do
    c $W other-password-2 $path -T "$dir/up" >/dev/null 2>&1 & waiting+=($!)
    c ftpone first-pass-1 public_html/shop/$path -Q "DELE public_html/shop/$path" >/dev/null 2>&1 & waiting+=($!)
done
wait "${waiting[@]}" || true; waiting=()
for target in $two $two/public_html / /etc /root; do
    as ftpone ln -sfn $target $one/away
    ftp ftpone set_homedir user=web homedir=away >/dev/null 2>&1 || true
    out=$(c $W other-password-2 "" 2>&1 || true; c $W other-password-2 secret 2>&1 || true; c $W other-password-2 passwd 2>&1 || true)
    [[ "$out" != *TWOSECRET* && "$out" != *root:* && "$out" != *" secret"* && "$out" != *shadow* ]] && ok "a folder that is a link to $target" || no "a folder that is a link to $target" "$out"
done
# The server enters the folder as root. What was looked up must be what it enters, also if the customer exchanges it in between.
as ftptwo sh -c "mkdir -p $two/public_html/shop; chmod 755 $two/public_html/shop; echo TWOPUBLIC > $two/public_html/shop/open; chmod 644 $two/public_html/shop/open"; before=$(state)
as ftpone sh -c "mkdir $one/swap; echo MINE > $one/swap/open; ln -s $two/public_html/shop $one/swap2"
ftp ftpone set_homedir user=web homedir=swap >/dev/null
as ftpone timeout 60 python3 -I -c 'import ctypes, sys
swap, a, b = ctypes.CDLL(None).syscall, *(p.encode() for p in sys.argv[1:])
while True: swap(316, -100, a, -100, b, 2)' $one/swap $one/swap2 & swapping=$!
for round in $(seq 8); do
    many=(); for n in $(seq 8); do c $W other-password-2 open >"$dir/swap.$round.$n" 2>/dev/null & many+=($!); done
    wait "${many[@]}" || true
done
got=$(cat "$dir"/swap.*)
kill $swapping; wait $swapping 2>/dev/null || true
has "a folder that changes all the time can be used" "$got" MINE
[[ "$got" != *TWOPUBLIC* ]] && ok "and never leads to another account" || no "and never leads to another account" "$(sort <<<"$got" | uniq -c | xargs)"
for path in ../ftptwo $two "x/../../ftptwo" "x
auth_ok:1"; do bad "the folder $path" ftp ftpone set_homedir user=web "homedir=../$path"; done
bad "a login on the other's domain" ftp ftpone add_ftp user=web2 domain=ftptwo.example "pass=$P"
bad "the other's login" ftp ftptwo passwd user=$W pass=stolen-password
bad "nor delete it" ftp ftptwo delete_ftp user=$W
is "nothing of the other account changed" "$(state)" "$before"
[ ! -e /etc/up ] && ok "nor of the system" || no "nor of the system"
bad "a customer cannot ask like the server" as ftpone python3 -I -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])' "$dir/ftp.sock"
ftp ftpone set_homedir user=web homedir=public_html/shop >/dev/null

echo "== visitors without a password"
wrong "not before it is opened" anonymous@ftpone.example me@example.com ""
together
good "open the folder" ftp ftpone set_anonymous_ftp set=1
is "the customer owns it" "$(stat -c '%U %a' $one/public_ftp)" "ftpone 755"
as ftpone sh -c "cd $one/public_ftp; echo PUBLIC > hello; echo CLOSED > closed; chmod 600 closed; ln -s $two/public_html/shop away; mkdir wide; chmod 777 wide; echo w > wide/w; chmod 666 wide/w; mkfifo pipe"
guest() { c anonymous@ftpone.example me@example.com "$@"; }
is "everyone can read" "$(guest hello)" PUBLIC
is "also with a word that is no password" "$(c anonymous@FTPONE.example x hello)" PUBLIC
has "and list" "$(guest "" -l)" hello
wrong "but not what others may not read" anonymous@ftpone.example x closed
wrong "nor what lies beside" anonymous@ftpone.example x ../up.txt
wrong "nor through a link" anonymous@ftpone.example x away/open
wrong "nor in another account" anonymous@ftptwo.example x ""
wrong "nor without a domain" anonymous x ""
together
wrong "no upload" anonymous@ftpone.example x new -T "$dir/up"
wrong "no upload into a folder that is open to all" anonymous@ftpone.example x wide/new -T "$dir/up"
wrong "no writing over a file that is open to all" anonymous@ftpone.example x wide/w -T "$dir/up"
wrong "no deletion" anonymous@ftpone.example x "" -Q "DELE hello"
wrong "nor there" anonymous@ftpone.example x "" -Q "DELE wide/w"
wrong "no new folder" anonymous@ftpone.example x "" -Q "MKD wide/more"
wrong "no other rights" anonymous@ftpone.example x "" -Q "SITE CHMOD 777 hello"
together
is "nothing changed" "$(cd $one/public_ftp; find . -printf '%p:%m:%U\n' | LC_ALL=C sort | xargs)" "./away:777:$(id -u ftpone) ./closed:600:$(id -u ftpone) ./hello:644:$(id -u ftpone) ./pipe:644:$(id -u ftpone) ./wide/w:666:$(id -u ftpone) ./wide:777:$(id -u ftpone) .:755:$(id -u ftpone)"
as ftpone sh -c "echo 'Welcome, visitor' > $one/public_ftp/.banner; mv $one/public_ftp $one/away2; ln -s $two/public_html/shop $one/public_ftp"
wrong "a folder that became a link to another account" anonymous@ftpone.example x open
together
as ftpone sh -c "rm $one/public_ftp; mv $one/away2 $one/public_ftp; head -c 30000000 /dev/zero > $one/public_ftp/slow"
has "a welcome message of its own" "$(guest "" -v 2>&1)" "Welcome, visitor"
guest slow --limit-rate 100000 -o /dev/null 2>/dev/null & slow=$!
for _ in $(seq 30); do ftp ftpone list_sessions | grep -q anonymous && break; sleep 0.2; done
has "the customer sees visitors" "$(ftp ftpone list_sessions)" '"user": "anonymous@ftpone.example"'
is "others do not" "$(ftp ftptwo list_sessions)" "[]"
good "close it" ftp ftpone set_anonymous_ftp set=0
if wait $slow; then no "that ends them" "the transfer finished"; else ok "that ends them"; fi
bad "no uploads for everyone" ftp ftpone set_anonymous_ftp_incoming set=1
bad "nobody can take their name" ftp ftpone add_ftp user=anonymous "pass=$P"

echo "== sessions"
as ftpone sh -c "head -c 30000000 /dev/zero > $one/public_html/shop/slow"
c $W other-password-2 slow --limit-rate 100000 -o /dev/null 2>/dev/null & slow=$!
for _ in $(seq 30); do ftp ftpone list_sessions | grep -q slow && break; sleep 0.2; done
has "a session is listed" "$(ftp ftpone list_sessions)" "\"user\": \"$W\""
is "not for others" "$(ftp ftptwo list_sessions)" "[]"
ftp ftptwo kill_session >/dev/null; kill -0 $slow && ok "who cannot end it" || no "who cannot end it"
good "its owner can" ftp ftpone kill_session login=$W
if wait $slow; then no "it ended" "the transfer finished"; else ok "it ended"; fi

echo "== suspension, removal, guessing"
whm suspendacct user=ftpone >/dev/null
wrong "a suspended account" ftpone first-pass-1 ""
wrong "and its other logins" $W other-password-2 ""
together
whm unsuspendacct user=ftpone >/dev/null
good "until it is back" c $W other-password-2 ""
good "delete the login and its folder" ftp ftpone delete_ftp user=web destroy=1
[ ! -e $one/public_html/shop ] && [ -e $one/public_html/up.txt ] && ok "only its folder is gone" || no "only its folder is gone"
wrong "the login is gone" $W other-password-2 ""
together
is "no password in the logs" "$(cat "$dir"/*.log | grep -c -e other-password -e first-pass -e "$P" || true)" 0
# Together, because the server makes each wrong one wait.
for round in 1 2; do
    guesses=(); for n in $(seq 10); do c ftptwo guess-$round-$n "" >/dev/null 2>&1 & guesses+=($!); done
    wait "${guesses[@]}" || true
done
wrong "after many guesses even the right one is refused" ftptwo second-pass-1 ""
together

has "the log of files has them" "$(cat "$dir/transfers.log")" hello
[ $failed = 0 ] && echo "ALL OK" || exit 1
