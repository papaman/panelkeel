#!/bin/bash
# Opens REAL shells through the web server as a browser does, and attacks them from another account and another site.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/terminal.sh [target/debug]
# Needs: bubblewrap.
set -euo pipefail
command -v bwrap >/dev/null || { echo "install bubblewrap first" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}") users="terone tertwo"
[ ! -e /usr/libexec/panelkeel/jailshell ] || { echo "/usr/libexec/panelkeel/jailshell already exists" >&2; exit 1; }
here=$(realpath "$(dirname "$0")")
# shellcheck source=tests/panel-with-web.sh
. "$here/panel-with-web.sh"
made_user=; had_shells=$(cat /etc/shells)
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the logs"; tail -n 20 "$dir"/*.log; }
    panel_stop
    [ -z "$made_user" ] || userdel panelkeel-apps
    printf '%s\n' "$had_shells" >/etc/shells
    rm -rf "$dir" /usr/libexec/panelkeel/jailshell; rmdir --ignore-fail-on-non-empty /usr/libexec/panelkeel
}
trap finish EXIT
# shellcheck source=tests/apps-service.sh
. "$here/apps-service.sh"
apps_start
panel_start
pw=Correct-Horse-7
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=$pw hasshell=1; done
as tertwo sh -c 'echo TWOSECRET > ~/secret; chmod 644 ~/secret'

# sign_in ACCOUNT: sets $cookie and $token.
sign_in() {
    curl -sk -D "$dir/head" -o /dev/null -d "user=$1&pass=$pw" "$customer/login/"
    cookie=$(tr -d '\r' <"$dir/head" | sed -n 's/^set-cookie: \([^;]*\).*/\1/Ip') token=$(tr -d '\r' <"$dir/head" | sed -n 's|^location: /\(cpsess[0-9]*\).*|\1|Ip')
}
# open STEP...: a terminal with the session of the last sign_in.
open() { python3 "$here/terminal-client.py" "$customer/$token/terminal/socket?columns=90&rows=30" "$cookie" "$@" || true; }

echo "== a shell"
sign_in terone; one=$cookie one_token=$token
out=$(open 'wait:$' 'send:id; stty size; echo $TERM; echo HO""ME=$HOME; grep -E "NoNewPrivs|CapEff|CapPrm|CapBnd|Groups" /proc/self/status; cut -d: -f1 /etc/passwd | tr "\\n" " "; ls /home; echo DO""NE\n' wait:DONE size:120x40 sleep:0.3 'send:stty size; exit\n' end)
has "it is the account's" "$out" "uid=$(id -u terone)(terone)"
has "it knows its size" "$out" "30 90"; has "and a new one" "$out" "40 120"
has "and its kind" "$out" xterm-256color; has "it begins at home" "$out" HOME=/home/terone
has "nothing gets more rights" "$out" $'NoNewPrivs:\t1'; has "it has none of root's" "$out" $'CapEff:\t0000000000000000'
has "it sees no other account" "$out" "root terone nobody"
hasnt "nor another home" "$out" tertwo
has "exit ends it" "$out" '"ended":"ended"'
has "Ctrl+C reaches the program" "$(open 'wait:$' 'send:sleep 100\n' sleep:0.5 'send:\x03' sleep:0.5 'send:echo STOP""PED\n' wait:STOPPED)" STOPPED
is "no file of the panel stays open in it" "$(open 'wait:$' 'send:ls -l /proc/self/fd | grep -c socket; echo DO""NE\n' wait:DONE 'send:exit\n' end | grep -cx 0)" 1

echo "== full shells"
good "root gives one" whm modifyacct user=terone shell=/bin/bash
out=$(open 'wait:$' 'send:id; grep -E "NoNewPrivs|CapEff|Groups" /proc/self/status; cat ~tertwo/secret; ls /proc/1/fd; cat '"$dir"'/key.pem; ls '"$dir"'/terminals; sudo -n id; tty; echo DO""NE\n' wait:DONE 'send:exit\n' end)
has "it is the account's too" "$out" "uid=$(id -u terone)(terone) gid=$(id -g terone)(terone) groups=$(id -g terone)(terone)"
has "without the groups of the service" "$out" $'Groups:\t \n'
has "without more rights" "$out" $'NoNewPrivs:\t1'
hasnt "the other account's files stay closed" "$out" TWOSECRET
is "as do root's, the panel's and the service's" "$(grep -c 'Permission denied' <<<"$out")" 4
as terone sh -c "python3 -c 'import socket,sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])' $PANELKEEL_TERMINAL_SOCKET" 2>/dev/null && no "accounts cannot ask the service" || ok "accounts cannot ask the service"
good "back to the restricted one" whm modifyacct user=terone shell=/usr/libexec/panelkeel/jailshell

echo "== who may open one"
refused() { local n=$1; shift; is "$n" "$(python3 "$here/terminal-client.py" "$@" keep:1 || true)" "HTTP/1.1 403 Forbidden"; }
place="$customer/$one_token/terminal/socket?columns=80&rows=24"
refused "not another site with the visitor's cookie" "$place" "$one" --origin https://evil.example
refused "not a website of this server on another port" "$place" "$one" --origin https://127.0.0.1
refused "not without a word where it comes from" "$place" "$one" --origin ""
refused "not without the cookie" "$place" ""
refused "not with another security token" "$customer/cpsess0000000000/terminal/socket?columns=80&rows=24" "$one"
refused "not without a security token" "$customer/terminal/socket?columns=80&rows=24" "$one"
refused "not with a password" "$customer/terminal/socket?columns=80&rows=24" "" --header "Authorization: Basic $(printf 'terone:%s' $pw | base64 -w0)"
api=$(uapi terone Tokens/create_full_access name=t | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
refused "not with an API token" "$customer/terminal/socket?columns=80&rows=24" "" --header "Authorization: cpanel terone:$api"
sign_in tertwo
refused "not with the token of one session and the cookie of another" "$place" "$cookie"
has "the second account gets its own" "$(open 'wait:$' 'send:id -un; exit\n' end)" tertwo
good "without a shell" whm modifyacct user=tertwo shell=/usr/sbin/nologin
has "there is none" "$(open end)" "has no shell"
cookie=$one token=$one_token

# What is left of the account's terminals.
left() { pgrep -u terone | wc -l; }
none_left() { for _ in $(seq "$1"); do [ "$(left)" != 0 ] || break; sleep 0.5; done; is "$2" "$(left)" 0; }
echo "== limits"
for n in 1 2 3 4 5; do open 'wait:$' 'send:echo NUM""BER'$n'\n' wait:NUMBER$n keep:6 >"$dir/many$n" & many[n]=$!; done
for n in 1 2 3 4 5; do for _ in $(seq 100); do [ "$(pgrep -fc "$dir/panelkeel-apps terminal ")" -ge 5 ] && break; sleep 0.1; done; done
has "a sixth is refused" "$(open keep:3)" "too many terminals"
wait "${many[@]}"; has "the five work" "$(cat "$dir"/many*)" NUMBER5
began=$SECONDS; none_left 20 "they end with their browsers"; echo "     after $((SECONDS - began)) seconds"
out=$(open 'wait:$' lazy 'send:yes\n' keep:3)
got=$(sed -n 's/^received //p' <<<"$out"); [ "$got" -gt 400000 ] && [ "$got" -lt 700000 ] && ok "a program waits for a slow browser ($got bytes)" || no "a program waits for a slow browser" "$got"
has "much text at once does not block it" "$(open 'wait:$' 'send:cat >/dev/null\n' sleep:0.5 paste:200000 'send:\n\x04echo STILL""HERE\n' wait:STILLHERE)" STILLHERE
has "what is no message of ours ends it" "$(open 'wait:$' raw:0900 end)" '"ended":"broken"'
has "sizes without sense do no harm" "$(open 'wait:$' size:0x0 sleep:0.3 'send:stty size; exit\n' end)" "1 2"

echo "== the end"
none_left 30 "nothing of the tests before is left"
open 'wait:$' 'send:sleep 1000\n' sleep:1 leave >/dev/null
none_left 10 "a program ends when the browser goes"
good "a full shell can reach its own way out" whm modifyacct user=terone shell=/bin/bash
open 'wait:$' 'send:kill -STOP $PPID\n' sleep:1 leave >/dev/null
none_left 40 "but cannot hold it after that"
open 'wait:$' 'send:sleep 1000\n' keep:40 >"$dir/closed" & waiting=$!
sleep 1.5; curl -sk -o /dev/null -b "$one" "$customer/$one_token/logout/"; began=$SECONDS
wait $waiting; has "signing out ends an open one" "$(cat "$dir/closed")" '"ended":"closed"'
[ $((SECONDS - began)) -lt 15 ] && ok "soon" || no "soon" "$((SECONDS - began)) seconds"
sign_in terone
open 'wait:$' 'send:sleep 1000\n' keep:40 >"$dir/closed" & waiting=$!
sleep 1.5; good "the account loses its shell" whm modifyacct user=terone shell=/usr/sbin/nologin
wait $waiting; has "that ends it too" "$(cat "$dir/closed")" '"ended":"closed"'
good "it gets one again" whm modifyacct user=terone shell=/bin/bash
sign_in terone
open 'wait:$' 'send:nohup sleep 1000 & sleep 1000\n' keep:40 >"$dir/closed" & waiting=$!
sleep 1.5; good "the account is suspended" whm suspendacct user=terone
wait $waiting; none_left 4 "nothing goes on"

echo "== the logs"
hasnt "nothing that was typed is in them" "$(cat "$dir"/*.log "$dir"/log-terminals/* 2>/dev/null)" 1000
has "they say who had one" "$(cat "$dir"/log-terminals/* "$dir/terminals.log" 2>/dev/null)" "a terminal of terone is open"
exit $failed
