#!/bin/bash
# Follows REAL requests through the panel's log, looks for secrets in it, and
# attacks it from a customer's account and from the web service's user.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/log.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
user=logone
! getent passwd $user >/dev/null || { echo "user $user already exists" >&2; exit 1; }
dir=$(mktemp -d); chmod 755 "$dir"
pids=()
finish() {
    "$bin/whmapi1" removeacct username=$user >/dev/null 2>&1 || true
    [ ${#pids[@]} = 0 ] || kill "${pids[@]}" 2>/dev/null || true
    getent passwd $user >/dev/null && userdel -r $user 2>/dev/null || true
    rm -rf "$dir"
}
trap finish EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
nobody=$(id -u nobody); chown nobody "$dir/key.pem"
install -m 755 "$bin/panelkeel-web" "$bin/uapi" "$bin/panelkeel-log" "$dir/"
install -d -o nobody -m 700 "$dir/web"
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json
export PANELKEEL_WEB_UID=$nobody PANELKEEL_SHARED_IP=192.0.2.10 PANELKEEL_DEBUG_SWITCH=$dir/debug PANELKEEL_LOG_DIRS=$dir/broker:$dir/web
PANELKEEL_LOG_DIR=$dir/broker "$bin/panelkeel-broker" 2>"$dir/broker.err" 9>&- & pids+=($!)
for _ in $(seq 50); do [ -S "$PANELKEEL_USER_SOCKET" ] && break; sleep 0.1; done
env LOGS_DIRECTORY="$dir/web" PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20872 PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20832 \
    PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20862 PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20852 PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20822 \
    PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20962 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20952 \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20782 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20772 PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20802 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20792 \
    PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.err" 9>&- & pids+=($!)
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/20862) 2>/dev/null && break; sleep 0.1; done

failed=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1: $2"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "[$3] is not in [$2]"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else bad "$1" "[$3] is in [$2]"; fi; }
web() { curl -s --noproxy '*' --cacert "$dir/cert.pem" --resolve localhost:20872:127.0.0.1 --resolve localhost:20832:127.0.0.1 "$@"; }
get() { python3 -c 'import json,sys
v=json.load(sys.stdin)
for k in sys.argv[1].split("."): v=v[int(k)] if isinstance(v,list) else v[k]
print(v)' "$1"; }
whm() { "$bin/whmapi1" --output=json "$@"; }
show() { "$dir/panelkeel-log" --last=0 "$@" 2>&1; }
as() { setpriv --reuid "$(id -u $user)" --regid "$(id -g $user)" --clear-groups "$@"; }
W=https://localhost:20872 C=https://localhost:20832

echo "== one request, from the web to the programs it ran"
"$dir/panelkeel-log" --debug=on >/dev/null; sleep 1.2
token=$(whm api_token_create token_name=billing | get data.token)
number=$(web -D - -o /dev/null -H "Authorization: whm root:$token" --data-urlencode "password=first-secret-pass" \
    --data "api.version=1&username=$user&domain=logone.example" "$W/json-api/createacct" | sed -n 's/\r$//; s/^x-panelkeel-request: //p')
story=$(show "$number")
has "the web request" "$story" "function=createacct"
has "names of its parameters" "$story" '"password"'
has "the operation" "$story" "CreateAccount { user: \\\"$user\\\""
has "who asked" "$story" 'Token(\"root\" from 127.0.0.1)'
has "a program it ran" "$story" "useradd --create-home"
has "how it ended" "$story" "result=ok"
has "found by the user name" "$(show $user)" "$number"
again=$(web -H "Authorization: whm root:$token" "$W/json-api/createacct?api.version=1&username=$user&domain=logone.example" | get metadata.result)
is "a refused request" "$again" 0
has "is a problem with its reason" "$(show --problems)" "is already in use"
lacks "that does not show what went well" "$(show --problems)" "$number"
has "a command names itself" "$(show)" 'via="whmapi1 api_token_create"'
is "nothing is newer than the future" "$(show --since=0m | head -1 | cut -c1-13)" "Nothing found"
is "every line is JSON" "$(show --json | python3 -c 'import json,sys
for l in sys.stdin:
    if l.startswith("{"): json.loads(l)
print("yes")')" yes

echo "== secrets"
key=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 2>/dev/null)
url=$(whm create_user_session user=$user service=cpaneld preferred_domain=localhost | get data.url)
web -c "$dir/jar" -o /dev/null "${url/2083/20832}"
sid=$(awk '/panelkeel_session/ {print $7}' "$dir/jar"); safe=$(sed 's/.*\/\(cpsess[0-9]*\)\/.*/\1/' <<<"$url")
is "a session works" "$(web -H "Cookie: __Secure-panelkeel_session=$sid" "$C/$safe/execute/Tokens/list" | get status)" 1
web -o /dev/null -u "$user:first-secret-pass" "$C/execute/Tokens/create_full_access?name=x"
web -o /dev/null -u "$user:wrong-secret-pass" "$C/execute/Tokens/list"
web -o /dev/null --data-urlencode "user=typed-secret-pass" --data "pass=x" "$C/login/"
web -o /dev/null -u "$user:first-secret-pass" --data-urlencode "crt=$key" "$C/execute/SSL/upload_cert"
web -o /dev/null -u "$user:first-secret-pass" --data-urlencode "key=$key" "$C/execute/SSL/upload_key"
web -o /dev/null -u "$user:first-secret-pass" --data-binary "form-secret-pass" "$C/execute/Tokens/list"
whm passwd user=$user password=second-secret-pass >/dev/null
printf '{"auth":{"password":"broken-secret-pass"}}\n' | python3 -I -c 'import socket,sys
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(sys.stdin.buffer.read()); s.recv(100)' "$PANELKEEL_USER_SOCKET"
for secret in secret-pass "$token" "${sid#*:}" "${url##*:}" "$safe" "$(sed -n 2p <<<"$key")"; do
    if grep -rqF -- "$secret" "$dir"/{broker,web,broker.err,web.err}; then bad "secrets in the log" "$secret: $(grep -rhF -- "$secret" "$dir"/{broker,web} | head -2)"; fi
done
ok "looked for passwords, tokens, sessions and keys"
has "the detailed notes were on" "$(show)" "debug"
"$dir/panelkeel-log" --debug=off >/dev/null; sleep 1.2; before=$(show | grep -c ' debug ')
whm version >/dev/null; whm listaccts >/dev/null
is "and are off again without a restart" "$(show | grep -c ' debug ')" "$before"

echo "== attacks"
is "files are closed" "$(stat -c %a "$dir/broker" "$dir/web" "$dir"/{broker,web}/*.log | sort -u | tr '\n' ' ')" "600 700 "
has "a customer cannot read the log" "$(as "$dir/panelkeel-log" 2>&1)" "only root"
is "nor its files" "$(as cat "$dir"/broker/* "$dir"/web/* 2>/dev/null | wc -c)" 0
web -o /dev/null -A $'x"}\\n{"program":"FORGED' -u $'x\n{"program":"FORGED"}:y' "$C/execute/Tokens/list"
is "no false entries" "$(cat "$dir"/{broker,web}/*.log | python3 -c 'import json,sys
print(sum(json.loads(l)["program"] == "FORGED" for l in sys.stdin))')" 0
as python3 -I -c 'import socket,sys
for _ in range(400):
    s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
    s.sendall(b"\"who_am_i\"\n{\"log\":{\"request\":\"'"$number"'\",\"via\":\"FORGED\"}}\n"); s.recv(9999); s.close()' "$PANELKEEL_USER_SOCKET" || true
lacks "a customer cannot add to another request" "$(show "$number")" FORGED
n=$(show "LocalUser" | grep -c ' operation ')
[ "$n" -gt 50 ] && [ "$n" -le 120 ] && ok "one customer cannot fill the log" || bad "one customer cannot fill the log" "$n entries"
day=$(date -u +%F)
as_web() { setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$@"; }
printf '{"time":"%sT00:00:00Z","text":"HIDDEN FILE"}\n' "$day" >"$dir/private"; chmod 600 "$dir/private"
as_web ln -s "$dir/private" "$dir/web/web-$day.7.log"; as_web mkfifo "$dir/web/web-$day.8.log"
shown=$(timeout 10 "$dir/panelkeel-log" --last=0 --since=2d 2>&1) || true
lacks "links in the web service's folder are not followed" "$shown" "HIDDEN FILE"
has "the rest is still shown" "$shown" "function=createacct"
as_web sh -c 'printf "{\"time\":\"%sT23:59:59Z\",\"level\":\"info\",\"event\":\"x\",\"text\":\"\\\\u001b[2J\\\\u009b\"}\n" "$1" >"$2"' - "$day" "$dir/web/web-$day.9.log"
is "no control characters reach the terminal" "$(timeout 10 "$dir/panelkeel-log" --last=0 2>/dev/null | grep -cP '\x1b|\xc2\x9b' || true)" 0

echo "== trouble with the log itself"
mv "$dir/broker" "$dir/away"; : >"$dir/broker"; rm -f "$dir/away"/*.log
is "requests work without it" "$(whm listaccts | get metadata.result)" 1
has "and the entries go to standard error" "$(tail -3 "$dir/broker.err")" "ListAccounts"
rm "$dir/broker"
is "it comes back" "$(whm version | get metadata.result)$(whm listaccts >/dev/null; [ -s "$dir/broker/broker-$(date -u +%F).1.log" ] && echo " yes")" "1 yes"
PANELKEEL_LOG_DIR=$dir/broker "$bin/panelkeel-broker" 2>/dev/null || true
has "a service that cannot start says why" "$(show --problems)" "another broker is already running"
[ $failed = 0 ] && echo "all checks passed" || { tail -n 5 "$dir"/*.err; exit 1; }
