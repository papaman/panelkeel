#!/bin/bash
# Signs in to REAL accounts over HTTPS, and tries to get in without permission.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/session.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
for u in sesone sestwo; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
pids=()
finish() {
    for u in sesone sestwo; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || kill "${pids[@]}" 2>/dev/null || true
    for u in sesone sestwo; do getent passwd $u >/dev/null && userdel -r $u 2>/dev/null || true; done
    rm -rf "$dir"
}
trap finish EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
nobody=$(id -u nobody); chown nobody "$dir/key.pem"
# Outside the build folder, which other users may not be able to open.
install -m 755 "$bin/panelkeel-broker" "$bin/panelkeel-function" "$bin/panelkeel-web" "$bin/whmapi1" "$bin/uapi" "$dir/"
export PANELKEEL_WEB_UID=$nobody PANELKEEL_SHARED_IP=192.0.2.10

# start NAME PORT_SUFFIX [COMMAND...]: a broker and a web service with their own state.
start() {
    local at=$dir/$1 n=$2; shift 2; mkdir "$at"
    env PANELKEEL_SOCKET="$at/broker.sock" PANELKEEL_USER_SOCKET="$at/user.sock" PANELKEEL_STATE="$at/state/state.json" \
        "$@" "$dir/panelkeel-broker" 2>"$at/broker.log" 9>&- & pids+=($!)
    for _ in $(seq 50); do [ -S "$at/user.sock" ] && break; sleep 0.1; done
    env PANELKEEL_SOCKET="$at/broker.sock" PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
        PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:2083$n PANELKEEL_ADMIN_ADDRESS=127.0.0.1:2087$n \
        PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:2082$n PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:2086$n PANELKEEL_DATABASE_ADDRESS=127.0.0.1:2085$n \
        PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:2096$n PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:2095$n \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:2078$n PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:2077$n PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:2080$n PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:2079$n \
        setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$at/web.log" 9>&- & pids+=($!)
    for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/2086$n) 2>/dev/null && break; sleep 0.1; done
}
start main 1
export PANELKEEL_SOCKET=$dir/main/broker.sock PANELKEEL_USER_SOCKET=$dir/main/user.sock

failed=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1: $2"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "[$3] is not in [$2]"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else bad "$1" "[$3] is in [$2]"; fi; }
# The addresses keep their documented ports; curl connects to the test's own.
web() { curl -s --noproxy '*' --cacert "$dir/cert.pem" --path-as-is --connect-to localhost:2083:127.0.0.1:2083${n:-1} --connect-to localhost:2087:127.0.0.1:2087${n:-1} "$@"; }
code() { web -o /dev/null -w '%{http_code}' "$@"; }
get() { python3 -c 'import json,sys
v=json.load(sys.stdin)
for k in sys.argv[1].split("."): v=v[int(k)] if isinstance(v,list) else v[k]
print(v if not isinstance(v,(dict,list)) else json.dumps(v))' "$1"; }
whm() { "$dir/whmapi1" --output=json "$@"; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@"; }
link() { whm create_user_session user="$1" service="${2:-cpaneld}" preferred_domain=localhost | get data.url; }
C=https://localhost:2083 W=https://localhost:2087
p1='p:ss wörd&1' p2='two-secret-pass'
whm createacct username=sesone domain=sesone.example "password=${p1//&/%26}" | get metadata.result >/dev/null
whm createacct username=sestwo domain=sestwo.example password=$p2 | get metadata.result >/dev/null

echo "== single sign-on"
billing=$(whm api_token_create token_name=billing acl-0=create-user-session | get data.token)
url=$(web -H "Authorization: whm root:$billing" "$W/json-api/create_user_session?api.version=1&user=sesone&service=cpaneld&preferred_domain=localhost" | get data.url)
[[ "$url" =~ ^https://localhost:2083/cpsess[0-9]{10}/login/\?session=sesone:[A-Za-z0-9]{64}$ ]] && ok "a billing token gets an address" || bad "a billing token gets an address" "$url"
is "the same token cannot sign in as root" "$(web -H "Authorization: whm root:$billing" "$W/json-api/create_user_session?api.version=1&user=root&service=whostmgrd" | get metadata.result)" 0
is "nor use the account" "$(web -H "Authorization: whm root:$billing" "$W/json-api/uapi_cpanel?api.version=1&cpanel.user=sesone&cpanel.module=Tokens&cpanel.function=list" | get metadata.result)" 0
is "HEAD does not use up the address" "$(code -I "$url")" 405
jar=$dir/jar1; base=${url%%/login/*}; oneid=${url##*session=}
wrong=${base%?}$(( (${base: -1} + 1) % 10 ))
answer=$(web -D - -o /dev/null -c "$jar" "$url")
has "the address signs in" "$answer" "HTTP/2 303"
has "and leads to the first page" "$answer" "location: /${base##*/}/"
cookie=$(grep -i '^set-cookie:' <<<"$answer")
for part in __Secure- "Path=/${base##*/};" Secure HttpOnly SameSite=Lax; do has "the cookie has $part" "$cookie" "$part"; done
lacks "the cookie is not the address's secret" "$cookie" "$oneid"
is "the address works once" "$(web -D "$dir/again" -o /dev/null -w '%{http_code}' "$url")" 403
lacks "a second use gives no cookie" "$(cat "$dir/again")" et-cookie
page=$(web -b "$jar" "$base/")
has "the first page names the account" "$page" "<dd>sesone</dd>"
has "and the domain" "$page" "<h1>sesone.example</h1>"
sid=$(awk '/panelkeel_session/ {print $7}' "$jar")
lacks "the page does not hold the session" "$page" "${sid#*:}"
is "UAPI works as in the documentation's script" "$(web -b "$jar" "$base/execute/DomainInfo/list_domains" | get data.main_domain)" sesone.example
is "the session shows as opened by an operator" "$(web -b "$jar" "$base/execute/ActiveSessions/list_active_sessions" | get data.0.is_possessed)" 1

echo "== wrong ways to use a session"
H="Cookie: __Secure-panelkeel_session=$sid"
is "wrong security token" "$(code -H "$H" "$wrong/execute/DomainInfo/list_domains")" 403
is "no security token" "$(code -H "$H" "$C/execute/DomainInfo/list_domains")" 403
is "no cookie" "$(code "$base/execute/DomainInfo/list_domains")" 403
is "the used address as a cookie" "$(code -H "Cookie: __Secure-panelkeel_session=$oneid" "$base/execute/DomainInfo/list_domains")" 403
is "on the port for administrators" "$(code -H "$H" "$W/${base##*/}/json-api/listaccts?api.version=1")" 403
is "another user name in the cookie" "$(code -H "Cookie: __Secure-panelkeel_session=sestwo:${sid#*:}" "$base/execute/DomainInfo/list_domains")" 403
is "from another address" "$(code --interface 127.0.0.3 -H "$H" "$base/execute/DomainInfo/list_domains")" 403
is "the first page without a session" "$(code "$base/")" 303
is "a user parameter changes nothing" "$(web -b "$jar" "$base/execute/DomainInfo/list_domains?user=sestwo&cpanel.user=sestwo" | get data.main_domain)" sesone.example
is "it still works after all that" "$(code -b "$jar" "$base/execute/DomainInfo/list_domains")" 200
for path in "/../execute/DomainInfo/list_domains" "//execute/DomainInfo/list_domains" "/execute/DomainInfo%2flist_domains" "/execute/DomainInfo/list_domains/x" "/%65xecute/DomainInfo/list_domains" "/json-api/listaccts?api.version=1" "/execute"; do
    is "path $path" "$(code -b "$jar" "$base$path")" 404
done
is "the server has no /execute" "$(code -H "Authorization: whm root:$billing" "$W/execute/DomainInfo/list_domains")" 404
is "sign out" "$(web -b "$jar" -X POST -D - -o /dev/null "$base/logout/" | grep -ic '^location: /login/\|max-age=0')" 2
is "the cookie is dead afterwards" "$(code -H "$H" "$base/execute/DomainInfo/list_domains")" 403

echo "== passwords"
is "HTTP Basic" "$(web -u "sesone:$p1" "$C/execute/Variables/get_user_information?name=user" | get data.user)" sesone
is "UAPI's sorting and paging" "$(web -u "sesone:$p1" "$C/execute/Tokens/list?api.paginate=1&api.sort=1&api.sort_column=name" | get metadata.paginate.total_results)" 0
timed() { web --interface 127.0.0.9 -u "$1" -w ' %{http_code} %{time_starttransfer}\n' "$C/execute/Tokens/list"; }
known=() unknown=()
# Several of each in turn, and the middle one of each: a busy machine delays single answers.
for _ in 1 2 3; do known+=("$(timed sesone:wrong)") unknown+=("$(timed nosuchuser:wrong)"); done
is "an unknown user gets the same answer" "${known[0]% *}" "${unknown[0]% *}"
is "after a similar time" "$(python3 -c 'import sys; t=[float(a) for a in sys.argv[1:]]; a, b = sorted(t[:3])[1], sorted(t[3:])[1]; print(abs(a - b) < 0.05 and min(t[:3]) > 0.19)' "${known[@]##* }" "${unknown[@]##* }")" True
is "a customer is nobody for the server" "$(code --interface 127.0.0.9 -u "sesone:$p1" "$W/json-api/version?api.version=1")" 403
is "no question for a password, so browsers keep none" "$(web --interface 127.0.0.9 -D - -o /dev/null "$C/execute/Tokens/list" | grep -ic www-authenticate)" 0
is "a remembered password from another site" "$(code -H 'Sec-Fetch-Site: cross-site' -u "sesone:$p1" "$C/execute/Tokens/list")" 403
form=$(web -c "$dir/jar2" -D - -o /dev/null --data-urlencode user=sesone --data-urlencode "pass=$p1" "$C/login/")
has "the form signs in" "$form" "HTTP/2 303"
own=$C$(sed -n 's/\r$//; s/^location: \(.*\)\/$/\1/p' <<<"$form")
has "to the first page" "$(web -b "$dir/jar2" "$own/")" "<dd>sesone</dd>"
is "the form refuses another site" "$(code -H 'Sec-Fetch-Site: cross-site' --data-urlencode user=sesone --data-urlencode "pass=$p1" "$C/login/")" 403
is "a password in the address is ignored" "$(web -G -D - -o /dev/null --data-urlencode user=sesone --data-urlencode "pass=$p1" "$C/login/" | grep -ic set-cookie)" 0
# Requests from the server itself never block an address, or one account could lock out all. tests/security.sh guesses from outside.
guesses=(); for i in $(seq 15); do code --interface 127.0.0.5 -u "sestwo:guess$i" "$C/execute/Tokens/list" >/dev/null & guesses+=($!); done; wait "${guesses[@]}"
is "fifteen guesses from this server lock the name for it" "$(code -u "sestwo:$p2" "$C/execute/Tokens/list")" 403
is "but not other names" "$(code --interface 127.0.0.5 -u "sesone:$p1" "$C/execute/Tokens/list")" 200
whm flush_cphulk_login_history | get metadata.result >/dev/null
is "until an administrator lifts it" "$(code -u "sestwo:$p2" "$C/execute/Tokens/list")" 200

echo "== API tokens"
token=$(web -u "sesone:$p1" "$C/execute/Tokens/create_full_access?name=full" | get data.token)
reads=$(web -u "sesone:$p1" "$C/execute/Tokens/create_full_access?name=reads&readonly=1" | get data.token)
A="Authorization: cpanel sesone:$token"
is "a token works" "$(web -H "$A" "$C/execute/Tokens/list?api.sort=1&api.sort_column=name" | get data.1.readonly)" 1
is "not for another account" "$(code -H "Authorization: cpanel sestwo:$token" "$C/execute/Tokens/list")" 403
is "not for the server" "$(code -H "Authorization: whm sesone:$token" "$W/json-api/version?api.version=1")" 403
is "a read-only token cannot make tokens" "$(web -H "Authorization: cpanel sesone:$reads" "$C/execute/Tokens/create_full_access?name=x" | get status)" 0
web -H "$A" "$C/execute/Tokens/revoke?name=reads" >/dev/null
is "a revoked token is dead" "$(code -H "Authorization: cpanel sesone:$reads" "$C/execute/Tokens/list")" 403
is "UAPI through API 1" "$(whm uapi_cpanel cpanel.user=sesone cpanel.module=Tokens cpanel.function=list | get data.uapi.data.0.name)" full

echo "== the uapi command"
is "root names the account" "$("$dir/uapi" --user=sestwo --output=json DomainInfo list_domains | get result.data.main_domain)" sestwo.example
has "YAML is the default" "$("$dir/uapi" --user sestwo DomainInfo list_domains)" "func: list_domains"
is "a customer acts as themselves" "$(as sesone "$dir/uapi" --output=json DomainInfo list_domains | get result.data.main_domain)" sesone.example
is "and for nobody else" "$(as sesone "$dir/uapi" --user=sestwo DomainInfo list_domains 2>&1)" "Error: only root can act for another account"
is "parameters from standard input" "$(echo '{"name":"domain"}' | as sesone "$dir/uapi" --input=json --output=json Variables get_user_information | get result.data)" '{"domain": "sesone.example"}'
has "system users are refused" "$(setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/uapi" Tokens list 2>&1)" "only active hosting accounts"
cat >"$dir/ask.py" <<'P'
import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.settimeout(5); s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n"); print(s.makefile().readline().strip())
except OSError as e: print(type(e).__name__)
P
ask() { as sesone python3 -I "$dir/ask.py" "$@"; }
op='"op":{"list_accounts":{"search":null}}}'
is "customers cannot reach the main socket" "$(ask "$PANELKEEL_SOCKET" '{"auth":"local_root",'"$op")" PermissionError
for try in "claiming root|{\"auth\":\"local_root\",$op" "listing accounts|{\"auth\":\"local_user\",$op" \
    'their own account|{"auth":"local_user","op":{"session":{"list_tokens":{"user":"sesone"}}}}' \
    'guessing passwords|{"auth":{"password":{"user":"sestwo","password":"'$p2'","service":"customer","ip":"127.0.0.1"}},"op":"privileges"}'; do
    is "no operations on the open socket: ${try%%|*}" "$(ask "$PANELKEEL_USER_SOCKET" "${try#*|}")" '{"Err":"access_denied"}'
done
is "functions on it" "$(ask "$PANELKEEL_USER_SOCKET" '{"function":{"older":false,"module":"DomainInfo","function":"list_domains","params":[]}}' | get Ok.data.main_domain)" sesone.example
is "many at once wait for each other" "$(for i in $(seq 12); do as sesone "$dir/uapi" --output=json DomainInfo list_domains | get result.status & done | tr -d '\n')" 111111111111
# In place of the program that runs functions, one that a customer has taken over.
mkdir "$dir/taken"; install -m 755 "$bin/panelkeel-broker" "$dir/taken/"
cat >"$dir/taken/panelkeel-function" <<'P'
#!/usr/bin/python3 -I
import json, os, socket, sys
s = socket.socket(fileno=0); f = s.makefile()
f.readline()
said = [os.getuid(), os.getgid(), os.getgroups(), sorted(set(os.environ) - {"LC_CTYPE"}), sorted(os.listdir("/proc/self/fd"))[:4]]
for op in [{"list_accounts": {"search": None}}, {"session": {"list_tokens": {"user": "sestwo"}}}, {"session": {"list_tokens": {"user": "sesone"}}}]:
    s.sendall(json.dumps({"run": op}).encode() + b"\n"); said.append(list(json.loads(f.readline())))
s.sendall(b'"done"\n' + json.dumps({"Ok": said}).encode() + b"\n")
P
chmod 755 "$dir/taken/panelkeel-function"
(export PANELKEEL_SOCKET=$dir/taken/b.sock PANELKEEL_USER_SOCKET=$dir/taken/u.sock PANELKEEL_STATE=$dir/taken/state/state.json; mkdir -m 700 "$dir/taken/state"
 cp "$dir/main/state/state.json" "$PANELKEEL_STATE"; exec "$dir/taken/panelkeel-broker" 2>"$dir/taken/log" 9>&-) & taken=$!; pids+=($taken)
for _ in $(seq 50); do [ -S "$dir/taken/u.sock" ] && break; sleep 0.1; done
is "a program taken over has no rights, and only the account's operations" "$(ask "$dir/taken/u.sock" '{"function":{"older":false,"module":"A","function":"b","params":[]}}')" \
    '{"Ok": ['"$nobody, $(id -g nobody)"', [], [], ["0", "1", "2", "3"], ["Err"], ["Err"], ["Ok"]]}'
kill $taken
as sesone python3 -I -c 'import socket,sys,time
all=[]
for _ in range(100):
    s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); all.append(s)
time.sleep(3)' "$PANELKEEL_USER_SOCKET" & hog=$!
sleep 1
is "one customer cannot keep others out" "$(as sestwo "$dir/uapi" --output=json DomainInfo list_domains | get result.data.main_domain)" sestwo.example
wait $hog

echo "== password changes and suspension"
alive() { code -b "$dir/jar2" "$own/execute/DomainInfo/list_domains"; }
is "the session of the form is open" "$(alive)" 200
waiting=$(link sesone)
whm passwd user=sesone password=new-secret-pass >/dev/null
is "a new password ends sessions" "$(alive)" 403
is "and unused addresses" "$(code "$waiting")" 403
again() { own=$C$(web -c "$dir/jar2" -D - -o /dev/null --data-urlencode user=sesone --data-urlencode "pass=$1" "$C/login/" | sed -n 's/\r$//; s/^location: \(.*\)\/$/\1/p'); }
again new-secret-pass; is "the new password works" "$(alive)" 200
echo 'sesone:other-secret-pass' | chpasswd --crypt-method YESCRYPT
is "a change outside the panel ends sessions too" "$(alive)" 403
again other-secret-pass; is "a yescrypt password works" "$(alive)" 200
waiting=$(link sesone)
whm suspendacct user=sesone >/dev/null
is "a suspension ends sessions" "$(alive)" 403
is "addresses" "$(code "$waiting")" 403
is "tokens" "$(code -H "$A" "$C/execute/Tokens/list")" 403
is "passwords" "$(code -u sesone:other-secret-pass "$C/execute/Tokens/list")" 403
is "single sign-on" "$(whm create_user_session user=sesone service=cpaneld | get metadata.result)" 0
has "and the command" "$(as sesone "$dir/uapi" Tokens list 2>&1)" "only active hosting accounts"
whm unsuspendacct user=sesone >/dev/null
is "old sessions stay closed afterwards" "$(alive)" 403
is "the token works again" "$(code -H "$A" "$C/execute/Tokens/list")" 200

echo "== the server's own session"
root=$(link root whostmgrd)
is "an address for the server" "${root%%/cpsess*}" "$W"
is "not on the customers' port" "$(code "${root/2087/2083}")" 403
root=$(link root whostmgrd)
web -c "$dir/jar3" -o /dev/null "$root"; base=${root%%/login/*}
is "server functions with a session" "$(web -b "$dir/jar3" "$base/json-api/listaccts?api.version=1" | get metadata.result)" 1
has "the first page" "$(web -b "$dir/jar3" "$base/")" "<dd>root</dd>"
if unshare --mount true 2>/dev/null; then
    # A second broker that sees a copy of the password file, so that the real one stays as it is.
    cp -p /etc/shadow "$dir/shadow"
    hash=$(openssl passwd -6 root-secret-pass)
    python3 - "$dir/shadow" "$hash" <<'P'
import sys
lines = [l.split(":") for l in open(sys.argv[1])]
for l in lines:
    if l[0] == "root": l[1] = sys.argv[2]
open(sys.argv[1], "w").write("".join(":".join(l) for l in lines))
P
    start second 2 unshare --mount bash -c 'mount --bind "$0" /etc/shadow && exec "$@"' "$dir/shadow"
    n=2
    is "root's password" "$(web -u root:root-secret-pass "$W/json-api/version?api.version=1" | get metadata.result)" 1
    is "a wrong one" "$(code -u root:wrong "$W/json-api/version?api.version=1")" 403
    is "root is not a customer" "$(code -u root:root-secret-pass "$C/execute/Tokens/list")" 403
    n=1
else
    echo "skip root's password: this machine does not allow mount namespaces"
fi

echo "== headers, redirects and logs"
headers=$(web -D - -o /dev/null "$C/login/")
for h in "cache-control: no-store" "referrer-policy: no-referrer" "x-content-type-options: nosniff" "x-frame-options: DENY" "content-security-policy: default-src 'none'"; do has "$h" "$headers" "$h"; done
is "2082 leads to 2083" "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code} %{redirect_url}' 'http://127.0.0.1:20821/login/?a=b')" "307 https://127.0.0.1:20831/login/?a=b"
is "2086 leads to 2087" "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code} %{redirect_url}' http://127.0.0.1:20861/)" "307 https://127.0.0.1:20871/"
is "a false host name" "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -H 'Host: evil.example/@x' http://127.0.0.1:20821/)" 400
is "a huge request" "$(head -c 600000 /dev/zero | tr '\0' a | code --data-binary @- "$C/login/")" 413
is "parameters in an unknown form" "$(code -H "$A" -H 'Content-Type: text/xml' -d '<name>x</name>' "$C/execute/Tokens/revoke")" 415
is "a JSON list instead of an object" "$(code -H "$A" -H 'Content-Type: application/json' -d '["x"]' "$C/execute/Tokens/revoke")" 415
is "a JSON object" "$(code -H "$A" -H 'Content-Type: application/json' -d '{"name":"x"}' "$C/execute/Tokens/revoke")" 200
code --interface 127.0.0.4 -H "Authorization: Basic $(printf 'x\npanelkeel-broker: FAKE LINE:y' | base64 -w0)" "$C/execute/Tokens/list" >/dev/null
is "no false lines in the log" "$(grep -c '^panelkeel-broker: FAKE' "$dir/main/broker.log" || true)" 0
for secret in "$p1" "$p2" new-secret-pass other-secret-pass root-secret-pass "$token" "$reads" "$billing" "${oneid#*:}" "${sid#*:}" "${root##*:}"; do
    if grep -rqF -- "$secret" "$dir"/{main,second}/{broker,web}.log "$dir"/{main,second}/state 2>/dev/null; then bad "secrets in logs or state" "$secret"; fi
done
ok "looked for secrets in logs and state"
[ "$(wc -l <"$dir/main/broker.log")" -gt 100 ] && ok "the log is not empty" || bad "the log is not empty" "$(cat "$dir/main/broker.log")"
[ $failed = 0 ] && echo "all checks passed" || { tail -n 30 "$dir"/main/*.log; exit 1; }
