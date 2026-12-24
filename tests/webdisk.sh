#!/bin/bash
# Uses the web disk of REAL accounts with the programs of customers, and attacks one login from the others.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/webdisk.sh [target/debug]
# Needs: litmus.
set -euo pipefail
command -v litmus >/dev/null || { echo "install litmus first" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}") users="wdone wdtwo"
# shellcheck source=tests/panel-with-web.sh
. "$(dirname "$0")/panel-with-web.sh"
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the logs"; tail -n 20 "$dir"/*.log; }
    panel_stop; rm -rf "$dir"
}
trap finish EXIT
panel_start

pw=Correct-Horse-7
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=$pw; done
one=$(getent passwd wdone | cut -d: -f6) two=$(getent passwd wdtwo | cut -d: -f6)
as wdtwo sh -c "echo TWOSECRET > $two/secret; chmod 644 $two/secret"
as wdone sh -c "echo ONESECRET > $one/secret"
# It takes the web server a moment, so the result is looked at in the end.
good "the administrator wants the newest encryption only" whm set_tweaksetting key=webdisk_tls_protocol value=TLSv1.3

echo "== the account's own login, with a program that tests servers"
(cd "$dir" && litmus -k "$disk/" wdone $pw >"$dir/litmus.out" 2>&1) || true
is "every group of its tests ran" "$(grep -c '<- summary' "$dir/litmus.out")" 5
is "without a failure" "$(grep FAIL "$dir/litmus.out" || true)" ""

echo "== a login with a folder of its own"
good "a login" uapi wdone WebDisk/add_user user=rw domain=wdone.example homedir=share password=$pw private=1
good "one that only reads" uapi wdone WebDisk/add_user user=ro domain=wdone.example homedir=share password=$pw private=1 perms=ro
bad "a login on another account's domain" uapi wdtwo WebDisk/add_user user=x domain=wdone.example homedir=x password=$pw
rw=rw@wdone.example:$pw ro=ro@wdone.example:$pw
is "the folder is the account's" "$(stat -c '%U %a' "$one/share")" "wdone 700"
echo hello >"$dir/file"
code "it writes" 201 "$rw" PUT "$disk/a.txt" -T "$dir/file"
is "as the account" "$(stat -c %U "$one/share/a.txt")" wdone
code "the other one reads" 200 "$ro" GET "$disk/a.txt"
is "the file" "$(body)" hello
lock='<lockinfo xmlns="DAV:"><lockscope><exclusive/></lockscope><locktype><write/></locktype></lockinfo>'
set='<propertyupdate xmlns="DAV:"><set><prop><x xmlns="urn:x">1</x></prop></set></propertyupdate>'
code "and may not PUT" 403 "$ro" PUT "$disk/a.txt" -T "$dir/file"
code "nor DELETE" 403 "$ro" DELETE "$disk/a.txt"
code "nor MKCOL" 403 "$ro" MKCOL "$disk/new"
code "nor PROPPATCH" 403 "$ro" PROPPATCH "$disk/a.txt" -d "$set"
code "nor LOCK" 403 "$ro" LOCK "$disk/a.txt" -d "$lock"
code "nor move away" 403 "$ro" MOVE "$disk/a.txt" -H "Destination: $disk/b.txt"
for p in /../secret /%2e%2e/secret /..%2fsecret /./../secret "/$two/secret"; do
    status=$(req "$rw" GET "$disk$p")
    if [[ "$status" == 4* ]] && ! grep -q SECRET "$dir/body"; then ok "nothing outside through $p"; else no "nothing outside through $p" "$status $(body)"; fi
done
code "nor by copying there" 400 "$rw" COPY "$disk/a.txt" -H "Destination: $disk/../a.txt"
is "nothing arrived" "$(ls "$one" | grep -c '^a.txt' || true)" 0

echo "== links that lead out"
as wdone sh -c "cd $one/share; ln -s ../secret up; ln -s $two/secret other; ln -s / root; ln -s /etc/passwd passwd; ln -s a.txt inside"
for p in /up /other /root/etc/passwd /passwd; do
    status=$(req "$rw" GET "$disk$p")
    if [[ "$status" == 4* ]] && ! grep -qE 'SECRET|root:' "$dir/body"; then ok "a link is not followed: $p"; else no "a link is not followed: $p" "$status $(body | head -c 200)"; fi
done
status=$(req "$rw" PUT "$disk/up" -T "$dir/file")
is "writing never goes through a link ($status)" "$(cat "$one/secret")" ONESECRET
status=$(req "$rw" DELETE "$disk/root")
[ -e /etc/passwd ] && ok "deleting a link deletes no more than the link ($status)"

echo "== who may sign in"
code "a wrong password" 401 rw@wdone.example:wrong PROPFIND "$disk/" -H "Depth: 0"
code "the password of another name" 401 "nobody@wdone.example:$pw" PROPFIND "$disk/" -H "Depth: 0"
code "a name of the other account" 401 "rw@wdtwo.example:$pw" PROPFIND "$disk/" -H "Depth: 0"
bad "a program of the other account does not see the logins" as wdtwo "$bin/uapi" --user=wdone WebDisk list_users
bad "nor changes one" from wdtwo WebDisk/set_password user=rw@wdone.example password=Another-Horse-8
good "a suspension" whm suspendacct user=wdone
code "ends it" 401 "$rw" GET "$disk/a.txt"
good "the suspension is over" whm unsuspendacct user=wdone
code "and so does nothing else" 200 "$rw" GET "$disk/a.txt"

echo "== locks"
code "the first one locks" 200 "$rw" LOCK "$disk/a.txt" -H 'Content-Type: text/xml' -d "$lock"
token=$(grep -i '^lock-token:' "$dir/head" | tr -d '\r' | cut -d' ' -f2)
code "another program with this login does not write then" 423 "$rw" PUT "$disk/a.txt" -T "$dir/file"
code "the first one does" 204 "$rw" PUT "$disk/a.txt" -T "$dir/file" -H "If: ($token)"
code "and unlocks" 204 "$rw" UNLOCK "$disk/a.txt" -H "Lock-Token: $token"
code "then the other writes" 204 "$rw" PUT "$disk/a.txt" -T "$dir/file"

echo "== without encryption"
code "the password is not wanted" 401 "$rw" GET "$plain/a.txt"
ask=$(grep -i '^www-authenticate' "$dir/head")
has "only a digest of it" "$ask" Digest; hasnt "never the password" "$ask" Basic
code "and that is off at first" 401 "$rw" GET "$plain/a.txt" --digest
good "switched on" uapi wdone WebDisk/set_digest_auth login=rw@wdone.example enabledigest=1 password=$pw
code "it opens" 200 "$rw" GET "$plain/a.txt" --digest
code "but not with a wrong one" 401 rw@wdone.example:wrong GET "$plain/a.txt" --digest
cat > "$dir/again.py" <<'P'
# Signs one request, and sends it twice, as somebody would who listens.
import hashlib, re, sys, urllib.request, urllib.error
base, login, password = sys.argv[1:]
md5 = lambda t: hashlib.md5(t.encode()).hexdigest()
def get(path, headers={}):
    try: return urllib.request.urlopen(urllib.request.Request(base + path, headers=headers)).status, ""
    except urllib.error.HTTPError as e: return e.code, e.headers.get("WWW-Authenticate", "")
ask = dict(re.findall(r'(\w+)="([^"]*)"', get("/a.txt")[1]))
a1, a2 = md5(f"{login}:{ask['realm']}:{password}"), md5("GET:/a.txt")
answer = md5(f"{a1}:{ask['nonce']}:00000001:abc:auth:{a2}")
head = {"Authorization": f'Digest username="{login}", realm="{ask["realm"]}", nonce="{ask["nonce"]}", uri="/a.txt", qop=auth, nc=00000001, cnonce="abc", response="{answer}"'}
print(get("/a.txt", head)[0], get("/a.txt", head)[0], get("/other.txt", head)[0])
P
is "a request that somebody heard is worth nothing" "$(python3 -I "$dir/again.py" "$plain" rw@wdone.example $pw)" "200 401 401"
bad "for the own login it takes the password" uapi wdone Passwd/set_digest_auth enabledigest=1 password=wrong
good "with it, it is on" uapi wdone Passwd/set_digest_auth enabledigest=1 password=$pw
code "and opens the home folder" 200 "wdone:$pw" GET "$plain/share/a.txt" --digest
is "the administrator sees it" "$(whm has_digest_auth user=wdone)" '{"digestauth": 1}'
good "a new password" whm passwd user=wdone password=Another-Horse-8
is "ends it" "$(whm has_digest_auth user=wdone)" '{"digestauth": 0}'
code "for the old password" 401 "wdone:$pw" GET "$plain/share/a.txt" --digest
is "no password is in a log or in the state" "$(grep -lE "$pw|Another-Horse" "$dir"/*.log "$dir"/state/* || true)" ""

echo "== changes and the end"
good "a new folder" uapi wdone WebDisk/set_homedir user=rw@wdone.example homedir=second
code "counts at once" 404 "$rw" GET "$disk/a.txt"
good "deleted with its folder" uapi wdone WebDisk/delete_user user=rw@wdone.example destroy=1
code "nobody signs in" 401 "$rw" GET "$disk/"
is "the folder is gone, the other one is not" "$([ -e "$one/second" ] && echo there) $([ -e "$one/share/a.txt" ] && echo there)" " there"
for _ in $(seq 20); do curl -sk --tls-max 1.2 -o /dev/null "$disk/" || break; sleep 1; done
bad "the older encryption is refused now" curl -sSk --tls-max 1.2 -o /dev/null "$disk/"
good "the newest one works" curl -sSk --tlsv1.3 -o /dev/null "$disk/"
good "the panel itself keeps both" curl -sSk --tls-max 1.2 -o /dev/null "$customer/login/"
exit $failed
