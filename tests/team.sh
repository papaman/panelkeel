#!/bin/bash
# Lets others into a REAL account as team users and as users of its services, and tries to get further than they may.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/team.sh [target/debug]
# Needs what deploy/setup/50-mail.sh installs.
set -euo pipefail
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
own_dns "$0" "$@"
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}") users="tmone tmtwo"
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
good "the history is on" whm set_tweaksetting key=enable_api_log value=1
one=$(getent passwd tmone | cut -d: -f6)
good "a mailbox of the account" uapi tmone Email/add_pop email=info@tmone.example password=$pw

# sign_in LOGIN PASSWORD: a session as a browser has it. In files, because the checks run it in a shell of their own.
sign_in() {
    curl -sk -D "$dir/head" -o "$dir/body" --data-urlencode "user=$1" --data-urlencode "pass=$2" "$customer/login/"
    sed -n 's/^set-cookie: \([^;]*\);.*/\1/ip' "$dir/head" | tr -d '\r' >"$dir/id"; sed -n 's/^location: \/\(cpsess[0-9]*\).*/\1/ip' "$dir/head" | tr -d '\r' >"$dir/token"
    [ -s "$dir/token" ]
}
# With that session: call MODULE/FUNCTION key=value..., and page PATH, which prints the status.
call() { local f=$1 all=(); shift; for p in "$@"; do all+=(--data-urlencode "$p"); done; curl -sk -X POST -H "Cookie: $(cat "$dir/id")" "${all[@]}" "$customer/$(cat "$dir/token")/execute/$f" | answer; }
page() { curl -sk -o "$dir/body" -w '%{http_code}' -H "Cookie: $(cat "$dir/id")" "$customer/$(cat "$dir/token")/$1"; }
# With the password in each request, as programs do it.
basic() { local l=$1 f=$2 all=(); shift 2; for p in "$@"; do all+=(--data-urlencode "$p"); done; curl -sk -X POST -u "$l" "${all[@]}" "$customer/execute/$f" | answer; }

echo "== the owner makes a user"
good "one for email" uapi tmone Team/add_team_user user=dana password=$pw email1=box@tmtwo.example roles=email notes=PRIVATENOTE services.webdisk.enabled=1 services.webdisk.homedir=dana
bad "no role that does not exist" uapi tmone Team/add_team_user user=eve password=$pw email1=box@tmtwo.example roles=root
bad "a program of the account makes none" from tmone Team/add_team_user user=eve password=$pw email1=box@tmtwo.example roles=admin
bad "nor changes one" from tmone Team/set_password user=dana password=Another-Horse-8
bad "the other account sees nothing" as tmtwo "$bin/uapi" --user=tmone Team list_team
good "but its own empty team" uapi tmtwo Team/list_team
bad "and changes nothing here" uapi tmtwo Team/remove_team_user user=dana

echo "== what an email user can and cannot do"
bad "a wrong password" sign_in dana@tmone.example wrong
bad "the name without a domain" sign_in dana $pw
bad "on the other account's domain" sign_in dana@tmtwo.example $pw
good "sign in" sign_in dana@tmone.example $pw
is "the first page" "$(page '')" 200
has "with the own name" "$(body)" dana@tmone.example; has "and mailboxes" "$(body)" "/mailboxes\""
for s in team users files databases tokens calendars; do hasnt "without $s" "$(body)" "/$s\""; done
has "it works in the account" "$(call Email/list_pops)" info@tmone.example
good "and changes what the role opens" call Email/add_forwarder domain=tmone.example email=x fwdopt=fwd fwdemail=box@tmtwo.example
hasnt "the owner's notes stay with the owner" "$(call PanelKeelTeam/get_me)" PRIVATENOTE
while read -r f params; do
    # shellcheck disable=SC2086
    has "no $f" "$(call "$f" $params || true)" "Your role does not open this"
done <<'L'
Team/list_team
Team/add_roles user=dana role=admin
Team/set_password user=dana password=Another-Horse-8
Team/add_team_user user=eve password=Another-Horse-8 email1=x@tmtwo.example roles=admin
UserManager/list_users
UserManager/create_user username=eve domain=tmone.example password=Another-Horse-8
PanelKeelTeam/get_history
WebDisk/list_users
WebDisk/add_user user=eve domain=tmone.example homedir=/ password=Another-Horse-8
Passwd/set_digest_auth enabledigest=1 password=Correct-Horse-7
CPDAVD/list_users
CCS/list_users
Fileman/list_files dir=/
Fileman/save_file_content dir=public_html file=x.php content=x
Ftp/add_ftp user=eve pass=Another-Horse-8
Mysql/create_database name=tmone_x
Tokens/create_full_access name=x
SSL/list_keys
Backup/fullbackup_to_homedir
SubDomain/addsubdomain domain=x rootdomain=tmone.example
LangPHP/php_set_vhost_versions version=ea-php83 vhost=tmone.example
L
older() { curl -sk -H "Cookie: $(cat "$dir/id")" "$customer/$(cat "$dir/token")/json-api/cpanel?cpanel_jsonapi_apiversion=2&cpanel_jsonapi_module=$1&cpanel_jsonapi_func=$2&$3" ; }
for f in "Cron add_line command=id&minute=1&hour=1&day=1&month=1&weekday=1" "WebDisk listwebdisks " "Fileman listfiles dir=/"; do
    # shellcheck disable=SC2086
    set -- $f; out=$(older "$1" "$2" "${3:-}"); if grep -qE '"result": ?1|TWOSECRET|public_html' <<<"$out"; then no "nor the older $1::$2" "$out"; else ok "nor the older $1::$2"; fi
done
is "no download of the account" "$(page 'download?backup=home&domain=tmone.example')" 404
is "no upload" "$(curl -sk -o /dev/null -w '%{http_code}' -H "Cookie: $(cat "$dir/id")" -F dir=/public_html -F "file-1=@$dir/cert.pem;filename=up.txt" "$customer/$(cat "$dir/token")/execute/Fileman/upload_files" >/dev/null; ls "$one/public_html" | grep -c up.txt || true)" 0
status=$(page '3rdparty/adminer/index.php'); if [ "$status" = 200 ] || grep -qi 'location: .*adminer' "$dir/head"; then no "no web tool for databases" "$status"; else ok "no web tool for databases ($status)"; fi
bad "not in server management" curl -skf -u "dana@tmone.example:$pw" "https://127.0.0.1:20874/json-api/listaccts?api.version=1"

echo "== programs with the password"
has "the functions are the account's" "$(basic "dana@tmone.example:$pw" Email/list_pops)" info@tmone.example
bad "with the same limits" basic "dana@tmone.example:$pw" Team/list_team
bad "and only with the right password" basic dana@tmone.example:wrong Email/list_pops

echo "== a role more"
good "the owner adds databases" uapi tmone Team/set_roles user=dana role=database
bad "email is closed at once, in the open session" call Email/list_pops
bad "still no users" call Team/list_team
good "the administrator role" uapi tmone Team/set_roles user=dana role=admin
good "opens files" call Fileman/list_files dir=/
for f in Team/list_team UserManager/list_users CPDAVD/list_users "Team/set_roles user=dana role=admin" PanelKeelTeam/get_history; do
    # shellcheck disable=SC2086
    has "but never ${f% *}" "$(call $f || true)" "Your role does not open this"
done
made=$(call Tokens/create_full_access name=mine | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
tokened() { curl -sk -H "Authorization: cpanel $1:$made" "$customer/execute/$2" | answer; }
good "it works for the user" tokened dana@tmone.example Fileman/list_files?dir=/
bad "never for the team" tokened dana@tmone.example Team/list_team
bad "nor under the name of the account" tokened tmone Team/list_team

echo "== the service that belongs to the user"
code "the web disk has the same password" 207 "dana@tmone.example:$pw" PROPFIND "$disk/" -H 'Depth: 0'
is "in its own folder" "$(stat -c %U "$one/dana")" tmone
good "a new password" uapi tmone Team/set_password user=dana password=Another-Horse-8
code "is the web disk's too" 207 "dana@tmone.example:Another-Horse-8" PROPFIND "$disk/" -H 'Depth: 0'
code "instead of the old one" 401 "dana@tmone.example:$pw" PROPFIND "$disk/" -H 'Depth: 0'
bad "and ends the session" call Fileman/list_files dir=/
bad "and the old password" sign_in dana@tmone.example $pw

echo "== suspension, expiry and the end"
good "sign in" sign_in dana@tmone.example Another-Horse-8
good "suspended" uapi tmone Team/suspend_team_user user=dana reason=leave
bad "the session is over" call Fileman/list_files dir=/
bad "so is the password" sign_in dana@tmone.example Another-Horse-8
bad "so is the token" tokened dana@tmone.example Fileman/list_files?dir=/
code "so is the web disk" 401 "dana@tmone.example:Another-Horse-8" PROPFIND "$disk/" -H 'Depth: 0'
good "no longer" uapi tmone Team/reinstate_team_user user=dana
good "sign in again" sign_in dana@tmone.example Another-Horse-8
good "until a moment from now" uapi tmone Team/set_expire user=dana date=$(($(date +%s) + 2))
sleep 3
bad "then the session is over" call Fileman/list_files dir=/
bad "and the password" sign_in dana@tmone.example Another-Horse-8
good "without an end" uapi tmone Team/cancel_expire user=dana
good "the account is suspended" whm suspendacct user=tmone
bad "nobody of the team signs in" sign_in dana@tmone.example Another-Horse-8
good "it is back" whm unsuspendacct user=tmone
has "the owner reads what was done" "$(uapi tmone PanelKeelTeam/get_history)" "Email::add_forwarder"
hasnt "without passwords" "$(uapi tmone PanelKeelTeam/get_history)" Horse

echo "== a link instead of a password"
good "a mailbox elsewhere" uapi tmtwo Email/add_pop email=box@tmtwo.example password=$pw
sleep 1.5
good "the user gets a message" uapi tmone Team/add_team_user user=link activation_email=1 email1=box@tmtwo.example roles=web
bad "without a password nobody signs in" sign_in link@tmone.example ""
letter=
for _ in $(seq 100); do letter=$(grep -rl setpassword "$(getent passwd tmtwo | cut -d: -f6)/mail" 2>/dev/null | head -1) && [ -n "$letter" ] && break; sleep 0.2; done
at=$(grep -o '/setpassword?[^ ]*' "$letter" | tr -d '\r' | head -1 || true); code=${at##*code=}
[ -n "$code" ] && ok "with a link" || no "with a link" "$letter"
is "it opens" "$(curl -sk -o "$dir/body" -w '%{http_code}' "$customer$at")" 200
has "for this user" "$(body)" link@tmone.example
is "another code does not" "$(curl -sk -o /dev/null -w '%{http_code}' "$customer/setpassword?user=link@tmone.example&code=x")" 403
is "nor another user" "$(curl -sk -o /dev/null -w '%{http_code}' "$customer/setpassword?user=dana@tmone.example&code=$code")" 403
set_it() { curl -sk -o "$dir/body" -w '%{http_code}' "$@" --data-urlencode user=link@tmone.example --data-urlencode "code=$code" "$customer/setpassword"; }
is "two different passwords" "$(set_it -d pass=Third-Horse-99 -d again=x)" 400
is "from another site" "$(set_it -H 'Sec-Fetch-Site: cross-site' -d pass=Third-Horse-99 -d again=Third-Horse-99)" 403
is "a new password" "$(set_it -d pass=Third-Horse-99 -d again=Third-Horse-99)" 200
is "once" "$(set_it -d pass=Fourth-Horse-99 -d again=Fourth-Horse-99)" 403
good "it is the password now" sign_in link@tmone.example Third-Horse-99
good "a user with it" uapi tmone Team/remove_team_user user=link
bad "is gone at once" call PanelKeelTeam/get_me

echo "== users of services"
good "a user with a mailbox and a web disk" uapi tmone UserManager/create_user username=sam domain=tmone.example password=$pw services.email.enabled=1 services.webdisk.enabled=1
code "the web disk opens" 207 "sam@tmone.example:$pw" PROPFIND "$disk/" -H 'Depth: 0'
code "and the calendar of the mailbox" 207 "sam@tmone.example:$pw" PROPFIND "$calendars/" -H 'Depth: 0'
bad "the panel does not" sign_in sam@tmone.example $pw
bad "a program of the account makes none" from tmone UserManager/create_user username=max domain=tmone.example password=$pw
bad "the other account does not delete one" uapi tmtwo UserManager/delete_user username=sam domain=tmone.example
good "one new password for both" uapi tmone UserManager/edit_user username=sam domain=tmone.example password=Another-Horse-8
code "here" 207 "sam@tmone.example:Another-Horse-8" PROPFIND "$disk/" -H 'Depth: 0'
code "and here" 207 "sam@tmone.example:Another-Horse-8" PROPFIND "$calendars/" -H 'Depth: 0'
good "deleted" uapi tmone UserManager/delete_user username=sam domain=tmone.example
code "both are gone" 401 "sam@tmone.example:Another-Horse-8" PROPFIND "$disk/" -H 'Depth: 0'
hasnt "the mailbox too" "$(uapi tmone Email/list_pops)" sam@
is "no password or code is in a log or in the state" "$(grep -lE "Horse|${code:-nocode}" "$dir"/broker.log "$dir"/web.log "$dir"/state/* || true)" ""
good "the account goes" whm removeacct username=tmone
hasnt "with its team" "$(cat "$dir/state/state.json")" dana
bad "nobody signs in" sign_in dana@tmone.example Another-Horse-8
exit $failed
