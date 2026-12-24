#!/bin/bash
# Signs in to a protected folder of a REAL website from many places, and looks at what becomes of the visitor.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/leech.sh [target/debug]
# Needs Apache as in websites.sh, and curl.
set -euo pipefail
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}") users="lpone lptwo"
# shellcheck source=tests/panel-with-web.sh
. "$(dirname "$0")/panel-with-web.sh"
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the log"; tail -n 20 "$dir/broker.log"; }
    panel_stop; rm -rf "$dir"
}
trap finish EXIT
export PANELKEEL_COUNT_SECONDS=1
panel_start
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=Correct-Horse-7; done
one=/home/lpone club=/home/lpone/public_html/club
as lpone sh -c "mkdir -p $club/deep; echo INSIDE >$club/index.html; echo DEEP >$club/deep/index.html; echo SORRY >$one/public_html/sorry.html
    printf 'RewriteEngine On\nRewriteRule ^club/old\$ /club/deep/ [R=302,L]\n' >$one/public_html/.htaccess"
watch() { uapi lpone "PanelKeelFiles/$1_leech_protection" dir=public_html/club "${@:2}"; }
# visit PLACE VISITOR PATH: from an address of its own, and says the code, where it leads, and the text.
visit() { curl -s --noproxy '*' -m 10 --interface "127.0.0.$1" -u "$2" -H 'Host: lpone.example' -w ' %{http_code} %{redirect_url}' "http://127.0.0.1$3" | tr -s ' \n' ' ' | sed 's/ $//'; }
from_many() { local u=$1 p=$2; shift 2; for n in "$@"; do visit "$n" "$u" "$p" >/dev/null; done; }
# Waits for the next count.
comes() { for _ in $(seq 50); do [[ "$(watch get)" != *"$2"* ]] || { ok "$1"; return; }; sleep 0.2; done; no "$1" "$(watch get)"; }
visitor() { uapi lpone DirectoryPrivacy/add_user dir=public_html/club user="$1" password="$2"; }

bad "a folder without a password" watch set logins=2 action=close
good "protect it" uapi lpone DirectoryPrivacy/configure_directory_protection dir=public_html/club enabled=1 authname=Club
for v in ann ben cat; do good "visitor $v" visitor $v first-Secret-5; done
good "watch it" watch set logins=3 action=close
is "one place" "$(visit 10 ann:first-Secret-5 /club/)" "INSIDE 200"
from_many ann:first-Secret-5 /club/ 10 11 12 10 11 12
from_many ben:wrong /club/ 20 21 22 23 24 25
from_many cat:first-Secret-5 /sorry.html 20 21 22 23 24 25
sleep 2.5
has "three places, wrong passwords and other pages do not matter" "$(watch get)" '"closed": []'
visit 13 ann:first-Secret-5 /club/deep/ >/dev/null
comes "a fourth one closes the password" '"closed": ["ann"]'
has "it no longer works" "$(visit 10 ann:first-Secret-5 /club/)" " 401"
is "others still get in" "$(visit 10 ben:first-Secret-5 /club/)" "INSIDE 200"
good "a new password" visitor ann second-Secret-5
is "works" "$(visit 10 ann:second-Secret-5 /club/)" "INSIDE 200"
sleep 2.5
has "and nothing from before counts" "$(watch get)" '"closed": []'

both() { cat $club/.htaccess $one/public_html/.htaccess; }
before=$(both)
good "send them away instead" watch set logins=3 action=redirect url='http://lpone.example/sorry.html?a=%2520$1'
from_many ben:first-Secret-5 /club/ 10 11 12 13
comes "too many places" '"user": "ben"'
has "sent away" "$(visit 10 ben:first-Secret-5 /club/)" '302 http://lpone.example/sorry.html?a=%20$1'
has "in deeper folders too" "$(visit 10 ben:first-Secret-5 /club/deep/)" "302 http://lpone.example/sorry.html"
is "others are not" "$(visit 10 cat:first-Secret-5 /club/)" "INSIDE 200"
has "the rules of the folder above still hold" "$(visit 10 cat:first-Secret-5 /club/old)" "302 http://lpone.example/club/deep/"
has "nobody without a password" "$(visit 10 x:x /club/)" " 401"
# As if two hours had passed, without the panel.
as lpone sed -i -E 's/<[0-9]{14}/<20200101000000/' $one/public_html/.htaccess
is "after its time, the line does nothing" "$(visit 10 ben:first-Secret-5 /club/)" "INSIDE 200"
as lpone sh -c "printf 'RewriteEngine On\nRewriteRule ^mine\$ /club/deep/ [R=302,L]\n' >>$club/.htaccess"; before=$(cat $club/.htaccess)
good "rules in the folder itself" watch set logins=3 action=redirect url=http://lpone.example/sorry.html
from_many cat:first-Secret-5 /club/ 10 11 12 13
comes "too many places again" '"user": "cat"'
has "sent away too" "$(visit 10 cat:first-Secret-5 /club/)" '302 http://lpone.example/sorry.html'
has "its own rules hold" "$(visit 10 ben:first-Secret-5 /club/mine)" '302 http://lpone.example/club/deep/'
good "stop watching" watch delete
is "nothing is left in the file" "$(cat $club/.htaccess)" "$before"
hasnt "nor in the folder above" "$(both)" PanelKeel

echo "--- attacks"
good "watch again" watch set logins=1 action=close
ln -sfn /home/lptwo/public_html $one/public_html/away
for d in away ../lptwo /etc ../../etc; do bad "a folder elsewhere: $d" uapi lpone PanelKeelFiles/set_leech_protection dir="public_html/$d" logins=1 action=close; done
bad "a second line in the address" watch set logins=1 action=redirect "url=http://x.example/
Require all granted"
# The list of passwords becomes a link to somebody else's while visitors come.
echo 'ann:theirs' >/home/lptwo/list; chown lptwo: /home/lptwo/list; chmod 666 /home/lptwo/list
as lpone sh -c "cp $one/.htpasswds/public_html/club/passwd $one/kept; ln -sf /home/lptwo/list $one/.htpasswds/public_html/club/passwd"
from_many ann:second-Secret-5 /club/ 30 31 32
sleep 2.5
is "their list did not change" "$(cat /home/lptwo/list)" "ann:theirs"
exit $failed
