#!/bin/bash
# Moves REAL accounts to another disk, makes demo accounts, reads logs, closes websites, writes to customers,
# changes root's password (and puts the old one back), and attacks all of that from another account.
# Then uses the screens for it in a real browser.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/accounts.sh [target/debug]
# Needs Chrome, Node, a running PHP, Apache, pure-ftpd and what deploy/setup/50-mail.sh installs. PUPPETEER as in screens.sh.
# SCREENS=no leaves the browser out. SHOTS=folder saves a picture of every screen.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
for program in pure-ftpd curl exim4; do command -v $program >/dev/null || { echo "$program is missing" >&2; exit 1; }; done
export PUPPETEER=${PUPPETEER:-/tmp/panelkeel-test-tools}
[ "${SCREENS:-}" = no ] || [ -d "$PUPPETEER/node_modules/axe-core" ] || (mkdir -p "$PUPPETEER"; cd "$PUPPETEER"; npm init -y >/dev/null; npm install --silent puppeteer-core axe-core jsqr)
# Before `own_dns`, so that Apache, which runs outside of what that makes, sees the disk too.
if [ "${PANELKEEL_OWN_DNS:-}" != $$ ]; then
    [ ! -e /home2 ] || { echo "/home2 already exists" >&2; exit 1; }
    mkdir /home2; mount -t tmpfs -o size=200m,mode=755 tmpfs /home2
fi
own_dns "$0" "$@"
# Here and where the test was started.
no_disk() { umount -l /home2; nsenter --mount=/proc/$PPID/ns/mnt umount /home2; rmdir /home2; }
trap no_disk EXIT
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
here=$(realpath "$(dirname "$0")")
# The screens call accsub accnew for a moment.
users="accone acctwo accsub accres accnew"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
[ ! -e /var/log/panelkeel-ftp ] || { echo "/var/log/panelkeel-ftp already exists" >&2; exit 1; }
! pgrep -x pure-ftpd >/dev/null || { echo "an FTP server is running already" >&2; exit 1; }
mail_is_free
dir=$(mktemp -d); chmod 755 "$dir"
pids=()
# The test sets another one.
root_password=$(getent shadow root | cut -d: -f2)
finish() {
    local status=$?
    usermod -p "$root_password" root
    [ $status = 0 ] || { echo "--- the logs"; tail -n 25 "$dir"/*.log; } >&2 || true
    for u in accone acctwo accsub accres accnew; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || { kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; }
    mail_stop; stop_gate
    for u in $users; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
        [ ! -L /home/$u ] || rm -f /home/$u
    done
    no_disk || true
    rm -rf /var/log/panelkeel-ftp /var/lib/panelkeel-pages/acc* "$dir"
    rm -f /var/cpanel/news/global-news; rmdir /var/cpanel/news /var/cpanel 2>/dev/null || true
    apache2ctl graceful 9>&- >/dev/null 2>&1 || true
}
# shellcheck source=tests/gate.sh
. "$here/gate.sh"
trap finish EXIT
apache2ctl graceful 9>&- 2>/dev/null; sleep 1

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
(umask 077; cat "$dir/key.pem" "$dir/cert.pem" > "$dir/ftp.pem")
nobody=$(id -u nobody); chown nobody "$dir/key.pem"
install -m 755 "$bin"/{panelkeel-broker,panelkeel-function,panelkeel-files,panelkeel-web,whmapi1,uapi} "$dir/"
bin=$dir
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_WEB_UID=$nobody
export PANELKEEL_SHARED_IP=127.0.0.1 PANELKEEL_COUNT_SECONDS=2 PANELKEEL_FTP_PORT=20021 PANELKEEL_FTP_PID=$dir/ftp.pid
mail_start
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
env PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20833 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20873 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20823 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20863 PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20853 \
    PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20963 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20953 \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & pids+=($!)
for _ in $(seq 100); do [ -S "$PANELKEEL_USER_SOCKET" ] && (exec 3<>/dev/tcp/127.0.0.1/20873) 2>/dev/null && break; sleep 0.1; done
# The options of the real FTP service, with places of our own. Its log is where the panel looks for it.
options=$(sed -n 's/^ExecStart=//p' "$here/../deploy/panelkeel-ftp.service")
options=${options/\/run\/panelkeel\/ftp.sock/$dir/ftp.sock}
options=${options/\/etc\/panelkeel\/ftp.pem/$dir/ftp.pem}
options=${options/\/run\/pure-ftpd\/pure-ftpd.pid/$dir/ftp.pid}
install -d -m 0700 /var/log/panelkeel-ftp; mkdir -p /run/pure-ftpd
# shellcheck disable=SC2086
$options -S 127.0.0.1,20021 >"$dir/ftp.log" 2>&1 9>&- & pids+=($!)

failed=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1: ${2:-}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [${2:0:600}], wanted [$3] in it"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "[$3] is in [${2:0:600}]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
whm() { "$bin/whmapi1" --output=json "$@" | python3 -I -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["reason"]); sys.exit(1-m["result"])'; }
# get EXPRESSION FUNCTION [PARAMETER...]: a part of the answer.
get() { local e=$1; shift; "$bin/whmapi1" --output=json "$@" | python3 -I -c 'import json,sys; d=json.load(sys.stdin)["data"]; print(eval(sys.argv[1]))' "$e"; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }
site() { curl -s --noproxy '*' --max-time 10 -H "Host: $1" "http://127.0.0.1$2"; }
ftp() { local l=$1 p=$2 path=$3; shift 3; curl -sS --noproxy '*' --max-time 20 --path-as-is -u "$l:$p" "ftp://127.0.0.1:20021/$path" "$@"; }
imap() { curl -sS --noproxy '*' -k --max-time 20 -u "$1:$2" "imaps://127.0.0.1:$imaps/" 2>&1; }
# Signs in as a browser does. Sets $cookie and $token.
enter() {
    local answer; answer=$(curl -si --noproxy '*' --cacert "$dir/cert.pem" --data-urlencode "user=$2" --data-urlencode "pass=$3" "https://localhost:$1/login/")
    cookie=$(sed -n 's/^set-cookie: \([^;]*\).*/\1/Ip' <<<"$answer"); token=$(sed -n 's|^location: /\([^/]*\)/.*|\1|Ip' <<<"$answer" | tr -d '\r')
}
web() { local port=$1 path=$2; shift 2; curl -s --noproxy '*' --cacert "$dir/cert.pem" -H "Cookie: $cookie" "$@" "https://localhost:$port/$token/$path"; }
later() { local wanted=$1; shift; for _ in $(seq 60); do [[ "$("$@")" == *"$wanted"* ]] && return; sleep 0.5; done; }
P=first-long-pass-1

good "an account" whm createacct username=accone domain=accone.example password=$P contactemail=accone@accone.example
good "a reseller" whm createacct username=accres domain=accres.example password=$P reseller=1
good "a customer of the reseller" whm createacct username=accsub domain=accsub.example password=$P owner=accres contactemail=sub@accone.example
good "another account, on the second disk" whm createacct username=acctwo domain=acctwo.example password=$P homedir=/home2/acctwo
is "its folder is there" "$(getent passwd acctwo | cut -d: -f6)" /home2/acctwo
is "its files belong to it" "$(stat -c '%U %a' /home2/acctwo /home2/acctwo/public_html | tr '\n' ' ')" "acctwo 710 acctwo 750 "
whm setacls reseller=accres acl-list-accts=1 acl-acct-summary=1 acl-manage-styles=1 acl-public-contact=1 acl-news=1 acl-passwd=1 acl-demo-setup=1 acl-show-bandwidth=1 acl-limit-bandwidth=1 acl-edit-account=1 acl-suspend-acct=1 acl-cpanel-api=1 >/dev/null

echo "== a move, with traps in the home directory"
one=/home/accone
echo 'mine' | as accone tee $one/public_html/index.html >/dev/null
echo '<?php echo posix_getpwuid(posix_geteuid())["name"], " ", __DIR__;' | as accone tee $one/public_html/who.php >/dev/null
as accone sh -c "cd $one && ln -s /etc/shadow secrets && ln -s /home2/acctwo other && ln -s /etc system && mkfifo pipe && ln public_html/index.html twice && touch -- 'a
b' '-rf' && mkdir -p deep/er && chmod 700 deep"
echo 'theirs' | as acctwo tee /home2/acctwo/private.txt >/dev/null
good "the other account cannot be read before" bash -c "! setpriv --reuid $(id -u accone) --regid $(id -g accone) --clear-groups cat /home2/acctwo/private.txt 2>/dev/null"
# Exchanges a folder of its own for a link, over and over, while the server copies.
as accone sh -c "cd $one && mkdir swap && while :; do mv swap was && ln -s /etc swap; rm -f swap; mv was swap; done" >/dev/null 2>&1 & swapper=$!
whm panelkeel_move_home user=accone root=/home2 > "$dir/move.txt" 2>&1 && ok "the account moves while it changes its files" || {
    # Files that vanish during the copy may stop it. Then nothing has changed, and a second try works.
    is "a move that fails leaves the account where it was" "$(getent passwd accone | cut -d: -f6)" $one
    has "and at work" "$(site accone.example /)" mine
    kill $swapper 2>/dev/null || true; pkill -KILL -U "$(id -u accone)" || true
    good "the account moves" whm panelkeel_move_home user=accone root=/home2
}
kill $swapper 2>/dev/null || true; pkill -KILL -U "$(id -u accone)" || true
new=/home2/accone
is "it lives there" "$(getent passwd accone | cut -d: -f6)" $new
is "the old place is a link" "$(readlink $one)" $new
is "of root" "$(stat -c %U $one)" root
is "links stayed links" "$(readlink $new/secrets) $(readlink $new/other) $(readlink $new/system)" "/etc/shadow /home2/acctwo /etc"
is "nothing in it belongs to anyone else" "$(find $new ! -user accone | head -3)" ""
is "modes stayed" "$(stat -c '%a' $new $new/deep $new/public_html | tr '\n' ' ')" "710 700 750 "
is "strange names too" "$(cd $new && ls -d -- -rf 'a
b' | tr '\n' ' ')" "-rf a b "
is "nothing is left of the copy" "$(find /home /home2 -maxdepth 1 -name '*panelkeel*' -o -maxdepth 1 -name '.*accone*' | head)" ""
is "the system's files are as before" "$(stat -c '%U %a' /etc /etc/shadow | tr '\n' ' ')" "$(stat -c '%U %a' /etc | tr '\n' ' ')root $(stat -c %a /etc/shadow) "
later mine site accone.example /
has "the website works" "$(site accone.example /)" mine
later accone site accone.example /who.php
is "PHP runs there as the account" "$(site accone.example /who.php)" "accone $new/public_html"
lacks "and reads no other account" "$(echo '<?php echo @file_get_contents("/home2/acctwo/private.txt");' | as accone tee $new/public_html/r.php >/dev/null; site accone.example /r.php)" theirs
has "accounts say where they are" "$(get '[a["partition"] for a in d["acct"] if a["user"]=="accone"]' listaccts)" home2
bad "a place that is no disk" whm panelkeel_move_home user=accone root=/tmp
bad "nor a way around it" whm panelkeel_move_home user=accone root=/home2/../etc
good "and back" whm panelkeel_move_home user=accone root=/home
is "a folder again" "$(stat -c '%F %U' $one)" "directory accone"
is "on the second disk stays only a link" "$(readlink /home2/accone)" $one

echo "== logs to download"
"$bin/uapi" --user=accone Ftp add_ftp user=web domain=accone.example "pass=$P" homedir=public_html >/dev/null
echo x > "$dir/file"
good "an upload" ftp web@accone.example $P up.txt -T "$dir/file"
good "one with a name that looks like a line of another account" ftp acctwo $P "public_html/x%201.2.3.4%20-%20accone%20%5Bforged%5D" -T "$dir/file"
site accone.example /visit-one >/dev/null; site acctwo.example /visit-two >/dev/null; site accsub.example / >/dev/null
cookie=none token=cpsess1234567890
is "nobody gets a log without signing in" "$(web 20873 'log-file?account=accone' -o /dev/null -w '%{http_code}')" 303
usermod -p "$(openssl passwd -6 root-old-pass-1)" root
enter 20873 root root-old-pass-1
later up.txt sh -c "cat /var/log/panelkeel-ftp/transfers.log"
log=$(web 20873 'log-file?account=accone' | gunzip)
has "the FTP log" "$log" up.txt
lacks "without lines of others" "$log" acctwo
lacks "or lines that a file name forged" "$log" forged
log=$(web 20873 'log-file?account=accone&domain=accone.example' | gunzip)
has "the visitors" "$log" visit-one
lacks "of this website only" "$log" visit-two
is "not another account's website" "$(web 20873 'log-file?account=accone&domain=acctwo.example' -o /dev/null -w '%{http_code}')" 404
is "nor a file" "$(web 20873 'log-file?account=accone&domain=../../etc/passwd' -o /dev/null -w '%{http_code}')" 404
is "not from another site" "$(web 20873 'log-file?account=accone' -H 'Sec-Fetch-Site: cross-site' -o /dev/null -w '%{http_code}')" 403
enter 20873 accres $P
is "a reseller gets those of customers" "$(web 20873 'log-file?account=accsub' -o /dev/null -w '%{http_code}')" 200
is "and of nobody else" "$(web 20873 'log-file?account=accone' -o /dev/null -w '%{http_code}')" 404

echo "== a demo account"
enter 20833 acctwo $P; before="$cookie $token"
good "turn it into one" whm panelkeel_set_demo user=acctwo demo=1
read -r cookie token <<<"$before"
is "who was signed in is out" "$(web 20833 '' -o /dev/null -w '%{http_code}')" 303
bad "no FTP" ftp acctwo $P ""
has "no mailbox" "$(imap acctwo $P)" "denied"
has "no shell" "$(getent passwd acctwo | cut -d: -f7)" nologin
enter 20833 acctwo $P
has "the panel opens and says what it is" "$(web 20833 '')" "This is a demo"
has "it shows" "$(web 20833 execute/Ftp/list_ftp)" '"status":1'
for call in "Ftp/add_ftp?user=x&pass=some-long-pass-9" "Fileman/save_file_content?dir=public_html&file=x&content=x" "Tokens/create_full_access?name=x" "Mysql/create_database?name=acctwo_x" \
    "Users/change_password?oldpass=$P&newpass=another-long-pass-1" "Email/add_pop?email=x&password=some-long-pass-9&domain=acctwo.example" "Session/create_webmail_session_for_self"; do
    lacks "but refuses ${call%%\?*}" "$(web 20833 "execute/$call")" '"status":1'
done
is "nothing was written" "$(ls /home2/acctwo/public_html/x 2>/dev/null)" ""
enter 20873 accres $P
lacks "a reseller cannot end another's demo" "$(web 20873 'json-api/panelkeel_set_demo?api.version=1&user=acctwo&demo=0')" '"result":1'
good "end the demo" whm panelkeel_set_demo user=acctwo demo=0
good "FTP again" ftp acctwo $P ""
lacks "the mailbox too" "$(imap acctwo $P)" "denied"

echo "== pages of closed websites"
good "a page of our own" whm panelkeel_set_notice notice=suspended 'text=<h1>Closed by us, [% contact.name %]</h1>'
bad "a tag that means nothing" whm panelkeel_set_notice notice=suspended 'text=[% INCLUDE /etc/passwd %]'
enter 20873 accres $P
web 20873 json-api/panelkeel_set_notice --data-urlencode api.version=1 --data-urlencode notice=suspended --data-urlencode 'text=<h1>Ask your reseller</h1><img src="/img-sys/x.png">' >/dev/null
lacks "a reseller does not write root's" "$(web 20873 'json-api/panelkeel_set_notice?api.version=1&notice=default&text=mine')" '"result":1'
is "a look at the page has no rights" "$(web 20873 'closed-page?page=suspended' -D - -o /dev/null | grep -ci "content-security-policy: default-src 'none'.*sandbox")" 1
whm suspendacct user=accone >/dev/null; whm suspendacct user=accsub >/dev/null
later "Closed by us" site accone.example /
has "a suspended website shows it" "$(site accone.example /any/address)" "Closed by us"
later "Ask your reseller" site accsub.example /
has "that of a reseller's customer shows the reseller's" "$(site accsub.example /)" "Ask your reseller"
lacks "and nothing of the website" "$(site accone.example /who.php)" accone
for path in "/panelkeel-page/../../etc/passwd" "/img-sys/../../../../etc/passwd" "/panelkeel-page/%2e%2e/root/default-http.html" "/panelkeel-page/.htaccess"; do
    lacks "no way out with $path" "$(curl -s --noproxy '*' --path-as-is -H 'Host: accone.example' "http://127.0.0.1$path")" "root:"
done
has "names that nobody has" "$(site nobody.example /)" "no website with this name"
good "the original again" whm panelkeel_set_notice notice=suspended
later "This account is suspended" site accone.example /
has "at once" "$(site accone.example /)" "This account is suspended"
whm unsuspendacct user=accone >/dev/null; whm unsuspendacct user=accsub >/dev/null
later mine site accone.example /
has "and the website is back" "$(site accone.example /)" mine

echo "== traffic that is used up"
as accone sh -c "head -c 3000000 /dev/zero > $one/public_html/big"
whm limitbw user=accone bwlimit=1 >/dev/null
site accone.example /big >/dev/null; sleep 1
later "used up its traffic" site accone.example /
has "the website pauses" "$(site accone.example /)" "used up its traffic"
is "it is listed" "$(get 'd["users"]' panelkeel_over_traffic)" "['accone']"
enter 20873 accres $P
has "a reseller opens only websites of customers" "$(web 20873 'json-api/panelkeel_reopen_websites?api.version=1')" '"users":[]'
is "opened until the day ends" "$(get 'd["users"]' panelkeel_reopen_websites)" "['accone']"
later mine site accone.example /
sleep 3
has "also after the next count" "$(site accone.example /)" mine
whm limitbw user=accone bwlimit=unlimited >/dev/null

echo "== letters"
letter=(to=all "sender_name=Hosting Ä" sender=help@accone.example subject=Maintenance)
is "who would get it" "$(get '[(r["user"],r["address"],r["sent"]) for r in d["readers"]]' panelkeel_write_to "${letter[@]}" text=Hello)" \
    "[('accone', 'accone@accone.example', False), ('accres', '', False), ('accsub', 'sub@accone.example', False), ('acctwo', '', False)]"
bad "a header hidden in the subject" whm panelkeel_write_to to=all sender=a@accone.example $'subject=x\nBcc: eve@evil.example' text=x send=1
bad "or in the name" whm panelkeel_write_to to=all sender=a@accone.example $'sender_name=x\r\nBcc: eve@evil.example' subject=x text=x send=1
"$bin/uapi" --user=accone Email add_pop email=sub password=$P quota=0 domain=accone.example >/dev/null
get 1 panelkeel_write_to "${letter[@]}" text=$'Hello all\n.\nstill the same letter' send=1 >/dev/null
later sub sh -c "ls -d $one/mail/accone.example/sub/new/* 2>/dev/null"
received=$(cat $one/mail/accone.example/sub/new/* 2>/dev/null || true)
has "it arrives" "$received" "Subject: Maintenance"
has "whole" "$received" "still the same letter"
lacks "without names of the others" "$received" "accone@accone.example"
enter 20873 accres $P
lacks "not a tool for resellers" "$(web 20873 'json-api/panelkeel_write_to?api.version=1&to=all&sender=a@b.example&subject=x&text=x&send=1')" '"result":1'

echo "== root's password"
enter 20873 root root-old-pass-1; before="$cookie $token"
lacks "a weak one" "$(web 20873 json-api/panelkeel_set_root_password --data-urlencode password=abc -d api.version=1)" '"result":1'
has "a new one" "$(web 20873 json-api/panelkeel_set_root_password --data-urlencode 'password=root-new:pass 2' -d api.version=1)" '"result":1'
read -r cookie token <<<"$before"
is "it ends all sessions" "$(web 20873 '' -o /dev/null -w '%{http_code}')" 303
enter 20873 root root-old-pass-1; is "the old one is refused" "$token" ""
enter 20873 root 'root-new:pass 2'; has "the new one works" "$token" cpsess
is "it is in no log" "$(cat "$dir"/*.log | grep -c -e root-new -e "$P" || true)" 0
enter 20873 accres $P
lacks "not for resellers" "$(web 20873 'json-api/panelkeel_set_root_password?api.version=1&password=stolen-password-1')" '"result":1'

echo "== news"
whm panelkeel_set_news 'customers=To all' resellers= >/dev/null
enter 20873 accres $P
has "a reseller writes to customers" "$(web 20873 'json-api/panelkeel_set_news?api.version=1&customers=To+mine&resellers=')" '"result":1'
is "both are where the customers' functions look" "$(cat /var/cpanel/news/global-news) $(cat /var/cpanel/news/accres/news) $(stat -c '%U %a' /var/cpanel/news/accres/news)" "To all To mine root 644"
news() { "$bin/uapi" --user=$1 --output=json News get_news type=$2 | python3 -I -c 'import json,sys; print(*json.load(sys.stdin)["result"]["data"])'; }
is "each customer gets those meant for them" "$(news accsub cpanel), $(news accsub global), $(news accone cpanel)" "To mine, To all, "
whm panelkeel_set_news customers= resellers= >/dev/null
is "empty ones are gone" "$(ls /var/cpanel/news)" accres

echo "== a forced change of the password"
whm forcepasswordchange 'users_json={"acctwo":1}' >/dev/null
enter 20833 acctwo $P
has "every page leads to it" "$(web 20833 files -D - -o /dev/null)" "/password"
lacks "functions wait" "$(web 20833 execute/Ftp/list_ftp)" '"status":1'
has "until it is done" "$(web 20833 execute/Users/change_password --data-urlencode oldpass=$P --data-urlencode newpass=second-long-pass-2)" '"status":1'
enter 20833 acctwo second-long-pass-2
has "then all is open" "$(web 20833 execute/Ftp/list_ftp)" '"status":1'

if [ "${SCREENS:-}" != no ]; then
    BIN=$bin DIR=$dir SHOTS=${SHOTS:-} ROOT_PW='root-new:pass 2' PW=$P timeout 900 node "$here/accounts.mjs" 9>&- || failed=1
fi

echo "== the end"
for u in accsub accres accone acctwo; do good "remove $u" whm removeacct username=$u; done
is "no homes are left" "$(ls -d /home/acc* /home2/* 2>/dev/null)" ""
whm panelkeel_set_news customers= resellers= >/dev/null; is "nor news" "$(ls /var/cpanel/news)" ""
is "nor pages of a reseller" "$(ls -d /var/lib/panelkeel-pages/acc* 2>/dev/null)" ""
[ $failed = 0 ] && echo "ALL OK" || exit 1
