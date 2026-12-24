#!/bin/bash
# Turns a REAL addon domain into an account: website with PHP and MariaDB, mail with Exim and Dovecot, zone with
# PowerDNS. Attacks the conversion from the old account and from another one, and stops the panel in the middle.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/convert.sh [target/debug]
# Needs mariadb-server, apache2, PHP with mysqli, pdns-server, dnsutils and what deploy/setup/50-mail.sh installs. Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
own_dns "$0" "$@"
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/uapi" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
users="cvold cvnew cvtwo cvres cvlate"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
for f in /etc/powerdns/pdns.d/panelkeel.conf /var/named; do [ ! -e $f ] || { echo "$f already exists" >&2; exit 1; }; done
! (exec 3<>/dev/tcp/127.0.0.1/5300) 2>/dev/null || { echo "port 5300 is in use" >&2; exit 1; }
mail_is_free
dir=$(mktemp -d); chmod 755 "$dir"; started=(); broker=; database=; enabled=()
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
export PANELKEEL_DB_SOCKET=$dir/run/db.sock
answer='import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'
whm() { "$bin/whmapi1" --output=json "$@" | python3 -I -c "$answer"; }
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -I -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"],ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
old() { local f=$1; shift; uapi cvold "$f" "$@"; }
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 25 "$dir"/*.log >&2 || true
    for u in $users; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    for pid in "$broker" "$database" "${started[@]}"; do [ -z "$pid" ] || { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; done
    mail_stop
    for u in $users; do
        rm -f /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    [ ${#enabled[@]} = 0 ] || a2dismod -q -f "${enabled[@]}" >/dev/null || true
    apache2ctl graceful 9>&- || true
    stop_gate
    [ ! -d /run/systemd/system ] || systemctl stop pdns || true
    rm -rf "$dir" /var/named /etc/powerdns/pdns.d/panelkeel.conf
    [ -d /run/systemd/system ] || rm -rf /run/pdns
}
# shellcheck source=tests/gate.sh
. tests/gate.sh
trap finish EXIT

failed=0
ok() { echo "ok   $1${PANELKEEL_TEST_TIME:+ ($SECONDS)}"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:900}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3] in [$2]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
refused() { local n=$1 why=$2 out; shift 2; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else has "$n" "$out" "$why"; fi; }
as() { local u=$1; shift; HOME=/home/$u setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }
value() { python3 -I -c 'import json,sys; v=json.load(sys.stdin); print(eval(sys.argv[1], {"v": v}))' "$1"; }
root_sql() { mariadb --no-defaults --socket="$PANELKEEL_DB_SOCKET" --user=root --batch --skip-column-names -e "$1"; }
plain() { curl -s --noproxy '*' --max-time 10 -H "Host: $1" "http://127.0.0.1$2"; }
served() { openssl s_client -connect 127.0.0.1:443 -servername "$1" </dev/null 2>/dev/null | openssl x509 -noout "${@:2}"; }
ask() { dig +short +norecurse +tries=1 +time=3 -p 5300 @127.0.0.1 "$@"; }
# Waits for conversion number N and prints its details.
finished() {
    local out=
    for _ in $(seq 300); do
        out=$(whm convert_addon_fetch_conversion_details job_id="$1")
        case $out in *'"job_status": "QUEUED"'* | *'"job_status": "INPROGRESS"'*) sleep 0.1 ;; *) break ;; esac
    done
    echo "$out"
}
write() { as "$1" tee "/home/$1/$2" >/dev/null; }

# ---- the servers ----
for m in socache_shmcb ssl; do a2query -q -m $m >/dev/null 2>&1 || { a2enmod -q $m >/dev/null; enabled+=("$m"); }; done
apache2ctl graceful 9>&-
mkdir "$dir/data" "$dir/run"; chown mysql "$dir/data" "$dir/run"
(
    mariadb-install-db --no-defaults --user=mysql --datadir="$dir/data" --auth-root-authentication-method=socket --skip-test-db
    exec mariadbd --defaults-file=deploy/mariadb-panelkeel.cnf --user=mysql --datadir="$dir/data" --skip-networking --socket="$PANELKEEL_DB_SOCKET" --pid-file="$dir/run/pid"
) >"$dir/db.log" 2>&1 9>&- & database=$!
address=127.0.0.1 port=5300 sh -eu deploy/setup/20-dns.sh
if [ ! -d /run/systemd/system ]; then
    install -d -o pdns -g pdns /run/pdns
    setpriv --reuid pdns --regid pdns --clear-groups pdns_server --guardian=no --daemon=no --write-pid=no 9>&- >"$dir/pdns.log" 2>&1 & started+=($!)
fi
# shellcheck source=tests/mail-tools.sh
. tests/mail-tools.sh
mail_start
for _ in $(seq 200); do root_sql "select 1" >/dev/null 2>&1 && break; sleep 0.1; done
start_broker

# ---- an account with an addon domain that has everything ----
echo "== Before"
# No room for one more addon domain or mailbox than it has. It must get them back all the same.
whm addpkg name=cvsmall maxaddon=1 maxpop=2 maxsub=3 quota=300 >/dev/null
whm addpkg name=cvtight maxaddon=0 maxpop=1 maxsql=0 quota=300 >/dev/null
# This test has websites outside of public_html, which a new server does not allow.
whm set_tweaksetting key=publichtmlsubsonly value=0 >/dev/null
whm createacct username=cvold domain=cvold.example plan=cvsmall contactemail=owner@out.example >/dev/null
whm createacct username=cvtwo domain=cvtwo.example >/dev/null
whm createacct username=cvres domain=cvres.example password=reseller-secret-1 >/dev/null
"$bin/cpapi2" --user=cvold --output=json AddonDomain addaddondomain newdomain=cvadd.example subdomain=added dir=sites/added >/dev/null
good "a mailbox" old Email/add_pop email=info@cvadd.example password=box-secret-1 quota=20
good "another one" old Email/add_pop email=main@cvold.example password=box-secret-1 quota=20
good "a forwarder" old Email/add_forwarder domain=cvadd.example email=away fwdopt=fwd fwdemail=far@out.example
good "an answer by itself" old Email/add_auto_responder email=info domain=cvadd.example from=Info subject=Away body=later is_html=0 interval=1
good "its mail is signed" old EmailAuth/enable_dkim domain=cvadd.example
key=$(ask default._domainkey.cvadd.example TXT)
good "a record" whm addzonerecord domain=cvadd.example name=office.cvadd.example. type=A address=198.51.100.9 class=IN ttl=300
name=$(old DynamicDNS/create domain=home.cvadd.example | value 'v["id"]')
good "a database" old Mysql/create_database name=cvold_shop
good "one more" old Mysql/create_database name=cvold_other
good "a database user" old Mysql/create_user name=cvold_web password=db-secret-9x
good "which may use one" old Mysql/set_privileges_on_database user=cvold_web database=cvold_shop privileges='ALL PRIVILEGES'
good "and the other" old Mysql/set_privileges_on_database user=cvold_web database=cvold_other privileges='ALL PRIVILEGES'
root_sql "create table cvold_shop.t (word varchar(20)); insert into cvold_shop.t values ('from the shop'); create table cvold_other.t (n int); insert into cvold_other.t values (7)"
good "a redirect" old Mime/add_redirect domain=cvadd.example src=/gone redirect=https://out.example/ type=temp
as cvold mkdir -p /home/cvold/sites/added/deep "/home/cvold/sites/added more"
echo "added site" | write cvold sites/added/index.html
echo "deep page" | write cvold sites/added/deep/page.html
echo "of-another-folder" | write cvold "sites/added more/other.txt"
printf '<?php $d = new mysqli("localhost", "cvold_web", "db-secret-9x", "cvold_shop", 0, "%s"); echo posix_getpwuid(posix_geteuid())["name"], " ", $d->query("select word from t")->fetch_row()[0];' "$PANELKEEL_DB_SOCKET" | write cvold sites/added/shop.php
as cvold ln /home/cvold/sites/added/index.html /home/cvold/sites/added/same.html
as cvold chmod 604 /home/cvold/sites/added/deep/page.html
# Traps of the old account: what it cannot read itself must not arrive in the new one.
echo "secret of root" > "$dir/secret"; chmod 600 "$dir/secret"
as cvold ln -s "$dir/secret" /home/cvold/sites/added/link
as cvold ln -s /home/cvtwo /home/cvold/sites/added/other
install -o root -g root -m 600 /dev/null /home/cvold/sites/added/unreadable
as cvold mkfifo /home/cvold/sites/added/pipe
sleep 1.1
good "mail for the mailbox" send -s before info@cvadd.example
soon "arrives" before inbox info@cvadd.example box-secret-1
is "the website works" "$(plain cvadd.example /) $(plain cvadd.example /shop.php)" "added site cvold from the shop"

# ---- what is refused ----
echo "== Refused"
convert() { whm convert_addon_initiate_conversion "$@"; }
has "the list" "$(whm convert_addon_list_addon_domains)" '"cvadd.example": {"docroot": "/home/cvold/sites/added"'
has "the details" "$(whm convert_addon_fetch_domain_details domain=cvadd.example)" '"number_of_email_accounts": 1'
refused "a main domain" "no addon domain" convert domain=cvold.example username=cvnew
refused "a user that exists" "in use" convert domain=cvadd.example username=cvtwo
refused "a user of the system" "" convert domain=cvadd.example username=daemon
refused "a foreign database" "" convert domain=cvadd.example username=cvnew movemysqldb=cvtwo_x
refused "a system database" "" convert domain=cvadd.example username=cvnew movemysqldb=mysql
refused "a package without databases" "does not allow" convert domain=cvadd.example username=cvnew pkgname=cvtight movemysqldb=cvold_shop
bad "the account cannot do it itself" old Convert/start domain=cvadd.example
for u in cvold cvtwo; do has "$u cannot call server functions" "$(as $u "$bin/whmapi1" convert_addon_list_addon_domains 2>/dev/null)" "result: 0"; done
whm setupreseller user=cvres makeowner=1 >/dev/null
# As the reseller's session would call it.
raw() { python3 -I - "$PANELKEEL_SOCKET" "$1" <<'P'
import json, socket, sys
def call(auth, op):
    s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(json.dumps({"auth": auth, "op": op}).encode() + b"\n")
    return json.loads(s.makefile().readline())
password = {"password": {"user": "cvres", "password": "reseller-secret-1", "service": "admin", "ip": "127.0.0.1"}}
print(json.dumps(call(password, {"backup": {"convert": json.loads(sys.argv[2])}})))
P
}
has "a reseller without the privilege" "$(raw '"domains"')" "rearrange-accts"
whm setacls reseller=cvres acl-rearrange-accts=1 acl-create-acct=1 >/dev/null
is "one with it sees no foreign domain" "$(raw '"domains"')" '{"Ok": {"backup": {"convert": {"domains": []}}}}'
has "and cannot convert it" "$(raw '{"start": {"domain": "cvadd.example", "username": "cvnew", "package": "default", "copy_databases": [], "move_databases": [], "move_users": []}}')" "no addon domain"

# ---- the conversion ----
echo "== Conversion"
good "it begins" convert domain=cvadd.example username=cvnew copymysqldb-cvold_other=copy movemysqldb-1=cvold_shop movemysqluser-1=cvold_web
details=$(finished 1)
# The file that nobody but root may read is left out.
is "it ends with something left out" "$(value 'v["job_status"]' <<<"$details")" SKIPPED
is "in no step it failed" "$(value '[s["step_name"] for s in v["steps"] if s["status"]=="FAILED"]' <<<"$details")" "[]"
has "it names the file" "$details" unreadable
sleep 1
is "the website" "$(plain cvadd.example /) $(plain www.cvadd.example /deep/page.html) $(plain cvadd.example /same.html)" "added site deep page added site"
is "runs as the new account and finds its database" "$(plain cvadd.example /shop.php)" "cvnew from the shop"
is "the redirect" "$(curl -s --noproxy '*' -o /dev/null -w '%{redirect_url}' -H 'Host: cvadd.example' http://127.0.0.1/gone)" "https://out.example/"
has "a certificate of its own" "$(served cvadd.example -ext subjectAltName)" cvadd.example
is "everything belongs to the new account" "$(find /home/cvnew/public_html /home/cvnew/mail ! -user cvnew | head -3)" ""
is "the mode of a file" "$(stat -c %a /home/cvnew/public_html/deep/page.html)" 604
is "a link stays a link" "$(readlink /home/cvnew/public_html/link)" "$dir/secret"
is "no pipe, nothing unreadable" "$(ls /home/cvnew/public_html | tr '\n' ' ')" "deep index.html link other same.html shop.php "
is "nothing of the folder with a longer name" "$(grep -rl of-another-folder /home/cvnew 2>/dev/null || true)" ""
is "the old files stay" "$(cat /home/cvold/sites/added/index.html)" "added site"
soon "the old messages, with the old password" before inbox info@cvadd.example box-secret-1
good "new mail" send -s after info@cvadd.example
soon "arrives in the new account" before,after inbox info@cvadd.example box-secret-1
is "there" "$(grep -rl 'Subject: after' /home/cvold/mail /home/cvnew/mail 2>/dev/null | cut -d/ -f3 | sort -u)" cvnew
good "mail to the forwarder" send -s onward away@cvadd.example
soon "goes on" onward world
has "the responder" "$(uapi cvnew Email/list_auto_responders domain=cvadd.example)" "info@cvadd.example"
is "the zone has the record" "$(ask office.cvadd.example A)" 198.51.100.9
is "and the same signing key for mail" "$(ask default._domainkey.cvadd.example TXT)" "$key"
has "the dynamic name keeps its address" "$(uapi cvnew DynamicDNS/list)" "$name"
hasnt "and left the old account" "$(old DynamicDNS/list)" "$name"
is "the copied database" "$(root_sql 'select n from cvnew_copy.t')" 7
is "and the original" "$(root_sql 'select n from cvold_other.t')" 7
has "the databases of the new account" "$(uapi cvnew Mysql/list_databases)" cvold_shop
hasnt "the moved one left" "$(old Mysql/list_databases)" cvold_shop
bad "the moved user cannot use what stayed" mariadb --no-defaults --socket="$PANELKEEL_DB_SOCKET" --user=cvold_web --password=db-secret-9x cvold_other -e "select 1"
bad "the old account cannot touch the moved one" old Mysql/delete_database name=cvold_shop
hasnt "the domain left the old account" "$(old DomainInfo/list_domains)" cvadd.example
hasnt "and its mailboxes" "$(old Email/list_pops)" cvadd.example
is "the other domain is as before" "$(old Email/list_pops | grep -c main@cvold.example)" 1
hasnt "no password in the log" "$(cat "$dir"/*.log)" box-secret-1
bad "the old account cannot read the new one" as cvold cat /home/cvnew/public_html/index.html
is "the working folder is empty" "$(ls "$dir/state/backup/work" 2>/dev/null)" ""

# ---- it goes back ----
echo "== Back"
"$bin/cpapi2" --user=cvold --output=json AddonDomain addaddondomain newdomain=cvback.example subdomain=back dir=back >/dev/null
echo "back site" | write cvold back/index.html
as cvold sh -c 'mkdir /home/cvold/back/many; cd /home/cvold/back/many; for i in $(seq 9000); do echo $i > $i; done'
good "its mailbox" old Email/add_pop email=info@cvback.example password=box-secret-1 quota=20
# More than its limits allow.
whm modifyacct user=cvold MAXADDON=0 MAXPOP=0 >/dev/null
sleep 1.1
good "mail for it" send -s stays info@cvback.example
soon "is there" stays inbox info@cvback.example box-secret-1
# The account cannot be made: its folder is a link that the system refuses to use.
picture() { old DomainInfo/list_domains; old Email/list_pops; whm accountsummary user=cvold | value '[v["acct"][0][k] for k in ("maxaddons", "maxpop", "plan")]'; ask cvback.example NS; }
before=$(picture)
ln -s "$dir/nowhere" /home/cvlate
if convert domain=cvback.example username=cvlate >/dev/null; then
    details=$(finished 2)
    is "it failed" "$(value 'v["job_status"]' <<<"$details")" FAILED
    has "and says that the domain is back" "$details" "in its old account again"
else
    ok "it is refused at once"
fi
rm -f /home/cvlate
is "all is as before" "$(picture)" "$before"
sleep 1.1
is "the website" "$(plain cvback.example /)" "back site"
soon "the mailbox" stays inbox info@cvback.example box-secret-1

# The panel is stopped while the domain is on its way: before the new account exists, or after.
halfway() {
    # The next start undoes an account whose creation was cut off, or goes on filling a complete one.
    local number=$1 want=$2 details
    kill -9 $broker; wait $broker 2>/dev/null || true
    start_broker
    details=$(finished "$number")
    if getent passwd cvlate >/dev/null; then
        [ -z "$want" ] || is "stopped: the new account exists" new "$want"
        has "stopped after the account was made: it goes on" "$details" "It went on afterwards"
        soon "with its mailbox" stays inbox info@cvback.example box-secret-1
        sleep 1
        is "and its website" "$(plain cvback.example /)" "back site"
        is "and all its files" "$(ls /home/cvlate/public_html/many | wc -l)" 9000
        has "in the new account" "$(uapi cvlate Email/list_pops)" info@cvback.example
    else
        [ -z "$want" ] || is "stopped: the domain is in the old account" old "$want"
        is "stopped before the account was made: a failure" "$(value 'v["job_status"]' <<<"$details")" FAILED
        is "and all is as before" "$(picture)" "$before"
    fi
}
convert domain=cvback.example username=cvlate >/dev/null
for _ in $(seq 5000); do ! grep -q '"rescue": *{' "$PANELKEEL_STATE" || break; done
halfway 3 ""
if ! getent passwd cvlate >/dev/null; then
    convert domain=cvback.example username=cvlate >/dev/null
    # While the files are on their way.
    for _ in $(seq 1000); do [ ! -e /home/cvlate/public_html/many/9 ] || break; sleep 0.01; done
    halfway 4 new
fi
is "the domain has one account" "$(grep -c . <<<"$(whm get_domain_info | value '"\n".join(d["user"] for d in v["domains"] if d["domain"]=="cvback.example")')")" 1
[ $failed = 0 ] && echo "all good" || { echo "some checks failed" >&2; exit 1; }
