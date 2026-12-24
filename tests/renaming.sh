#!/bin/bash
# Gives a REAL account another user name and main domain, with a website, PHP, mail, DNS, databases, FTP,
# a certificate, cron jobs, the web disk, calendars and a team user.
# Then kills the broker in the middle, again and again: the account must be wholly old or wholly new. Attacks all of it from another account.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/renaming.sh [target/debug]
# Needs Apache, a running PHP with mysqli, MariaDB, PostgreSQL, PowerDNS, dig, pure-ftpd and what deploy/setup/50-mail.sh installs.
# KILLS=number of interruptions (12).
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
programs=$(echo /usr/lib/postgresql/*/bin | awk '{print $NF}')
for program in pure-ftpd curl exim4 mariadbd pdns_server dig crontab "$programs/initdb"; do command -v "$program" >/dev/null || { echo "$program is missing" >&2; exit 1; }; done
own_dns "$0" "$@"
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
# The account has one of the first two names.
users="renold rennew renother renres"
for u in $users; do
    ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }
    [ ! -e /home/$u ] && [ ! -L /home/$u ] || { echo "/home/$u already exists" >&2; exit 1; }
done
for f in /etc/powerdns/pdns.d/panelkeel.conf /var/named /var/log/panelkeel-ftp; do [ ! -e $f ] || { echo "$f already exists" >&2; exit 1; }; done
! (exec 3<>/dev/tcp/127.0.0.1/5300) 2>/dev/null || { echo "port 5300 is in use" >&2; exit 1; }
! pgrep -x pure-ftpd >/dev/null || { echo "an FTP server is running already" >&2; exit 1; }
mail_is_free
dir=$(mktemp -d); chmod 755 "$dir"; pids=(); started=(); broker=; pg=
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
export PANELKEEL_DB_SOCKET=$dir/run/db.sock PANELKEEL_DB_SETTINGS=$dir/changed.cnf PANELKEEL_PG_SOCKET=$dir/run PANELKEEL_PG_PORT=33978
PANELKEEL_WEB_UID=$(id -u nobody); export PANELKEEL_WEB_UID
export PANELKEEL_FTP_PORT=20021 PANELKEEL_FTP_PID=$dir/ftp.pid PANELKEEL_WEBMAIL_DATA=$dir/webmail
postgres() { (cd /; setpriv --reuid postgres --regid postgres --init-groups "$@" 9>&-); }
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the logs"; tail -n 25 "$dir"/*.log; } >&2 || true
    [ -z "${hardened:-}" ] || { "$bin/whmapi1" panelkeel_set_hardening compilers=1 >/dev/null 2>&1; groupdel panelkeel-compilers; } || true
    for u in $users; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    # Only what this script started.
    for pid in "$broker" "${pids[@]}" "${started[@]}"; do [ -z "$pid" ] || { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; done
    [ -z "$pg" ] || postgres "$programs/pg_ctl" -D "$dir/pg" -m immediate stop >/dev/null || true
    mail_stop; stop_gate; stop_watch
    for u in $users; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || { crontab -u $u -r 2>/dev/null || true; userdel -r $u 2>/dev/null || true; }
        [ ! -L /home/$u ] || rm -f /home/$u
    done
    rm -rf "$dir" /var/log/panelkeel-ftp /var/named /etc/powerdns/pdns.d/panelkeel.conf /run/pdns
    apache2ctl graceful 9>&- >/dev/null 2>&1 || true
}
# shellcheck source=tests/gate.sh
. tests/gate.sh
# shellcheck source=tests/watch.sh
. tests/watch.sh
trap finish EXIT
apache2ctl graceful 9>&- 2>/dev/null; sleep 1

failed=0
ok() { echo "ok   $1"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:900}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3] in [$2]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
# refused NAME TEXT COMMAND...: fails, and the answer has the text.
refused() { local n=$1 want=$2 out; shift 2; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else has "$n" "$out" "$want"; fi; }
whm() { "$bin/whmapi1" --output=json "$@" | python3 -I -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(m["reason"], json.dumps(m.get("output",""), ensure_ascii=False), json.dumps(a.get("data",""), ensure_ascii=False)); sys.exit(1-m["result"])'; }
# uapi ACCOUNT MODULE/FUNCTION key=value...
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --user="$u" --output=json "${f%/*}" "${f#*/}" "$@" | python3 -I -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"],ensure_ascii=False) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
as() { local u=$1; shift; HOME=/home/$u setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }
site() { curl -s --noproxy '*' --max-time 10 -H "Host: $1" "http://127.0.0.1$2"; }
ftp() { curl -sS --noproxy '*' --max-time 20 -u "$1:$2" "ftp://127.0.0.1:20021/" -l 2>&1; }
ask() { dig +short +norecurse +tries=1 +time=3 -p 5300 @127.0.0.1 "$@"; }
db_root() { mariadb --no-defaults --socket="$PANELKEEL_DB_SOCKET" --user=root --batch --skip-column-names -e "$1"; }
cat > "$dir/q.php" <<'P'
<?php // SOCKET USER PASSWORD DATABASE: what a customer's program does.
mysqli_report(MYSQLI_REPORT_OFF);
$c = @new mysqli("localhost", $argv[2], $argv[3], $argv[4], 0, $argv[1]);
if ($c->connect_errno) { echo "REFUSED"; exit; }
if (isset($argv[5])) $c->query($argv[5]);
$r = $c->query("SELECT GROUP_CONCAT(s) FROM t"); echo $r ? $r->fetch_row()[0] : "ERROR {$c->errno}";
P
maria() { local u=$1; shift; as "$u" php "$dir/q.php" "$PANELKEEL_DB_SOCKET" "$@"; }
postg() { (cd /; PGPASSWORD=$3 as "$1" psql -X -h 127.0.0.1 -p $PANELKEEL_PG_PORT -U "$2" -d "$4" -qAt -c "${5:-SELECT string_agg(s, ',') FROM t}" 2>/dev/null) || echo REFUSED; }

# ---- the servers ----
# shellcheck source=tests/mail-tools.sh
. tests/mail-tools.sh
mail_start
address=127.0.0.1 port=5300 sh -eu deploy/setup/20-dns.sh
if [ ! -d /run/systemd/system ]; then
    install -d -o pdns -g pdns /run/pdns
    setpriv --reuid pdns --regid pdns --clear-groups pdns_server --guardian=no --daemon=no --write-pid=no 9>&- >>"$dir/pdns.log" 2>&1 & pids+=($!)
fi
mkdir "$dir/data" "$dir/run" "$dir/open" "$dir/pg"; chown mysql "$dir/data" "$dir/open"; chown postgres "$dir/pg"; chmod 1777 "$dir/run"
mariadb-install-db --no-defaults --user=mysql --datadir="$dir/data" --auth-root-authentication-method=socket --skip-test-db >"$dir/install.log" 2>&1
printf '!include %s\n' "$(realpath deploy/mariadb-panelkeel.cnf)" >"$dir/my.cnf"
mariadbd --defaults-file="$dir/my.cnf" --user=mysql --datadir="$dir/data" --port=33977 --socket="$PANELKEEL_DB_SOCKET" --pid-file="$dir/run/pid" >>"$dir/db.log" 2>&1 9>&- & pids+=($!)
postgres "$programs/initdb" -D "$dir/pg" --auth-local=peer --auth-host=scram-sha-256 >>"$dir/install.log" 2>&1
printf "listen_addresses = '127.0.0.1'\nport = %s\nunix_socket_directories = '%s'\nfsync = off\n" $PANELKEEL_PG_PORT "$dir/run" >>"$dir/pg/postgresql.conf"
postgres "$programs/pg_ctl" -D "$dir/pg" -l "$dir/pg/server.log" -w start >/dev/null; pg=1
for _ in $(seq 100); do db_root 'SELECT 1' >/dev/null 2>&1 && break; sleep 0.1; done
start_broker
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
(umask 077; cat "$dir/key.pem" "$dir/cert.pem" > "$dir/ftp.pem")
options=$(sed -n 's/^ExecStart=//p' deploy/panelkeel-ftp.service)
options=${options/\/run\/panelkeel\/ftp.sock/$dir/ftp.sock}
options=${options/\/etc\/panelkeel\/ftp.pem/$dir/ftp.pem}
options=${options/\/run\/pure-ftpd\/pure-ftpd.pid/$dir/ftp.pid}
install -d -m 0700 /var/log/panelkeel-ftp; mkdir -p /run/pure-ftpd
# shellcheck disable=SC2086
$options -S 127.0.0.1,20021 >"$dir/ftp.log" 2>&1 9>&- & pids+=($!)

install -m 755 "$bin/panelkeel-web" "$dir/"; chown nobody "$dir/key.pem"
env PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20834 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20874 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20824 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20864 \
    PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20854 PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20964 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20954 \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20784 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20774 \
    PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20804 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20794 \
    setpriv --reuid nobody --regid "$(id -g nobody)" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & pids+=($!)
for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/20794) 2>/dev/null && break; sleep 0.1; done
# web LOGIN ADDRESS [curl options]: what the panel's own web server answers.
web() { local l=$1 a=$2; shift 2; curl -sk --noproxy '*' --max-time 10 -u "$l:$Q" "$@" "https://127.0.0.1:$a"; }
status() { web "$@" -o /dev/null -w '%{http_code}'; }

# ---- an account with everything ----
P=first-long-pass-1 Q=box-secret-1
# This test has websites outside of public_html, which a new server does not allow.
whm set_tweaksetting key=publichtmlsubsonly value=0 >/dev/null
good "an account" whm createacct username=renold domain=renold.example password=$P maxaddon=1
good "another account" whm createacct username=renother domain=renother.example password=$P
good "a reseller" whm createacct username=renres domain=renres.example password=$P reseller=1
[ $failed = 0 ] || exit 1
uid=$(id -u renold)
echo '<?php echo posix_getpwuid(posix_geteuid())["name"], " ", __DIR__;' | as renold tee /home/renold/public_html/who.php >/dev/null
good "a subdomain" uapi renold SubDomain/addsubdomain domain=shop rootdomain=renold.example dir=shop
echo 'the shop' | as renold tee /home/renold/shop/index.html >/dev/null
"$bin/cpapi2" --user=renold --output=json AddonDomain addaddondomain newdomain=renmore.example subdomain=more dir=more >/dev/null
echo 'more' | as renold tee /home/renold/more/index.html >/dev/null
good "a mailbox" uapi renold Email/add_pop email=info password=$Q quota=5
good "a mailbox of the other domain" uapi renold Email/add_pop email=box domain=renmore.example password=$Q
good "a forwarder" uapi renold Email/add_forwarder domain=renold.example email=sales fwdopt=fwd fwdemail=info@renold.example
good "a database" uapi renold Mysql/create_database name=shop
good "its user" uapi renold Mysql/create_user name=app password=$Q
good "its privileges" uapi renold Mysql/set_privileges_on_database database=renold_shop user=renold_app "privileges=ALL PRIVILEGES"
maria renold renold_app $Q renold_shop 'CREATE TABLE t (s VARCHAR(9)) SELECT "goods" AS s' >/dev/null
good "a PostgreSQL database" uapi renold Postgresql/create_database name=shop
good "its user there" uapi renold Postgresql/create_user name=app password=$Q
good "its privileges there" uapi renold Postgresql/grant_all_privileges database=renold_shop user=renold_app
postg renold renold_app $Q renold_shop "CREATE TABLE t AS SELECT 'things' AS s" >/dev/null
good "an FTP login" uapi renold Ftp/add_ftp user=web pass=$Q homedir=shop
# A folder with the name of the domain is not the domain.
good "a web disk login" uapi renold WebDisk/add_user user=disk domain=renold.example homedir=renold.example password=$Q
echo 'on the disk' | as renold tee /home/renold/renold.example/file >/dev/null
good "that also signs in without encryption" uapi renold WebDisk/set_digest_auth login=disk@renold.example password=$Q enabledigest=1
printf 'BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:one\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270310T090000Z\r\nSUMMARY:Dentist\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n' >"$dir/one.ics"
is "an entry in a calendar" "$(status info@renold.example 20804/calendars/info@renold.example/calendar/one.ics -T "$dir/one.ics")" 201
good "a team user" uapi renold Team/add_team_user user=dana password=$Q email1=box@renother.example roles=email
good "a name with a changing address" uapi renold DynamicDNS/create domain=home.renold.example description=Router
as renold sh -c 'cd && mkdir -p mail/archive/renold.example etc/renold.example && echo kept >mail/archive/renold.example/old && echo asked >etc/renold.example/x'
good "compilers only for this account" whm panelkeel_set_hardening compilers=0 compiler_users=renold
hardened=yes
echo '5 4 * * * echo "from cron"' | as renold crontab -
sleep 1.1
good "mail" send -s first info@renold.example
soon "it arrives" first inbox info@renold.example $Q
good "a record in the zone" whm addzonerecord domain=renold.example name=extra.renold.example. type=TXT txtdata=mine
# A certificate that names both domains, and one that is only for the old subdomain.
certificate() {
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$1" -addext "subjectAltName=$2" -keyout "$dir/$1.key" -out "$dir/$1.crt" 2>/dev/null
    good "a certificate for $1" uapi renold SSL/install_ssl domain="$1" "cert=$(cat "$dir/$1.crt")" "key=$(cat "$dir/$1.key")"
}
# What webmail keeps about a mailbox, without the program itself.
store() { echo "$dir/webmail/$(printf %s "$1" | sha256sum | cut -d' ' -f1).db"; }
mkdir "$dir/webmail"; echo contacts >"$(store renold:info@renold.example)"
site renold.example /first-visitor >/dev/null
certificate renold.example DNS:renold.example,DNS:rennew.example
certificate shop.renold.example DNS:shop.renold.example
shown() { echo | openssl s_client -connect 127.0.0.1:443 -servername "$1" 2>/dev/null | openssl x509 -noout -subject | sed 's/.*CN *= *//'; }

# whole USER DOMAIN DBNAME: one line that says how much of the account works by these names.
whole() {
    local u=$1 d=$2 b=$3 out
    out="$(getent passwd "$u" | cut -d: -f3,6) $(getent group "$u" | cut -d: -f1) $(stat -c '%U:%G' "/home/$u")"
    out+=" | $(site "$d" /who.php) $(site "shop.$d" /) $(site renmore.example /)"
    out+=" | $(inbox "info@$d" $Q 2>&1 | cut -c1-60) $(inbox box@renmore.example $Q 2>&1 | cut -c1-60)"
    out+=" | $(maria "$u" "${b}_app" $Q "${b}_shop") $(postg "$u" "${b}_app" $Q "${b}_shop")"
    out+=" | $(ftp "web@$d" $Q | sort | tr '\n' ' ')| $(ask "$d" A) $(ask "extra.$d" TXT) | $(crontab -u "$u" -l 2>&1 | tail -1)"
    out+=" | $(web "disk@$d" 20784/file) $(web "info@$d" "20804/calendars/info@$d/calendar/one.ics" | grep -o Dentist)"
    out+=" $(web "dana@$d" 20834/execute/Email/list_pops | grep -o "info@$d" | head -1) $(uapi "$u" DynamicDNS/list | grep -o "home.$d")"
    out+=" $(cat "/home/$u/mail/archive/$d/old" "/home/$u/etc/$d/x" 2>&1 | tr '\n' ' ')$(id -nG "$u" | grep -o panelkeel-compilers)"
    # The log goes on under the new name, with the old lines.
    site "$d" "/again-$u" >/dev/null
    out+=" | $(cat "$(store "$u:info@$d")") $(grep -ho "first-visitor\|again-$u" "/var/log/apache2/domlogs/$d" | sort -u | tr '\n' ' ')"
    echo "$out"
}
subjects=first
# wanted USER DOMAIN
wanted() { echo "$uid:/home/$1 $1 $1:www-data | $1 /home/$1/public_html the shop more | $subjects  | goods things | . .. index.html | 127.0.0.1 \"mine\" | 5 4 * * * echo \"from cron\" | on the disk Dentist info@$2 home.$2 kept asked panelkeel-compilers | contacts again-$1 first-visitor "; }
# Apache, Dovecot and PowerDNS take a moment.
settled() { local out=; for _ in $(seq 40); do out=$(whole "$@"); [ "$out" != "$(wanted "$@")" ] || break; sleep 0.3; done; echo "$out"; }
is "all of it works" "$(settled renold renold.example renold)" "$(wanted renold renold.example)"
rename() { whm modifyacct user="$1" newuser="$2" domain="$2.example"; }

echo "== refused before anything changes"
refused "a user name that exists" "" rename renold renother
refused "a domain of another account" "" whm modifyacct user=renold domain=renother.example
refused "the name of a system user" "" whm modifyacct user=renold newuser=postgres
refused "a path as a user name" "" whm modifyacct user=renold newuser=../root
refused "a domain with a line end" "" whm modifyacct user=renold domain=$'x.example\ny'
refused "a reseller's user name" "reseller" whm modifyacct user=renres newuser=renress
as renold mkdir /home/renold/mail/rennew.example
refused "a folder for the new domain's mail exists" "rennew.example" rename renold rennew
as renold rmdir /home/renold/mail/rennew.example
db_root 'CREATE VIEW renold_shop.v AS SELECT * FROM renold_shop.t'
refused "a database with a view" "view" rename renold rennew
db_root 'DROP VIEW renold_shop.v'
mkdir /home/rennew
refused "a folder where the new home would be" "" rename renold rennew
rmdir /home/rennew
is "everything is as before" "$(settled renold renold.example renold)" "$(wanted renold renold.example)"

echo "== new names, with traps, while the customer's programs run"
as renold sh -c 'cd && ln -s /etc/shadow secrets && ln -s /home/renother other && mv mail/renmore.example kept && ln -s /home/renother/public_html mail/trap'
as renold mv /home/renold/kept /home/renold/mail/renmore.example
as renold sh -c 'cd && mkdir swap && while :; do mv swap was && ln -s /etc swap; rm -f swap; mv was swap; done' >/dev/null 2>&1 & swapper=$!
as renother sh -c 'while :; do ln -s /etc /home/rennew; mkdir /home/rennew /home/renold; done' >/dev/null 2>&1 & intruder=$!
before=$(stat -c '%n %U:%G %a' /etc /etc/shadow /home /home/renother /home/renother/public_html /var/mail)
answer=$(rename renold rennew) && ok "the account gets both new names" || no "the account gets both new names" "$answer"
kill $intruder; wait $swapper $intruder 2>/dev/null || true
is "all of it works by the new names" "$(settled rennew rennew.example rennew)" "$(wanted rennew rennew.example)"
has "the answer names the databases" "$answer" "renold_shop → rennew_shop"
is "nobody else's files changed" "$(stat -c '%n %U:%G %a' /etc /etc/shadow /home /home/renother /home/renother/public_html /var/mail)" "$before"
is "links stayed links" "$(readlink /home/rennew/secrets) $(readlink /home/rennew/other)" "/etc/shadow /home/renother"
is "all files belong to the account" "$(find /home/rennew -mindepth 1 '(' ! -user rennew -o ! -group rennew ! -name public_html ')' | head -3)" ""
is "none of the customer's programs went on" "$(pgrep -U $uid -x sh || true)" ""
is "the old user is gone" "$(getent passwd renold; getent group renold; grep -h '^renold:' /etc/subuid /etc/subgid /etc/shadow || true)" ""
is "a link of root leads from the old home" "$(readlink /home/renold) $(stat -c %U /home/renold)" "/home/rennew root"
hasnt "no service has the old names" "$(cat /etc/apache2/panelkeel-sites/*.conf /etc/php/*/fpm/pool.d/panelkeel-*.conf /etc/userdomains /etc/valiases/* /var/named/*.db; ls /etc/valiases /var/named /etc/php/*/fpm/pool.d /var/spool/cron/crontabs /var/lib/panelkeel/ssl/accounts)" renold
hasnt "nor the list of accounts" "$(whm listaccts)" renold.example
is "the old domain is not served" "$(ask renold.example A)" ""
refused "mail for the old domain" "" send info@renold.example
good "mail for the new one's forwarder" send -s second sales@rennew.example
soon "arrives" second inbox info@rennew.example $Q
subjects=first,second
bad "the old mail login" inbox info@renold.example $Q
bad "the old FTP login" ftp web@renold.example $Q
for a in disk@renold.example:20784/file info@renold.example:20804/calendars/info@renold.example/calendar/one.ics; do
    is "nor ${a%%:*}" "$(status "${a%%:*}" "${a#*:}")" 401
done
is "nor the team user" "$(status dana@renold.example 20834/execute/Email/list_pops)" 403
has "the answer names the login that lost its digest" "$answer" disk@rennew.example
is "the folder kept its name" "$(ls -d /home/rennew/renold.example)" /home/rennew/renold.example
is "the old database logins" "$(maria renother renold_app $Q renold_shop) $(postg renother renold_app $Q rennew_shop)" "REFUSED REFUSED"
is "PostgreSQL's new database is closed to others" "$(postg renother rennew_app wrong rennew_shop)" REFUSED
is "the certificate for both domains stayed" "$(shown rennew.example)" renold.example
[ "$(shown shop.rennew.example)" != shop.renold.example ] && ok "the one for the old name only did not" || no "the old certificate" "is still shown"
is "keys are for root only" "$(find /var/lib/panelkeel/ssl/accounts/rennew -name '*key*' ! -perm 600 -o -name '*.pem' -perm /077 | head)" ""
good "new things get the new name" uapi rennew Mysql/create_database name=late
has "in front" "$(uapi rennew Mysql/list_databases)" rennew_late
good "and go again" uapi rennew Mysql/delete_database name=rennew_late

echo "== the old name is of no use to others"
refused "an account with the old name" "" whm createacct username=renold domain=third.example password=$P
refused "another account cannot take it" "" whm modifyacct user=renother newuser=renold
bad "another account cannot replace the link" as renother sh -c 'rm -f /home/renold && ln -s /home/renother /home/renold'
bad "or put files there" as renother touch /home/renold/public_html/x
bad "or in the new home" as renother touch /home/rennew/x
# A customer's program speaks to the broker without our commands.
direct() { as "$1" python3 -I - "$PANELKEEL_USER_SOCKET" "$2" <<'P'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall(json.dumps({"auth": sys.argv[2], "op": {"accounts": {"rename": {"account": "rennew", "user": "stolen", "domain": None, "databases": True}}}}).encode() + b"\n")
answer = s.makefile().readline().strip(); print(answer); sys.exit("enamed" not in answer)
P
}
for who in renother rennew; do for how in local_user local_root; do bad "$who cannot rename the account ($how)" direct $who $how; done; done
is "nothing of it changed anything" "$(settled rennew rennew.example rennew)" "$(wanted rennew rennew.example)"

echo "== one name at a time, and back"
good "the domain only" whm modifyacct user=rennew domain=renold.example
# The databases and the home have the user's name.
is "all of it works" "$(settled rennew renold.example rennew)" "$(wanted rennew renold.example)"
good "the domain back" whm modifyacct user=rennew domain=rennew.example
good "the user name only, and the databases keep theirs" whm modifyacct user=rennew newuser=renold rename_database_objects=0
is "all of it works" "$(settled renold rennew.example rennew)" "$(wanted renold rennew.example)"
good "and the user name back" whm modifyacct user=renold newuser=rennew
is "all of it works" "$(settled rennew rennew.example rennew)" "$(wanted rennew rennew.example)"
good "a suspended account" whm suspendacct user=rennew
good "gets new names" rename rennew renold
has "and stays suspended" "$(whm accountsummary user=renold)" '"suspended": 1'
good "until it is allowed again" whm unsuspendacct user=renold
is "all of it works" "$(settled renold renold.example renold)" "$(wanted renold renold.example)"

echo "== the customer gives one domain another name"
# curl gets a password sign-in of the customer, so this is not root's command.
customer() { local u=$1 p=$2 f=$3; shift 3; web_as "$u:$p" "20834/execute/$f" "$@" | python3 -I -c 'import json,sys; a=json.load(sys.stdin); print(a["data"], a["messages"], a["errors"]); sys.exit(1-a["status"])'; }
web_as() { local l=$1 a=$2; shift 2; curl -sk --noproxy '*' --max-time 60 -u "$l" "$@" "https://127.0.0.1:$a"; }
rename_one() { customer "$1" "$P" Domain/rename_domain -d "domain=$2" -d "new_domain=$3"; }
zone_set 'z["away"]["renother2.example"] = "192.0.2.9"'
refused "a domain that leads elsewhere" "_panelkeel-verify" rename_one renold renmore.example renother2.example
refused "somebody else's domain" "" rename_one renold renother.example stolen.example
refused "a name below somebody else's" "" rename_one renold renmore.example x.renother.example
refused "a subdomain" "Only the main" rename_one renold shop.renold.example shop.example
echo kept | as renold tee /home/renold/more/kept.html >/dev/null
good "an addon domain" rename_one renold renmore.example renless.example
is "its website" "$(for _ in $(seq 30); do [ "$(site renless.example /)" = more ] && break; sleep 0.2; done; site renless.example /kept.html)" kept
is "its mailbox, with the mail" "$(inbox box@renless.example $Q 2>&1 | cut -c1-60)" ""
is "its zone" "$(ask renless.example A) $(ask renmore.example A)" "127.0.0.1 "
bad "the old mailbox" inbox box@renmore.example $Q
hasnt "nothing serves the old name" "$(cat /etc/apache2/panelkeel-sites/renold.conf /etc/userdomains; ls /etc/valiases /var/named)" renmore.example
good "and back" rename_one renold renless.example renmore.example
is "all of it works" "$(settled renold renold.example renold)" "$(wanted renold renold.example)"
good "the customer renames the main domain" rename_one renold renold.example rennew.example
is "all of it works" "$(settled renold rennew.example renold)" "$(wanted renold rennew.example)"
good "and back" rename_one renold rennew.example renold.example
is "all of it works" "$(settled renold renold.example renold)" "$(wanted renold renold.example)"

echo "== the broker is killed in the middle"
now=renold then=rennew
start=$(date +%s%N); rename $now $then >/dev/null; whole_time=$(( ($(date +%s%N) - start) / 1000000 ))
now=rennew then=renold undone=0 finished=0
pending() { python3 -I -c 'import json,sys; sys.exit(json.load(open(sys.argv[1])).get("renaming") is None)' "$PANELKEEL_STATE"; }
for round in $(seq "${KILLS:-12}"); do
    rename $now $then >/dev/null 2>&1 & asked=$!
    wait_ms=$(( RANDOM % (whole_time + 200) ))
    sleep "$(printf '%d.%03d' $((wait_ms / 1000)) $((wait_ms % 1000)))"
    kill -KILL "$broker" 2>/dev/null; wait "$broker" 2>/dev/null || true; wait $asked 2>/dev/null || true
    left=$(pending && echo unfinished || echo between)
    start_broker
    for _ in $(seq 100); do pending || break; sleep 0.1; done
    if getent passwd $then >/dev/null; then u=$then finished=$((finished + 1)); then=$now now=$u; else undone=$((undone + 1)); fi
    out=$(settled $now $now.example $now)
    if [ "$out" = "$(wanted $now $now.example)" ] && ! getent passwd $then >/dev/null && ! pending; then ok "round $round: after $wait_ms of $whole_time ms ($left): $now, whole"
    else no "round $round: after $wait_ms of $whole_time ms ($left)" "got [$out], wanted [$(wanted $now $now.example)], $(getent passwd $then)"; break; fi
done
echo "     $undone undone, $finished finished"
is "the other account noticed nothing" "$(getent passwd renother | cut -d: -f6) $(stat -c %U /home/renother)" "/home/renother renother"

echo "== the end"
good "the account can be removed" whm removeacct username=$now
is "with all its names" "$(getent passwd renold rennew; ls -d /home/renold /home/rennew /var/spool/cron/crontabs/ren* 2>/dev/null; db_root 'SHOW DATABASES LIKE "ren%"'; postgres psql -X -h "$dir/run" -p $PANELKEEL_PG_PORT -Atc "SELECT datname FROM pg_database WHERE datname LIKE 'ren%'")" ""
good "which are free again" whm createacct username=renold domain=renold.example password=$P maxaddon=1
exit $failed
