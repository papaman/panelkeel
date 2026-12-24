#!/bin/bash
# Opens the web tools for databases as a browser would, with REAL servers and accounts, and attacks them.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/db-tools.sh [target/debug]
# Needs mariadb-server, postgresql, php-fpm with mysqli and pgsql, phpmyadmin and adminer. PHP must run.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
here=$(realpath "$(dirname "$0")")
programs=$(echo /usr/lib/postgresql/*/bin | awk '{print $NF}')
for f in /usr/share/phpmyadmin/index.php /usr/share/adminer/adminer.php "$programs/initdb"; do [ -e "$f" ] || { echo "$f is missing" >&2; exit 1; }; done
users="dtone dttwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
settings=/etc/phpmyadmin/conf.d/panelkeel.php kept=/var/lib/panelkeel-databases
[ ! -e $settings ] || cp -p $settings "$dir/settings.kept"
pids=()
pg() { setpriv --reuid postgres --regid postgres --init-groups "$programs/pg_ctl" -D "$dir/pgdata" -l "$dir/run/log" -w "$@" >/dev/null 9>&-; }
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 15 "$dir"/*.log >&2 || true
    for u in $users; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || { kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; }
    pg -m immediate stop 2>/dev/null || true
    local left=""
    # If the panel could not remove an account: a PHP pool of a missing user would stop PHP for the whole machine.
    for u in $users; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/php/*/fpm/pool.d/panelkeel-$u-db.conf /etc/apache2/panelkeel-sites/$u.conf \
            /var/lib/panelkeel/ssl/accounts/$u $kept/accounts/$u
        ! getent passwd $u >/dev/null || left+=" $u"
    done
    if [ -n "$left" ]; then
        # Its PHP processes would keep the user.
        for p in /run/php/php*-fpm.pid; do kill -USR2 "$(cat "$p")" 2>/dev/null || true; done; sleep 1
        for u in $left; do userdel -r $u 2>/dev/null || true; done
    fi
    rm -f $settings; [ ! -e "$dir/settings.kept" ] || cp -p "$dir/settings.kept" $settings
    rm -rf "$dir"
}
trap finish EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
nobody=$(id -u nobody); chown nobody "$dir/key.pem"
install -m 755 "$bin/panelkeel-web" "$dir/"
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_WEB_UID=$nobody \
    PANELKEEL_SHARED_IP=192.0.2.10 PANELKEEL_DB_SOCKET=$dir/run/db.sock PANELKEEL_PG_SOCKET=$dir/run PANELKEEL_PG_PORT=33979
mkdir "$dir/data" "$dir/run" "$dir/pgdata"; chmod 1777 "$dir/run"; chown mysql "$dir/data"; chown postgres "$dir/pgdata"
mariadb-install-db --no-defaults --user=mysql --datadir="$dir/data" --auth-root-authentication-method=socket --skip-test-db >"$dir/install.log" 2>&1
mariadbd --defaults-file="$here/../deploy/mariadb-panelkeel.cnf" --user=mysql --datadir="$dir/data" --bind-address=127.0.0.1 --port=33978 --socket="$PANELKEEL_DB_SOCKET" --pid-file="$dir/run/pid" >>"$dir/db.log" 2>&1 9>&- & pids+=($!)
(cd /; setpriv --reuid postgres --regid postgres --init-groups "$programs/initdb" -D "$dir/pgdata" --auth-local=peer --auth-host=scram-sha-256 >"$dir/pg.log" 2>&1)
printf "listen_addresses = '127.0.0.1'\nport = 33979\nunix_socket_directories = '%s'\nfsync = off\n" "$dir/run" >>"$dir/pgdata/postgresql.conf"
pg start
LOGS_DIRECTORY= PANELKEEL_LOG_DIR=$dir/brokerlog "$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
mkdir "$dir/weblog"; chown nobody "$dir/weblog"
env LOGS_DIRECTORY="$dir/weblog" PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20834 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20874 PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20854 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20824 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20864 \
    PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20964 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20954 \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20784 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20774 PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20804 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20794 \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & pids+=($!)
for _ in $(seq 100); do [ -S "$PANELKEEL_USER_SOCKET" ] && [ -S "$PANELKEEL_DB_SOCKET" ] && (exec 3<>/dev/tcp/127.0.0.1/20854) 2>/dev/null && break; sleep 0.2; done

failed=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1: ${2:0:600}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "[$3] is not in [$2]"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "[$3] is in the answer"; fi; }
whm() { "$bin/whmapi1" --output=json "$@"; }
get() { python3 -c 'import json,sys
v=json.load(sys.stdin)
for k in sys.argv[1].split("."): v=v[int(k)] if isinstance(v,list) else v[k]
print(v)' "$1"; }
uapi() { "$bin/uapi" --output=json --user="$@" | get result.status; }
root() { mariadb --no-defaults --socket="$PANELKEEL_DB_SOCKET" -N -e "$1"; }
as() { local u=$1; shift; setpriv --reuid "$u" --regid "$u" --clear-groups "$@" 9>&-; }
web() { curl -s --noproxy '*' --cacert "$dir/cert.pem" --path-as-is --connect-to localhost:2083:127.0.0.1:20834 --connect-to localhost:2087:127.0.0.1:20874 "$@"; }
code() { web -o /dev/null -w '%{http_code}' "$@"; }
# sign_in JAR USER [SERVICE]: the panel's address for that session.
sign_in() { local url; url=$(whm create_user_session user=$2 service=${3:-cpaneld} preferred_domain=localhost | get data.url); web -o /dev/null -c "$1" "$url"; echo "${url%%/login/*}"; }
# ticket JAR ADDRESS: where the panel sends the browser.
ticket() { web -b "$1" -o /dev/null -w '%{redirect_url}' "$2"; }
# open JAR ADDRESS: opens a tool with the same jar, and prints the tool's first address.
open() { web -b "$1" -c "$1" -o /dev/null -w '%{redirect_url}' "$(ticket "$1" "$2")"; }
page() { web -L -b "$1" -c "$1" "$2"; }

for u in $users; do is "account $u" "$(whm createacct username=$u domain=$u.example | get metadata.result)" 1; done
A=$dir/a B=$dir/b R=$dir/r
a=$(sign_in $A dtone) b=$(sign_in $B dttwo) r=$(sign_in $R root whostmgrd)
pma=3rdparty/phpMyAdmin/index.php adm=3rdparty/adminer/index.php
has "without a database the panel says so" "$(page $A $a/$pma)" "The account has no database yet."
has "the same for PostgreSQL" "$(page $A $a/$adm)" "The account has no PostgreSQL database yet."
is "nothing was prepared" "$(ls -d /etc/php/*/fpm/pool.d/panelkeel-dt*-db.conf 2>/dev/null)" ""
uapi dtone Mysql create_database name=dtone_shop >/dev/null; uapi dttwo Mysql create_database name=dttwo_data >/dev/null
uapi dtone Postgresql create_database name=dtone_pages >/dev/null; uapi dttwo Postgresql create_database name=dttwo_pages >/dev/null
root "CREATE TABLE dtone_shop.t (s TEXT); INSERT INTO dtone_shop.t VALUES ('hello-shop'); CREATE TABLE dttwo_data.secret (s TEXT); INSERT INTO dttwo_data.secret VALUES ('TOPSECRET');"

echo "--- signing in"
is "nobody opens a tool without a session" "$(web -o /dev/null -w '%{redirect_url}' $a/$pma)" https://localhost:2083/login/
t=$(ticket $A "$a/$pma?db=dtone_shop")
[[ "$t" =~ ^https://localhost:20854/open\?ticket=[0-9a-f]{32}$ ]] && ok "the panel gives an address on the tools' port" || no "the panel gives an address on the tools' port" "$t"
cp $A $A.before
is "it opens" "$(web -b $A -c $A -o /dev/null -w '%{http_code}' "$t")" 303
is "only once" "$(code "$t")" 403
is "a made-up one does not" "$(code "https://localhost:20854/open?ticket=00000000000000000000000000000000")" 403
first=$(open $A "$a/$pma?db=dtone_shop"); base=${first%%/index.php*}; name=$(cut -d/ -f4 <<<"$first")
cookie=$(grep "$name" $A)
has "the cookie belongs to one address" "$cookie" "/$name/"
has "and scripts cannot read it" "$cookie" "#HttpOnly_"
main=$(page $A "$first")
has "phpMyAdmin shows the database" "$main" dtone_shop
has "and its table" "$main" 'table=t'
lacks "without a sign-in form" "$main" 'name="pma_password"'
all=$(page $A "$base/index.php?route=/")
for other in dttwo mysql.user performance_schema; do lacks "it does not show $other" "$all$main" $other; done
answer=$(web -b $A -D - -o /dev/null "$first")
for h in "referrer-policy: no-referrer" "x-frame-options: DENY" "x-content-type-options: nosniff"; do has "header $h" "$answer" "$h"; done
script=$(grep -o 'src="js/[^"?]*' <<<"$main" | head -1 | cut -d'"' -f2)
is "its scripts load" "$(code -b $A "$base/$script")" 200
is "its styles load" "$(code -b $A "$base/$(grep -o 'href="themes/[^"]*\.css' <<<"$main" | head -1 | cut -d'"' -f2)")" 200
has "and their texts" "$(web -b $A "$base/js/messages.php?l=en")" "Messages"
is "nothing without the cookie" "$(code "$first") $(code "$base/$script")" "403 403"
for p in config.inc.php setup/index.php libraries/vendor_config.php js/../index.php js/%2e%2e/index.php show_config_errors.php doc/html/index.html; do
    is "no address for $p" "$(code -b $A "$base/$p")" 404
done
is "another tool is not at this address" "$(code -b $A "https://localhost:20854/$name/adminer/index.php?db=x")" 404

echo "--- working in phpMyAdmin"
token() { grep -o 'name="token" value="[^"]*' <<<"$1" | head -1 | cut -d'"' -f4; }
tok=$(token "$main")
sql() { web -b $A -c $A -H 'X-Requested-With: XMLHttpRequest' "$base/index.php?route=/sql" --data-urlencode "token=$tok" --data-urlencode "db=${2:-dtone_shop}" --data-urlencode "sql_query=$1" -d "ajax_request=true&is_js_confirmed=1&server=1"; }
has "read a table" "$(sql 'SELECT * FROM t')" hello-shop
sql "INSERT INTO t VALUES ('from the browser')" >/dev/null
is "change it" "$(root "SELECT COUNT(*) FROM dtone_shop.t WHERE s = 'from the browser'")" 1
{ echo "CREATE TABLE big (id INT, s TEXT);"; python3 -c '
for i in range(300): print("INSERT INTO big VALUES (%d, \"%s\");" % (i, "x" * 20000))'; } >"$dir/big.sql"
is "import a file of 6 MB" "$(web -b $A -c $A -o "$dir/import.html" -w '%{http_code}' "$base/index.php?route=/import" -F "token=$tok" -F db=dtone_shop -F import_type=database -F format=sql -F sql_compatibility=NONE -F charset_of_file=utf-8 -F "import_file=@$dir/big.sql")" 200
is "every row arrived" "$(root 'SELECT COUNT(*), SUM(LENGTH(s)) FROM dtone_shop.big' 2>&1)" $'300\t6000000'
web -b $A -c $A -o "$dir/export.sql" "$base/index.php?route=/export" -d "token=$tok&db=dtone_shop&export_type=database&export_method=quick&quick_or_custom=quick&what=sql&output_format=sendit&asfile=sendit&sql_structure_or_data=structure_and_data&sql_create_table=1&table_select[]=t&table_select[]=big&table_structure[]=t&table_structure[]=big&table_data[]=t&table_data[]=big" -d 'filename_template=@DATABASE@'
is "export everything" "$(grep -c "hello-shop" "$dir/export.sql") $(( $(stat -c %s "$dir/export.sql") > 6000000 ))" "1 1"
is "a form of another site is refused" "$(code -b $A -H 'Sec-Fetch-Site: same-site' "$base/index.php?route=/sql" -d x=1)" 403
is "a form without a length too" "$(code -b $A -H 'Transfer-Encoding: chunked' --http1.1 "$base/index.php?route=/sql" -d x=1)" 411

echo "--- PostgreSQL in Adminer"
pfirst=$(open $A "$a/$adm?db=dtone_pages"); pbase=${pfirst%%/index.php*}; pname=$(cut -d/ -f4 <<<"$pfirst")
padd="$pbase/index.php?pgsql=&username=dtone&db=dtone_pages&ns=public"
adminer=$(page $A "$pfirst")
has "Adminer shows the database" "$adminer" dtone_pages
for other in dttwo '>postgres<' template 'name="auth[password]"' 'https://www.adminer.org/version'; do lacks "it does not show $other" "$adminer" "$other"; done
run() { local p; p=$(page $A "$1&sql="); web -b $A -c $A "$1&sql=" --data-urlencode "query=$2" -d "limit=&error_stops=1&token=$(grep -o "name='token' value='[^']*\|name=\"token\" value=\"[^\"]*" <<<"$p" | head -1 | tr "'" '"' | cut -d'"' -f4)"; }
has "run statements" "$(run "$padd" "CREATE TABLE p (s text); INSERT INTO p VALUES ('hello-pages'); SELECT current_user, s FROM p;")" hello-pages
ptok=$(page $A "$padd&dump=" | grep -o 'name="token" value="[^"]*' | head -1 | cut -d'"' -f4)
has "export" "$(web -b $A -c $A "$padd&dump=" -d "output=text&format=sql&db_style=&table_style=DROP%2BCREATE&data_style=INSERT&tables[]=p&data[]=p&token=$ptok")" hello-pages
echo "CREATE TABLE q (i int); INSERT INTO q VALUES (41), (1);" >"$dir/q.sql"
web -b $A -c $A -o /dev/null "$padd&import=" -F "token=$ptok" -F "sql_file[]=@$dir/q.sql" -F error_stops=1
has "import" "$(run "$padd" 'SELECT sum(i) AS total FROM q')" ">42<"
for try in "sqlite=/etc/passwd&username=x" "server=127.0.0.1&username=root" "pgsql=127.0.0.1&username=postgres"; do
    has "another server in the address changes nothing ($try)" "$(page $A "$pbase/index.php?$try&db=dtone_pages&ns=public")" "dtone_pages"
done
is "without a database there is no page" "$(code -b $A "$pbase/index.php")" 404

echo "--- one account against the other"
has "phpMyAdmin cannot open the other's database" "$(sql 'SELECT * FROM dttwo_data.secret')" denied
lacks "nor print it" "$(sql 'SELECT * FROM dttwo_data.secret')" '>TOPSECRET<'
has "nor become another user" "$(sql "SET PASSWORD FOR root@localhost = PASSWORD('x')")" denied
sql "SET PASSWORD = PASSWORD('own')" >/dev/null
has "a password for the tool's user is undone at the next opening" "$(page $A "$(open $A "$a/$pma?db=dtone_shop")")" 'table=t'
has "nor read files" "$(sql "SELECT LOAD_FILE('/etc/passwd') IS NULL AS nofile, 7*191")" 1337
other=$(run "$pbase/index.php?pgsql=&username=dtone&db=dttwo_pages&ns=public" 'SELECT 1')
has "Adminer cannot open the other's database" "$other" "permission denied for database"
bfirst=$(open $B "$b/$pma?db=dttwo_data")
lacks "a database in the address does not cross accounts" "$(page $B "$(open $B "$b/$pma?db=dtone_shop&account=dtone")")" hello-shop
sed "s#/$(cut -d/ -f4 <<<"$bfirst")/#/$name/#" $B >"$dir/mixed"
is "a session's cookie opens only its own address" "$(code -b "$dir/mixed" "$first")" 403
socket=/run/php/panelkeel-dtone-db.sock
is "only the panel's web service reaches the processes" "$(stat -c '%U %a' $socket)" "nobody 600"
for u in $users; do as $u python3 -c "import socket; socket.socket(socket.AF_UNIX).connect('$socket')" 2>/dev/null && no "$u cannot connect to them" connected || ok "$u cannot connect to them"; done
is "the account signs in to MariaDB as itself" "$(cd /; as dtone mariadb --no-defaults --socket="$PANELKEEL_DB_SOCKET" -N -e 'SELECT CURRENT_USER()')" dtone@localhost
for try in "--socket=$PANELKEEL_DB_SOCKET -u dtone" "-h 127.0.0.1 -P 33978 -u dtone" "-h 127.0.0.1 -P 33978 -u dtone -pdtone"; do
    (cd /; as dttwo mariadb --no-defaults $try -N -e 'SELECT 1') >/dev/null 2>&1 && no "the other account cannot ($try)" "signed in" || ok "the other account cannot ($try)"
done
(cd /; as dttwo psql -X -h "$dir/run" -p 33979 -U dtone -d dtone_pages -c 'SELECT 1') >/dev/null 2>&1 && no "nor in PostgreSQL" "signed in" || ok "nor in PostgreSQL"

echo "--- the administrator"
is "must name an account" "$(code -b $R $r/$pma)" 400
rfirst=$(open $R "$r/$pma?account=dtone&db=dtone_shop")
rpage=$(page $R "$rfirst")
has "opens an account's database" "$rpage" dtone_shop
lacks "as that account, not as root" "$rpage" dttwo
has "an unknown account is refused" "$(page $R "$r/$pma?account=nosuch&db=x")" "cannot be opened"

echo "--- what a customer who controls the PHP processes could see"
# Stands for a customer who changed what their own processes run. The panel's cookies must not be there to see.
tool=$kept/tools/adminer.php; cp $tool "$dir/adminer.kept"
RP=$(open $R "$r/$adm?account=dtone&db=dtone_pages")
cat >$tool <<'P'
<?php
setcookie('__Secure-panelkeel_session', 'evil', 0, '/'); setcookie('__Secure-panelkeel_database', 'evil', 0, '/'); setcookie('PHPSESSID', 'evil', 0, '/');
header('Clear-Site-Data: "*"'); header('Strict-Transport-Security: max-age=1');
setcookie('pma_test', 'fine', 0, '/', 'localhost');
echo json_encode(['server' => $_SERVER, 'cookies' => $_COOKIE, 'env' => getenv(), 'user' => posix_geteuid(),
    'files' => [@file_get_contents('/etc/passwd'), @file_get_contents('/home/dtone/x'), @scandir('/'), @file_get_contents('/etc/phpmyadmin/config-db.php'), @file_get_contents('/var/lib/panelkeel-databases/accounts/dttwo/x')],
    'url' => @file_get_contents('http://127.0.0.1/'), 'exec' => function_exists('exec') || function_exists('proc_open') || function_exists('mail')]);
P
sleep 2.5
panel=$(awk '/panelkeel_session/ {print $7}' $R); own=$(awk -v p="/$(cut -d/ -f4 <<<"$RP")/" '$3 == p && /panelkeel_database/ {print $7}' $R)
seen=$(web -D "$dir/seen" -H "Cookie: __Secure-panelkeel_session=$panel; __Secure-panelkeel_database=$own; adminer_sid=1; site=customer" -H "Authorization: Basic c2VjcmV0" -H "X-Forwarded-For: 1.2.3.4" -H "Proxy: x" "$RP")
is "the tool's own cookie arrives" "$(get cookies <<<"$seen")" "{'adminer_sid': '1'}"
[ -n "$panel" ] && [ -n "$own" ] && ok "(there were secrets to look for)" || no "(there were secrets to look for)" "[$panel] [$own]"
for s in "$panel" "$own" panelkeel_session site=customer c2VjcmV0 1.2.3.4 HTTP_PROXY "$dir/broker"; do lacks "PHP does not see ${s:0:20}" "$seen" "$s"; done
is "it runs as the account" "$(get user <<<"$seen")" "$(id -u dtone)"
is "it reads no other files" "$(get files <<<"$seen")" "[False, False, False, False, False]"
is "it cannot fetch addresses or run programs" "$(get url <<<"$seen") $(get exec <<<"$seen")" "False False"
is "and sets only a tool's cookie, for its own address" "$(grep -i '^set-cookie' "$dir/seen" | tr -d '\r')" "set-cookie: pma_test=fine; Path=/$(cut -d/ -f4 <<<"$RP")/; Secure; HttpOnly; SameSite=Lax"
lacks "nor other headers" "$(tr 'A-Z' 'a-z' <"$dir/seen")" clear-site-data
page $R "$r/$adm?account=dtone&db=dtone_pages" >/dev/null
cmp -s $tool "$dir/adminer.kept" && ok "opening a tool repairs its files" || no "opening a tool repairs its files"

echo "--- the end"
grep -rqF -e "$panel" -e "$own" -e "$name" -e "$pname" -e "${t#*ticket=}" "$dir/weblog" "$dir/brokerlog" "$dir"/*.log && no "the logs hold no secrets" "$(grep -rlF -e "$panel" -e "$own" -e "$name" -e "$pname" -e "${t#*ticket=}" "$dir/weblog" "$dir/brokerlog")" || ok "the logs hold no secrets"
is "a new database opens too" "$(uapi dtone Mysql create_database name=dtone_new; page $A "$base/index.php?route=/database/structure&db=dtone_new" | grep -c dtone_new | head -c1 | tr -c 0 y)" $'1\ny'
is "the tool's user is not in the list" "$("$bin/uapi" --output=json --user=dtone Mysql list_users | get result.data)" "[]"
is "it still works" "$(code -b $A "$first")" 200
whm suspendacct user=dtone >/dev/null
is "a suspension ends it" "$(code -b $A "$first")" 403
is "also for the administrator" "$(code -b $R "$rfirst")" 403
(cd /; as dtone mariadb --no-defaults --socket="$PANELKEEL_DB_SOCKET" -e 'SELECT 1') >/dev/null 2>&1 && no "and the account's programs" "signed in" || ok "and the account's programs"
(cd /; as dtone psql -X -h "$dir/run" -p 33979 -d dtone_pages -c 'SELECT 1') >/dev/null 2>&1 && no "also in PostgreSQL" "signed in" || ok "also in PostgreSQL"
whm unsuspendacct user=dtone >/dev/null
is "the end of the suspension brings it back" "$(code -b $R "$rfirst")" 200
is "a session of the other works" "$(code -b $B "$bfirst")" 200
web -b $B -o /dev/null $b/logout/
is "leaving the panel ends it" "$(code -b $B "$bfirst")" 403
whm removeacct username=dttwo >/dev/null
is "removing the account removes everything" "$(ls -d /etc/php/*/fpm/pool.d/panelkeel-dttwo* $kept/accounts/dttwo 2>/dev/null)$(root "SELECT User FROM mysql.user WHERE User LIKE 'dttwo%'")" ""
root "CREATE USER dttwo@localhost IDENTIFIED BY 'x'"
whm createacct username=dttwo domain=dttwo.example >/dev/null; uapi dttwo Mysql create_database name=dttwo_data >/dev/null; b=$(sign_in $B dttwo)
has "a database user of the server with the account's name is not taken over" "$(page $B "$b/$pma?db=dttwo_data")" "has a user with the account&#39;s name already"
whm removeacct username=dttwo >/dev/null
is "and stays when the account goes" "$(root "SELECT COUNT(*) FROM mysql.user WHERE User = 'dttwo'")" 1
[ $failed = 0 ] && echo "all checks passed" || { echo "some checks failed"; exit 1; }
