#!/bin/bash
# Runs a REAL MariaDB with its own data directory, uses it from two accounts, and attacks one from the other.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/db.sh [target/debug]
# Needs mariadb-server and PHP with mysqli. Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
. "$(dirname "$0")/gate.sh"
# The settings that deploy/setup/40-db.sh installs.
conf=$(realpath "$(dirname "$0")/../deploy/mariadb-panelkeel.cnf")
[ -x "$bin/uapi" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
for u in dbone dbtwo; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1 PANELKEEL_DB_SOCKET=$dir/run/db.sock PANELKEEL_DB_SETTINGS=$dir/changed.cnf
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & broker=$!
server=; held=
# Addresses that stand for other computers.
other=192.0.2.77; third=198.51.100.9; port=33977
for a in $other $third; do ip address add "$a/32" dev lo; done
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
# uapi ACCOUNT FUNCTION key=value...: prints the data or the error.
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --output=json --user="$u" Mysql "$f" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"]) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
stop() { [ -z "$1" ] || { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }; }
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the broker's log"; tail -20 "$dir/broker.log"; }
    for u in dbone dbtwo; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    stop "$held"; stop "$broker"; stop "$server"; stop_gate
    # If the panel could not remove an account: a PHP pool of a missing user would stop PHP for the whole machine.
    for u in dbone dbtwo; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    for a in $other $third; do ip address del "$a/32" dev lo 2>/dev/null || true; done
    rm -rf "$dir" /tmp/panelkeel-db-*
}
trap finish EXIT
for _ in $(seq 50); do [ -S "$PANELKEEL_SOCKET" ] && break; sleep 0.1; done
failed=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1: ${2:-}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
good() { local n=$1 out; shift; if out=$("$@"); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@"); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
root() { mariadb --no-defaults --socket="$PANELKEEL_DB_SOCKET" --user=root --batch --skip-column-names -e "$1"; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@" 9>&-; }
cat > "$dir/q.php" <<'P'
<?php // SOCKET USER PASSWORD DATABASE STATEMENT...: what a customer's program does.
mysqli_report(MYSQLI_REPORT_OFF);
[, $socket, $user, $password, $db] = $argv;
$local = $socket[0] === "/";
$c = @new mysqli($local ? "localhost" : $socket, $user, $password, $db, $local ? 0 : (int) getenv("PORT"), $local ? $socket : null);
if ($c->connect_errno) { echo "REFUSED {$c->connect_errno}"; exit(1); }
foreach (array_slice($argv, 5) as $sql) {
    $r = $c->query($sql);
    if ($r === false) { echo "ERROR {$c->errno}"; exit(1); }
    if ($r !== true) echo implode(";", array_map(fn($x) => implode(",", $x), $r->fetch_all()));
}
P
# q ACCOUNT DBUSER PASSWORD DATABASE STATEMENT...
q() { local a=$1; shift; as "$a" php "$dir/q.php" "$PANELKEEL_DB_SOCKET" "$@" || true; }

good "an account can be made without a database server" whm createacct username=dbone domain=dbone.example
good "a second account" whm createacct username=dbtwo domain=dbtwo.example
[ $failed = 0 ] || exit 1
has "without a server the answer says so" "$(uapi dbone create_database name=x || true)" "not running"
is "and nothing is recorded" "$(whm list_databases)" '{"payload": []}'

mkdir "$dir/data" "$dir/run" "$dir/open"; chown mysql "$dir/data" "$dir/run" "$dir/open"
mariadb-install-db --no-defaults --user=mysql --datadir="$dir/data" --auth-root-authentication-method=socket --skip-test-db >"$dir/install.log" 2>&1
start_server() {
    printf '!include %s\n' "$conf" "$PANELKEEL_DB_SETTINGS" >"$dir/my.cnf"; [ -e "$PANELKEEL_DB_SETTINGS" ] || sed -i 2d "$dir/my.cnf"
    mariadbd --defaults-file="$dir/my.cnf" --user=mysql --datadir="$dir/data" --port=$port --socket="$PANELKEEL_DB_SOCKET" --pid-file="$dir/run/pid" >>"$dir/db.log" 2>&1 9>&- & server=$!
    for _ in $(seq 150); do root 'SELECT 1' >/dev/null 2>&1 && break; sleep 0.2; done
}
start_server
is "the server listens for this machine only" "$(root 'SELECT @@bind_address')" 127.0.0.1
before=$(root "SELECT User, Host FROM mysql.global_priv ORDER BY 1, 2")

p1="on'e\\\"; -- \`p%_ü\$1"; p2=two-secret-pass
good "create a database" uapi dbone create_database name=shop_1
good "create a user with a difficult password" uapi dbone create_user name=app "password=$p1"
good "give privileges" uapi dbone set_privileges_on_database database=dbone_shop_1 user=dbone_app "privileges=ALL PRIVILEGES"
is "a program of the account uses its database" "$(q dbone dbone_app "$p1" dbone_shop_1 'CREATE TABLE t (id INT PRIMARY KEY, s TEXT)' "INSERT INTO t VALUES (1, 'hello')" 'SELECT s FROM t')" hello
is "a wrong password is refused" "$(q dbone dbone_app wrong dbone_shop_1 'SELECT 1')" "REFUSED 1045"
is "privileges" "$(uapi dbone get_privileges_on_database database=dbone_shop_1 user=dbone_app)" '["ALL PRIVILEGES"]'
is "an existing name is refused" "$(uapi dbone create_database name=shop_1 || true)" "A database with this name already exists."
root 'CREATE DATABASE dbone_manual'
has "a database that the panel does not know is not taken over" "$(uapi dbone create_database name=manual || true)" "already exists on the server"
bad "and cannot be deleted" uapi dbone delete_database name=dbone_manual
uapi dbtwo create_database name=data >/dev/null; uapi dbtwo create_user name=app password=$p2 >/dev/null
uapi dbtwo set_privileges_on_database database=dbtwo_data user=dbtwo_app "privileges=ALL PRIVILEGES" >/dev/null
q dbtwo dbtwo_app $p2 dbtwo_data 'CREATE TABLE secret (s TEXT)' "INSERT INTO secret VALUES ('TOPSECRET')"

echo "--- one account's database user against the other account and the server"
attack() { local got; got=$(q dbone dbone_app "$p1" dbone_shop_1 "$2"); if [[ "$got" == "ERROR "* ]]; then ok "$1 ($got)"; else no "$1" "$got"; fi; }
is "sees only its own databases" "$(q dbone dbone_app "$p1" dbone_shop_1 'SHOW DATABASES')" "dbone_shop_1;information_schema"
attack "read the other's table" "SELECT * FROM dbtwo_data.secret"
attack "read password hashes" "SELECT * FROM mysql.global_priv"
attack "make a database" "CREATE DATABASE dbone_more"
# Without the escape in GRANT, the underscore would match any character.
root 'CREATE DATABASE dboneXshopX1'
attack "a name that matches as a pattern" "CREATE TABLE dboneXshopX1.t (i INT)"
root 'DROP DATABASE dboneXshopX1'
attack "pass privileges on" "GRANT SELECT ON dbone_shop_1.* TO 'dbtwo_app'@'localhost'"
attack "make a user" "CREATE USER 'dbone_y'@'localhost'"
attack "write a file" "SELECT 'x' INTO OUTFILE '/tmp/panelkeel-db-outfile'"
attack "read a server file" "LOAD DATA INFILE '/etc/passwd' INTO TABLE t"
is "LOAD_FILE gives nothing" "$(q dbone dbone_app "$p1" dbone_shop_1 "SELECT ISNULL(LOAD_FILE('/etc/passwd'))")" 1
for engine in MyISAM Aria InnoDB; do
    q dbone dbone_app "$p1" dbone_shop_1 "CREATE TABLE panelkeel_db_out (i INT) ENGINE=$engine DATA DIRECTORY='$dir/open' INDEX DIRECTORY='$dir/open'" 'DROP TABLE IF EXISTS gone' >/dev/null
    is "$engine tables stay in the data directory" "$(find "$dir/open" -mindepth 1)" ""
    q dbone dbone_app "$p1" dbone_shop_1 'DROP TABLE IF EXISTS panelkeel_db_out'
done
attack "code that runs as root" "CREATE DEFINER='root'@'localhost' PROCEDURE p() SELECT 1"
attack "a view that runs as the other" "CREATE DEFINER='dbtwo_app'@'localhost' VIEW v AS SELECT 1"
attack "move a table to the other" "RENAME TABLE t TO dbtwo_data.t"
attack "server settings" "SET GLOBAL max_connections=1"
is "other sessions are hidden" "$(q dbone dbone_app "$p1" dbone_shop_1 "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER <> 'dbone_app'")" 0
is "an account cannot sign in as root" "$(q dbone root '' mysql 'SELECT 1')" "REFUSED 1698"

echo "--- one account's API calls against the other account"
for call in "delete_database name=dbtwo_data" "rename_database oldname=dbtwo_data newname=dbone_mine" "check_database name=dbtwo_data" \
    "repair_database name=dbtwo_data" "dump_database_schema dbname=dbtwo_data" "delete_user name=dbtwo_app" "list_routines database_user=dbtwo_app" \
    "rename_user oldname=dbtwo_app newname=dbone_mine" "set_password user=dbtwo_app password=stolen-pass" \
    "set_privileges_on_database database=dbtwo_data user=dbone_app privileges=SELECT" \
    "set_privileges_on_database database=dbone_shop_1 user=dbtwo_app privileges=SELECT" \
    "get_privileges_on_database database=dbtwo_data user=dbtwo_app" "revoke_access_to_database database=dbtwo_data user=dbtwo_app" \
    "delete_database name=mysql" "delete_user name=root" "set_password user=root password=stolen-pass" "dump_database_schema dbname=mysql"; do
    # shellcheck disable=SC2086
    bad "$call" uapi dbone $call
done
is "the other account is untouched" "$(q dbtwo dbtwo_app $p2 dbtwo_data 'SELECT s FROM secret')" TOPSECRET

echo "--- SQL in every field"
sql=("x'; DROP DATABASE dbtwo_data; -- " 'x`; DROP DATABASE dbtwo_data; -- ' "x\\'; DROP DATABASE dbtwo_data; -- " $'x\n\\! touch /tmp/keel-db-ran\n' $'x\nDROP DATABASE dbtwo_data;\n' "x' OR '1'='1" 'x`.* TO root; -- ' '%' 'dbtwo%' '"; --' $'x\tz')
count=0
for s in "${sql[@]}"; do
    for s in "$s" "dbone_$s"; do
        for call in "create_database name" "delete_database name" "check_database name" "repair_database name" "dump_database_schema dbname" \
            "delete_user name" "list_routines database_user" "setup_db_and_user prefix" "create_user password=long-enough name" \
            "rename_database oldname=dbone_shop_1 newname" "rename_database newname=dbone_n oldname" "rename_user oldname=dbone_app newname" \
            "rename_user newname=dbone_n oldname" "set_password password=long-enough user" \
            "set_privileges_on_database user=dbone_app privileges=SELECT database" "set_privileges_on_database database=dbone_shop_1 privileges=SELECT user" \
            "set_privileges_on_database database=dbone_shop_1 user=dbone_app privileges" "get_privileges_on_database user=dbone_app database" \
            "get_privileges_on_database database=dbone_shop_1 user" "revoke_access_to_database user=dbone_app database"; do
            read -ra words <<<"${call% *}"
            if out=$(uapi dbone "${words[@]}" "${call##* }=$s"); then no "SQL in $call" "[$s] was accepted: $out"; fi
            count=$((count + 1))
        done
        # Any printable text is a valid password, and must arrive unchanged.
        if [[ "$s" != *[$'\n\t']* && ${#s} -ge 5 ]]; then
            uapi dbone set_password user=dbone_app "password=$s" >/dev/null || no "password" "[$s] was refused"
            is "password [$s]" "$(q dbone dbone_app "$s" dbone_shop_1 'SELECT s FROM t')" hello
        fi
    done
done
ok "$count calls with SQL in a name or privilege were tried"
uapi dbone set_password user=dbone_app "password=$p1" >/dev/null
is "nothing was run by the client" "$(ls /tmp/keel-db-ran 2>/dev/null)" ""
is "the other account is untouched" "$(q dbtwo dbtwo_app $p2 dbtwo_data 'SELECT s FROM secret')" TOPSECRET
is "no users were added" "$(root "SELECT User, Host FROM mysql.global_priv WHERE User NOT IN ('dbone_app', 'dbtwo_app') ORDER BY 1, 2")" "$before"
is "privileges stayed" "$(uapi dbone get_privileges_on_database database=dbone_shop_1 user=dbone_app)" '["ALL PRIVILEGES"]'

echo "--- maintenance"
q dbone dbone_app "$p1" dbone_shop_1 $'CREATE TABLE `we``ird\n\\! touch /tmp/keel-db-ran\n; DROP DATABASE dbtwo_data; --` (i INT)'
is "a table with a hostile name exists" "$(root "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_NAME LIKE 'we%touch%DROP%'")" 1
has "check, with a hostile table name" "$(uapi dbone check_database name=dbone_shop_1)" '{"msg_text": "OK", "msg_type": "status", "table": "t"}'
has "repair" "$(uapi dbone repair_database name=dbone_shop_1)" '"msg_type": "note", "table": "t"'
has "structure" "$(uapi dbone dump_database_schema dbname=dbone_shop_1)" 'CREATE TABLE `t`'
is "without data" "$(uapi dbone dump_database_schema dbname=dbone_shop_1 | grep -c hello)" 0
size=$(uapi dbone list_databases | python3 -c 'import json,sys; print([d["disk_usage"] for d in json.load(sys.stdin) if d["database"]=="dbone_shop_1"][0])')
if [ "$size" -gt 0 ]; then ok "size ($size bytes)"; else no "size" "$size"; fi
is "server version" "$(uapi dbone get_server_information | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')" "$(root 'SELECT VERSION()' | cut -d- -f1)"
is "narrower privileges" "$(uapi dbone set_privileges_on_database database=dbone_shop_1 user=dbone_app privileges=SELECT,INSERT >/dev/null; uapi dbone get_privileges_on_database database=dbone_shop_1 user=dbone_app)" '["INSERT", "SELECT"]'
is "take effect" "$(q dbone dbone_app "$p1" dbone_shop_1 'SELECT s FROM t') $(q dbone dbone_app "$p1" dbone_shop_1 'DROP TABLE t')" "hello ERROR 1142"
root "REVOKE ALL PRIVILEGES ON \`dbone\\_shop\\_1\`.* FROM 'dbone_app'@'localhost'"
is "update_privileges restores the record" "$(uapi dbone update_privileges >/dev/null; uapi dbone get_privileges_on_database database=dbone_shop_1 user=dbone_app)" '["INSERT", "SELECT"]'
uapi dbone set_privileges_on_database database=dbone_shop_1 user=dbone_app "privileges=ALL PRIVILEGES" >/dev/null

echo "--- other computers"
# far ADDRESS USER PASSWORD DATABASE STATEMENT...: from that address, which is also the server's.
far() { PORT=$port php "$dir/q.php" "$@" || true; }
has "a closed server is mentioned" "$("$bin/uapi" --output=json --user=dbone Mysql add_host host=$other/32)" "accepts no connections from other computers"
is "the list" "$(uapi dbone get_host_notes)" "{\"$other/32\": \"\"}"
has "a wrong setting is refused" "$(whm update_sql_config 'data=[{"section":"mysqld","name":"max_connections","value":"many"}]' || true)" "not valid"
has "a value that only the server refuses" "$(whm update_sql_config 'data=[{"section":"mysqld","name":"collation-server","value":"klingon"}]' || true)" "does not accept"
is "and not left in the file" "$(ls "$PANELKEEL_DB_SETTINGS" 2>/dev/null)" ""
has "open the server" "$(whm update_sql_config 'data=[{"section":"mysqld","name":"bind-address","value":"0.0.0.0"},{"section":"mysqld","name":"max_connections","value":"77"}]')" "Restart"
stop "$server"; start_server
is "the settings win" "$(root 'SELECT @@bind_address, @@max_connections' | tr '\t' ' ')" "0.0.0.0 77"
is "a listed computer gets in" "$(far $other dbone_app "$p1" dbone_shop_1 'SELECT s FROM t')" hello
is "with the same privileges" "$(far $other dbone_app "$p1" dbone_shop_1 'DROP DATABASE dbtwo_data')" "ERROR 1044"
is "not with a wrong password" "$(far $other dbone_app wrong dbone_shop_1 'SELECT 1')" "REFUSED 1045"
is "another computer does not get in" "$(far $third dbone_app "$p1" dbone_shop_1 'SELECT 1')" "REFUSED 1130"
is "nor another account's user" "$(far $other dbtwo_app $p2 dbtwo_data 'SELECT 1')" "REFUSED 1045"
is "nor root" "$(far $other root '' mysql 'SELECT 1')" "REFUSED 1045"
bad "another account's list" uapi dbtwo delete_host host=$other/32
for h in "$other' OR 1=1; -- " "%'@'%" 'a_b' localhost 127.0.0.1 $'x\nDROP DATABASE dbtwo_data;' '' '10.0.0.1/8' '::/0'; do bad "the host [${h@Q}]" uapi dbone add_host "host=$h"; done
uapi dbone create_user name=late password=late-secret >/dev/null
uapi dbone set_privileges_on_database database=dbone_shop_1 user=dbone_late privileges=SELECT >/dev/null
is "a later user gets in too" "$(far $other dbone_late late-secret dbone_shop_1 'SELECT s FROM t')" hello
is "with its own privileges" "$(far $other dbone_late late-secret dbone_shop_1 'DROP TABLE t')" "ERROR 1142"
uapi dbone set_password user=dbone_late password=late-other >/dev/null
is "a new password counts everywhere" "$(far $other dbone_late late-secret dbone_shop_1 'SELECT 1') $(far $other dbone_late late-other dbone_shop_1 'SELECT 1')" "REFUSED 1045 1"
uapi dbone rename_user oldname=dbone_late newname=dbone_last >/dev/null
is "and a new name" "$(far $other dbone_late late-other dbone_shop_1 'SELECT 1') $(far $other dbone_last late-other dbone_shop_1 'SELECT s FROM t')" "REFUSED 1045 hello"
far $other dbone_app "$p1" dbone_shop_1 'CREATE VIEW far AS SELECT 1' >/dev/null
uapi dbone add_host host=198.51.100.% >/dev/null; uapi dbone add_host_note host=198.51.100.% "note=it's %" >/dev/null
is "a pattern" "$(far $third dbone_app "$p1" dbone_shop_1 'SELECT s FROM t') $(uapi dbone get_host_notes)" "hello {\"$other/32\": \"\", \"198.51.100.%\": \"it's %\"}"
whm suspendacct user=dbone >/dev/null
is "suspension locks other computers out" "$(far $other dbone_app "$p1" dbone_shop_1 'SELECT 1')" "REFUSED 4151"
whm unsuspendacct user=dbone >/dev/null
is "until it ends" "$(far $other dbone_app "$p1" dbone_shop_1 'SELECT s FROM t')" hello
far $other dbone_app "$p1" dbone_shop_1 'SELECT SLEEP(60)' >/dev/null 2>&1 9>&- & held=$!
for _ in $(seq 50); do [ "$(root "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER='dbone_app'")" != 0 ] && break; sleep 0.1; done
has "removing the host tells about its view" "$("$bin/uapi" --output=json --user=dbone Mysql delete_host host=$other/32)" "1 views"
is "closes the open connection" "$(root "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER='dbone_app'")" 0
held=
is "and the way in" "$(far $other dbone_app "$p1" dbone_shop_1 'SELECT 1')" "REFUSED 1130"
is "programs here go on" "$(q dbone dbone_app "$p1" dbone_shop_1 'SELECT s FROM t' 'DROP VIEW far')" hello
uapi dbone delete_user name=dbone_last >/dev/null
is "a deleted user is gone everywhere" "$(root "SELECT Host FROM mysql.global_priv WHERE User IN ('dbone_late', 'dbone_last')")" ""
good "the root user's password" whm set_local_mysql_root_password password=root-made-this-1
is "works beside the socket" "$(q dbone root root-made-this-1 mysql 'SELECT 1') $(root 'SELECT 1')" "1 1"
is "an account cannot sign in as root without it" "$(q dbone root '' mysql 'SELECT 1')" "REFUSED 1698"
good "advice" whm get_database_optimizations

good "rename a database" uapi dbone rename_database oldname=dbone_shop_1 newname=dbone_store
is "data and access moved" "$(q dbone dbone_app "$p1" dbone_store 'SELECT s FROM t')" hello
is "nothing is left of the old one" "$(root "SHOW DATABASES LIKE 'dbone%'" | sort | tr '\n' ' ')$(root "SELECT COUNT(*) FROM mysql.db WHERE Db LIKE '%shop%'")" "dbone_manual dbone_store 0"
q dbone dbone_app "$p1" dbone_store 'CREATE VIEW v AS SELECT * FROM t' 'CREATE PROCEDURE hello() SELECT 1'
has "a database with a view is not renamed" "$(uapi dbone rename_database oldname=dbone_store newname=dbone_other || true)" "not supported yet"
is "and still works" "$(q dbone dbone_app "$p1" dbone_store 'SELECT s FROM v')" hello
is "routines" "$(uapi dbone list_routines database_user=dbone_app)" '["dbone_store.hello"]'
has "a user that owns code is not renamed" "$(uapi dbone rename_user oldname=dbone_app newname=dbone_me || true)" "would stop working"
q dbone dbone_app "$p1" dbone_store 'DROP VIEW v' 'DROP PROCEDURE hello'
root 'LOCK TABLES dbone_store.t WRITE; SELECT SLEEP(14)' >/dev/null & locker=$!
sleep 1
has "renaming a busy database fails" "$(uapi dbone rename_database oldname=dbone_store newname=dbone_other || true)" "busy"
wait $locker
is "and is undone" "$(q dbone dbone_app "$p1" dbone_store 'SELECT s FROM t') $(root "SHOW DATABASES LIKE 'dbone_other'")$(uapi dbone get_privileges_on_database database=dbone_store user=dbone_app)" 'hello ["ALL PRIVILEGES"]'
good "rename a user" uapi dbone rename_user oldname=dbone_app newname=dbone_me
is "it keeps password and access" "$(q dbone dbone_me "$p1" dbone_store 'SELECT s FROM t')" hello
good "rename as administrator" whm rename_mysql_user oldname=dbone_me newname=dbone_app
good "password as administrator" whm set_mysql_password user=dbtwo_app password=admin-made-1
is "it works" "$(q dbtwo dbtwo_app admin-made-1 dbtwo_data 'SELECT s FROM secret')" TOPSECRET
made=$(uapi dbone setup_db_and_user prefix=wp)
get() { python3 -c 'import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])' "$made" "$1"; }
is "a random database and user work" "$(q dbone "$(get database_user)" "$(get database_user_password)" "$(get database)" 'CREATE TABLE t (i INT)' 'SELECT COUNT(*) FROM t')" 0

echo "--- revocation, suspension, removal"
hold() { php "$dir/q.php" "$PANELKEEL_DB_SOCKET" dbone_app "$p1" dbone_store 'SELECT SLEEP(60)' >/dev/null 2>&1 9>&- & held=$!
         for _ in $(seq 50); do [ "$(sessions)" != 0 ] && break; sleep 0.1; done; is "a session is open" "$(sessions)" 1; }
sessions() { root "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER = 'dbone_app'"; }
hold
good "revoke" uapi dbone revoke_access_to_database database=dbone_store user=dbone_app
is "ends the open session" "$(sessions)" 0
is "and the access" "$(q dbone dbone_app "$p1" dbone_store 'SELECT 1')" "REFUSED 1044"
uapi dbone set_privileges_on_database database=dbone_store user=dbone_app "privileges=ALL PRIVILEGES" >/dev/null
hold
good "suspend" whm suspendacct user=dbone reason=test
is "ends the open session" "$(sessions)" 0
is "locks the user" "$(q dbtwo dbone_app "$p1" dbone_store 'SELECT 1')" "REFUSED 4151"
is "the other account keeps working" "$(q dbtwo dbtwo_app admin-made-1 dbtwo_data 'SELECT s FROM secret')" TOPSECRET
uapi dbone set_password user=dbone_app password=while-suspended >/dev/null
is "a new password does not unlock it" "$(q dbtwo dbone_app while-suspended dbone_store 'SELECT 1')" "REFUSED 4151"
good "unsuspend" whm unsuspendacct user=dbone
is "the user is back" "$(q dbone dbone_app while-suspended dbone_store 'SELECT s FROM t')" hello
hold_pw=$p1; p1=while-suspended; hold; p1=$hold_pw
good "remove the account" whm removeacct username=dbone
is "its databases and users are gone" "$(root "SHOW DATABASES LIKE 'dbone%'")|$(root "SELECT User FROM mysql.global_priv WHERE User LIKE 'dbone%'")|$(root "SELECT Db FROM mysql.db WHERE Db LIKE 'dbone%'")|$(sessions)" "dbone_manual|||0"
is "the other account keeps working" "$(q dbtwo dbtwo_app admin-made-1 dbtwo_data 'SELECT s FROM secret')" TOPSECRET
stop "$server"; server=
bad "an account with databases is not half removed when the server is down" whm removeacct username=dbtwo
is "its record is kept" "$(whm list_databases)" '{"payload": [{"cpuser": "dbtwo", "engine": "mysql", "name": "dbtwo_data"}]}'
start_server
good "the removal can be repeated" whm removeacct username=dbtwo
is "and is complete" "$(root "SHOW DATABASES LIKE 'dbtwo%'")$(ls /etc/php/*/fpm/pool.d/panelkeel-dbtwo.conf 2>/dev/null)$(getent passwd dbtwo)" ""
if grep -qE "$p2|admin-made-1|while-suspended|long-enough|late-secret|late-other|root-made-this|DROP DATABASE.*IDENTIFIED" "$dir/broker.log"; then no "passwords in the log"; else ok "passwords are not in the log"; fi
[ $failed = 0 ] && echo "all checks passed" || exit 1
