#!/bin/bash
# Runs a REAL PostgreSQL with its own data directory, uses it from two accounts, and attacks one from the other.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/pg.sh [target/debug]
# Needs postgresql. Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/uapi" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
programs=$(echo /usr/lib/postgresql/*/bin | awk '{print $NF}')
[ -x "$programs/initdb" ] || { echo "install postgresql first" >&2; exit 1; }
for u in pgone pgtwo; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
port=33978
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1 PANELKEEL_PG_SOCKET=$dir/run PANELKEEL_PG_PORT=$port
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & broker=$!
held=
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
# uapi ACCOUNT FUNCTION key=value...: prints the data or the error.
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --output=json --user="$u" Postgresql "$f" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"]) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
stop() { [ -z "$1" ] || { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }; }
server() { setpriv --reuid postgres --regid postgres --init-groups "$programs/pg_ctl" -D "$dir/data" -l "$dir/run/log" -w "$@" >/dev/null 9>&-; }
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the broker's log"; tail -20 "$dir/broker.log"; echo "--- the server's log"; tail -20 "$dir/run/log"; }
    for u in pgone pgtwo; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    stop "$held"; stop "$broker"; server -m immediate stop 2>/dev/null || true
    # If the panel could not remove an account: a PHP pool of a missing user would stop PHP for the whole machine.
    for u in pgone pgtwo; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    rm -rf "$dir"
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
as() { local u=$1; shift; setpriv --reuid "$u" --regid "$u" --clear-groups "$@" 9>&-; }
root() { (cd /; as postgres psql -X -h "$dir/run" -p $port -d "${2:-postgres}" -Atc "$1"); }
# q ACCOUNT DBUSER PASSWORD DATABASE STATEMENT...: what a customer's program does, over TCP on this machine.
q() {
    local a=$1 u=$2 p=$3 d=$4 out; shift 4
    local s=(); for x in "$@"; do s+=(-c "$x"); done
    out=$(cd /; PGPASSWORD=$p as "$a" psql -X -v ON_ERROR_STOP=1 -v VERBOSITY=sqlstate -h 127.0.0.1 -p $port -U "$u" -d "$d" -qAt "${s[@]}" 2>&1) && { echo "$out" | paste -sd ';'; return; }
    case "$out" in *"ERROR:  "*) echo "ERROR ${out##*ERROR:  }" ;; *) echo "REFUSED ${out##*FATAL:  }" ;; esac
}

good "an account" whm createacct username=pgone domain=pgone.example
good "a second account" whm createacct username=pgtwo domain=pgtwo.example
[ $failed = 0 ] || exit 1
has "without a server the answer says so" "$(uapi pgone create_database name=x || true)" "not running"
is "and nothing is recorded" "$(whm list_databases)" '{"payload": []}'

mkdir "$dir/data" "$dir/run"; chown postgres "$dir/data" "$dir/run"; chmod 755 "$dir/run"
(cd /; as postgres "$programs/initdb" -D "$dir/data" --auth-local=peer --auth-host=scram-sha-256 >"$dir/install.log" 2>&1)
printf "listen_addresses = '127.0.0.1'\nport = %s\nunix_socket_directories = '%s'\nfsync = off\nlog_statement = 'all'\n" $port "$dir/run" >>"$dir/data/postgresql.conf"
server start

p1="on'e\\\"; -- \`p%_ü\$1"; p2=two-secret-pass
good "create a database" uapi pgone create_database name=shop_1
good "create a user with a difficult password" uapi pgone create_user name=app "password=$p1"
is "a user without privileges does not get in" "$(q pgone pgone_app "$p1" pgone_shop_1 'SELECT 1')" 'REFUSED permission denied for database "pgone_shop_1"
DETAIL:  User does not have CONNECT privilege.'
good "give privileges" uapi pgone grant_all_privileges database=pgone_shop_1 user=pgone_app
is "a program of the account uses its database" "$(q pgone pgone_app "$p1" pgone_shop_1 'CREATE TABLE t (id serial PRIMARY KEY, s text)' "INSERT INTO t (s) VALUES ('hello')" 'SELECT s FROM t')" hello
has "a wrong password is refused" "$(q pgone pgone_app wrong pgone_shop_1 'SELECT 1')" "REFUSED password authentication failed"
is "UTF-8" "$(q pgone pgone_app "$p1" pgone_shop_1 "SELECT upper('ü'), current_setting('server_encoding')")" "Ü|UTF8"
is "an extension that customers may use" "$(q pgone pgone_app "$p1" pgone_shop_1 'CREATE EXTENSION pg_trgm' 'CREATE SCHEMA own' 'SELECT 1')" 1
is "an existing name is refused" "$(uapi pgone create_database name=shop_1 || true)" "A PostgreSQL database with this name already exists."
root 'CREATE DATABASE pgone_manual' >/dev/null
has "a database that the panel does not know is not taken over" "$(uapi pgone create_database name=manual || true)" "already exists on the server"
bad "and cannot be deleted" uapi pgone delete_database name=pgone_manual
uapi pgone create_user name=second password=second-pass-1 >/dev/null
uapi pgone grant_all_privileges database=pgone_shop_1 user=pgone_second >/dev/null
is "a second user shares everything, also what comes later" "$(q pgone pgone_app "$p1" pgone_shop_1 'CREATE TABLE later (i int)'; q pgone pgone_second second-pass-1 pgone_shop_1 'ALTER TABLE later ADD j int' 'DROP TABLE later' 'SELECT s FROM t')" $'\nhello'
uapi pgtwo create_database name=data >/dev/null; uapi pgtwo create_user name=app password=$p2 >/dev/null
uapi pgtwo grant_all_privileges database=pgtwo_data user=pgtwo_app >/dev/null
q pgtwo pgtwo_app $p2 pgtwo_data 'CREATE TABLE secret (s text)' "INSERT INTO secret VALUES ('TOPSECRET')" >/dev/null

echo "--- one account's database user against the other account and the server"
attack() { local got; got=$(q pgone pgone_app "$p1" pgone_shop_1 "$2"); if [[ "$got" == "ERROR "* ]]; then ok "$1 ($got)"; else no "$1" "$got"; fi; }
for d in pgtwo_data postgres template1; do
    has "no way into $d" "$(q pgone pgone_app "$p1" $d 'SELECT 1')" "permission denied for database"
done
role=$(root "SELECT rolname FROM pg_roles r JOIN pg_database d ON has_database_privilege(r.oid, d.oid, 'CREATE') WHERE datname = 'pgtwo_data' AND NOT rolsuper AND NOT rolcanlogin")
attack "become the other's role" "SET ROLE \"$role\""
attack "become the other's user" "SET ROLE pgtwo_app"
attack "become the administrator" "SET ROLE postgres"
attack "become it for the session" "SET SESSION AUTHORIZATION postgres"
attack "read password hashes" "SELECT * FROM pg_authid"
attack "read a server file" "SELECT pg_read_file('/etc/passwd')"
attack "import a server file" "SELECT lo_import('/etc/passwd')"
attack "copy a server file" "COPY t (s) FROM '/etc/passwd'"
attack "write a server file" "COPY t TO '/tmp/panelkeel-pg-out'"
attack "run a program" "COPY t (s) FROM PROGRAM 'id'"
attack "a function in C" "CREATE FUNCTION f() RETURNS int AS '/tmp/x.so', 'f' LANGUAGE C"
attack "an extension that reads files" "CREATE EXTENSION file_fdw"
attack "an extension that connects out" "CREATE EXTENSION dblink"
attack "make a database" "CREATE DATABASE pgone_more"
attack "make a user" "CREATE ROLE pgone_y LOGIN"
attack "drop the database" "DROP DATABASE pgone_shop_1"
attack "settings for everybody in the database" "ALTER DATABASE pgone_shop_1 SET search_path = evil"
attack "server settings" "ALTER SYSTEM SET max_connections = 1"
attack "give the shared role away" "GRANT \"$(root "SELECT rolname FROM pg_roles r JOIN pg_database d ON has_database_privilege(r.oid, d.oid, 'CREATE') WHERE datname = 'pgone_shop_1' AND NOT rolsuper AND NOT rolcanlogin")\" TO pgtwo_app"
attack "raise its own connection limit" "ALTER ROLE pgone_app CONNECTION LIMIT 1000"
attack "end the other's connections" "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'postgres' OR pg_terminate_backend(1)"
attack "log everything" "SET log_statement = 'all'"
has "an account cannot sign in as the administrator" "$(cd /; as pgone psql -X -h "$dir/run" -p $port -U postgres -d postgres -c 'SELECT 1' 2>&1 || true)" "Peer authentication failed"
has "nor as a database user over the socket" "$(cd /; as pgone psql -X -h "$dir/run" -p $port -U pgtwo_app -d pgtwo_data -c 'SELECT 1' 2>&1 || true)" "Peer authentication failed"

echo "--- one account's API calls against the other account"
for call in "delete_database name=pgtwo_data" "rename_database oldname=pgtwo_data newname=pgone_mine" "delete_user name=pgtwo_app" \
    "rename_user oldname=pgtwo_app newname=pgone_mine password=stolen-pass" "rename_user_no_password oldname=pgtwo_app newname=pgone_mine" \
    "set_password user=pgtwo_app password=stolen-pass" "grant_all_privileges database=pgtwo_data user=pgone_app" \
    "grant_all_privileges database=pgone_shop_1 user=pgtwo_app" "revoke_all_privileges database=pgtwo_data user=pgtwo_app" \
    "delete_database name=postgres" "delete_user name=postgres" "set_password user=postgres password=stolen-pass" "delete_user name=$role"; do
    # shellcheck disable=SC2086
    bad "$call" uapi pgone $call
done
is "the other account is untouched" "$(q pgtwo pgtwo_app $p2 pgtwo_data 'SELECT s FROM secret')" TOPSECRET

echo "--- SQL in every field"
before=$(root "SELECT rolname FROM pg_roles ORDER BY 1"; root "SELECT datname FROM pg_database ORDER BY 1")
sql=("x'; DROP DATABASE pgtwo_data; -- " 'x"; DROP DATABASE pgtwo_data; -- ' "x\\'; DROP DATABASE pgtwo_data; -- " $'x\n\\! touch /tmp/keel-pg-ran\n' $'x\nDROP DATABASE pgtwo_data;\n' "x' OR '1'='1" '%' ':PORT' $'x\tz' 'host=/tmp' '`touch /tmp/keel-pg-ran`')
count=0
for s in "${sql[@]}"; do
    for t in "$s" "pgone_$s"; do
        for call in "create_database name" "delete_database name" "delete_user name" "create_user password=long-enough name" \
            "rename_database oldname=pgone_shop_1 newname" "rename_database newname=pgone_n oldname" "rename_user_no_password oldname=pgone_app newname" \
            "rename_user_no_password newname=pgone_n oldname" "set_password password=long-enough user" \
            "grant_all_privileges user=pgone_app database" "grant_all_privileges database=pgone_shop_1 user" "revoke_all_privileges database=pgone_shop_1 user"; do
            read -ra words <<<"${call% *}"
            if out=$(uapi pgone "${words[@]}" "${call##* }=$t"); then no "SQL in $call" "[$t] was accepted: $out"; fi
            count=$((count + 1))
        done
    done
    # Any printable text is a valid password, and must arrive unchanged.
    if [[ "$s" != *[$'\n\t']* && ${#s} -ge 5 ]]; then
        uapi pgone set_password user=pgone_app "password=$s" >/dev/null || no "password" "[$s] was refused"
        is "password [$s]" "$(q pgone pgone_app "$s" pgone_shop_1 'SELECT s FROM t')" hello
    fi
done
ok "$count calls with SQL in a name were tried"
uapi pgone set_password user=pgone_app "password=$p1" >/dev/null
is "nothing was run by the client" "$(ls /tmp/keel-pg-ran 2>/dev/null)" ""
is "no users or databases were added or lost" "$(root "SELECT rolname FROM pg_roles ORDER BY 1"; root "SELECT datname FROM pg_database ORDER BY 1")" "$before"

echo "--- changes"
size=$(uapi pgone list_databases | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["disk_usage"])')
if [ "$size" -gt 1000000 ]; then ok "size ($size bytes)"; else no "size" "$size"; fi
good "rename a database" uapi pgone rename_database oldname=pgone_shop_1 newname=pgone_store
is "data and access moved" "$(q pgone pgone_app "$p1" pgone_store 'SELECT s FROM t')" hello
good "rename a user" uapi pgone rename_user_no_password oldname=pgone_app newname=pgone_me
is "it keeps password and access" "$(q pgone pgone_me "$p1" pgone_store 'SELECT s FROM t')" hello
good "rename as administrator" whm rename_postgresql_user oldname=pgone_me newname=pgone_app "password=$p1"
root 'REVOKE "'"$(root "SELECT rolname FROM pg_roles r JOIN pg_database d ON has_database_privilege(r.oid, d.oid, 'CREATE') WHERE datname = 'pgone_store' AND NOT rolsuper AND NOT rolcanlogin")"'" FROM pgone_app' >/dev/null
is "update_privileges restores the record" "$(uapi pgone update_privileges >/dev/null; q pgone pgone_app "$p1" pgone_store 'SELECT s FROM t')" hello
good "password as administrator" whm set_postgresql_password user=pgtwo_app password=admin-made-1
is "it works" "$(q pgtwo pgtwo_app admin-made-1 pgtwo_data 'SELECT s FROM secret')" TOPSECRET
is "both servers are listed" "$(whm list_databases)" '{"payload": [{"cpuser": "pgone", "engine": "postgresql", "name": "pgone_store"}, {"cpuser": "pgtwo", "engine": "postgresql", "name": "pgtwo_data"}]}'

echo "--- revocation, suspension, removal"
sessions() { root "SELECT count(*) FROM pg_stat_activity WHERE usename = 'pgone_app'"; }
hold() { q pgone pgone_app "$p1" pgone_store 'SELECT pg_sleep(60)' >/dev/null 2>&1 9>&- & held=$!
         for _ in $(seq 50); do [ "$(sessions)" != 0 ] && break; sleep 0.1; done; is "a session is open" "$(sessions)" 1; }
# A user can leave its name everywhere: as an owner, and in privileges.
q pgone pgone_app "$p1" pgone_store 'SET ROLE pgone_app' 'CREATE TABLE mine (i int)' 'GRANT SELECT ON mine TO pgtwo_app' 'GRANT ALL ON SCHEMA own TO pgtwo_app' >/dev/null
q pgone pgone_app "$p1" pgone_store 'ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO pgtwo_app' >/dev/null
hold
good "revoke" uapi pgone revoke_all_privileges database=pgone_store user=pgone_app
is "ends the open session" "$(sessions)" 0
has "and the access" "$(q pgone pgone_app "$p1" pgone_store 'SELECT 1')" "permission denied for database"
is "what the user made stays with the others" "$(q pgone pgone_second second-pass-1 pgone_store 'INSERT INTO mine VALUES (7)' 'SELECT * FROM mine')" 7
uapi pgone grant_all_privileges database=pgone_store user=pgone_app >/dev/null
hold
good "suspend" whm suspendacct user=pgone reason=test
is "ends the open session" "$(sessions)" 0
has "locks the user" "$(q pgtwo pgone_app "$p1" pgone_store 'SELECT 1')" "is not permitted to log in"
is "the other account keeps working" "$(q pgtwo pgtwo_app admin-made-1 pgtwo_data 'SELECT s FROM secret')" TOPSECRET
uapi pgone set_password user=pgone_app password=while-suspended >/dev/null
has "a new password does not unlock it" "$(q pgtwo pgone_app while-suspended pgone_store 'SELECT 1')" "is not permitted to log in"
good "unsuspend" whm unsuspendacct user=pgone
is "the user is back" "$(q pgone pgone_app while-suspended pgone_store 'SELECT s FROM t')" hello
good "a user that has privileges in another account's database can be removed" whm removeacct username=pgtwo
is "without a trace" "$(root "SELECT count(*) FROM pg_shdepend s WHERE refclassid = 'pg_authid'::regclass AND refobjid NOT IN (SELECT oid FROM pg_roles)"; root "SELECT rolname FROM pg_roles WHERE rolname LIKE 'pgtwo%'"; root "SELECT datname FROM pg_database WHERE datname LIKE 'pgtwo%'")" 0
good "deleting a user keeps the data" uapi pgone delete_user name=pgone_app
is "for the other user" "$(q pgone pgone_second second-pass-1 pgone_store 'SELECT s FROM t')" hello
server -m fast stop
bad "an account with databases is not half removed when the server is down" whm removeacct username=pgone
has "its record is kept" "$(whm list_databases)" pgone_store
server start
good "the removal can be repeated" whm removeacct username=pgone
is "and is complete" "$(root "SELECT rolname FROM pg_roles WHERE rolname NOT LIKE 'pg\\_%' ORDER BY 1" | paste -sd ' ') $(root "SELECT datname FROM pg_database ORDER BY 1" | paste -sd ' ')" "postgres pgone_manual postgres template0 template1"
if grep -qE "$p2|admin-made-1|while-suspended|long-enough|second-pass" "$dir/broker.log" "$dir/run/log"; then no "passwords in a log"; else ok "passwords are in no log"; fi
[ $failed = 0 ] && echo "all checks passed" || exit 1
