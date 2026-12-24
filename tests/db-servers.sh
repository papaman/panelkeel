#!/bin/bash
# Databases on ANOTHER server, with the panel installed as on a server: activation, accounts on both, backups, SSH,
# a server that fails, one that attacks, and attacks from an account.
# Works on a throwaway copy of this machine (tests/with-systemd.sh), so nothing has to be cleaned up:
#   PANELKEEL_E2E=1 tests/db-servers.sh [target/debug]
# The other server is a second MariaDB with an SSH server, in a network of its own. FAR_ROOT names a folder with
# another system that has a newer MariaDB, for example the copied folders of its container image.
# Build first: cargo build --workspace. Needs mariadb-server, openssh-server, sudo, phpmyadmin, PHP and Apache.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/panelkeel-link" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
if [ "${2:-}" != inside ]; then
    # Only one test at a time may change this machine.
    exec 9>/run/lock/panelkeel-system-tests; flock 9
    status=0; tests/with-systemd.sh "$PWD/tests/db-servers.sh" "$bin" inside "${FAR_ROOT:-}" 9>&- || status=$?
    exit $status
fi
far_root=${3:-} finished=
trap '[ "$finished" ] || { echo "FAIL the test did not reach its end"; tail -n 20 /tmp/far-install.log /tmp/far.log; }' EXIT

failed=0
ok() { echo "ok   $1${PANELKEEL_TEST_TIME:+ ($SECONDS)}"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:900}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
whm() { "$bin/whmapi1" --output=json "$@" | python3 -Ic 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") and not sys.argv[1:] else m["reason"]); sys.exit(1-m["result"])' ${REASON:+x}; }
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --output=json --user="$u" Mysql "$f" "$@" | python3 -Ic 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"]) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
until_() { local end=$((SECONDS + $1)); shift; until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 0.2; done; }
as() { local u=$1; shift; setpriv --reuid "$u" --regid "$u" --clear-groups "$@"; }
root() { mariadb --no-defaults --user=root -N -e "$1"; }
use() { whm remote_mysql_initiate_profile_activation "name=$1"; }

# --- The panel, as the installer sets it up.
export address=198.51.100.10
for part in 10-web 40-db 46-db-tools; do sh -eu deploy/setup/$part.sh >/tmp/setup.log 2>&1 || { cat /tmp/setup.log; exit 1; }; done
useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-web
install -d /usr/libexec/panelkeel; install -d -o root -g panelkeel-web -m 0750 /etc/panelkeel/tls
install -m 0755 "$bin"/panelkeel-{broker,web,gate,function,link,transport,backup} "$bin"/{whmapi1,pkgacct,restorepkg} /usr/libexec/panelkeel/
openssl req -x509 -newkey rsa:2048 -nodes -days 5 -subj /CN=server.example.com -keyout /etc/panelkeel/tls/panel.pem -out /tmp/panel.crt 2>/dev/null
cat /tmp/panel.crt >> /etc/panelkeel/tls/panel.pem
chgrp panelkeel-web /etc/panelkeel/tls/panel.pem; chmod 0640 /etc/panelkeel/tls/panel.pem
printf 'PANELKEEL_WEB_UID=%s\nPANELKEEL_SHARED_IP=%s\nPANELKEEL_DEBUG=1\n' "$(id -u panelkeel-web)" $address > /etc/panelkeel/panelkeel.env
install -m 0644 deploy/panelkeel-{broker,web,gate,link@}.service deploy/panelkeel-{gate,link}.socket /etc/systemd/system/
systemctl daemon-reload; systemctl enable -q --now panelkeel-gate.socket panelkeel-link.socket; systemctl start panelkeel-broker panelkeel-web
until_ 10 test -S /run/panelkeel/broker.sock

# --- The other server.
far=198.51.100.1 fd=/srv/far
mkdir -p $fd
if [ -n "$far_root" ]; then
    farbin() { ip netns exec outside chroot "$far_root" "$@"; }
    fd_in="$far_root/srv/far"; mkdir -p "$fd_in"; mount --bind "$fd_in" $fd
    mount -t proc proc "$far_root/proc"; mount --rbind /dev "$far_root/dev"
    mount -t tmpfs tmp "$far_root/tmp"
else farbin() { ip netns exec outside "$@"; }; fi
mkdir $fd/data; farbin chown mysql $fd $fd/data
printf '[mariadbd]\nuser=mysql\ndatadir=%s/data\nsocket=%s/sock\npid-file=%s/pid\nbind-address=0.0.0.0\n' $fd $fd $fd > $fd/my.cnf
farbin mariadb-install-db --no-defaults --user=mysql --datadir=$fd/data --auth-root-authentication-method=socket >/tmp/far-install.log 2>&1
start_far() { farbin mariadbd --defaults-file=$fd/my.cnf "$@" >>/tmp/far.log 2>&1 & far_pid=$!; until_ 20 froot 'SELECT 1'; }
stop_far() { local p; p=$(cat $fd/pid 2>/dev/null || echo $far_pid); kill "$p" 2>/dev/null || true; wait "$far_pid" 2>/dev/null || true; }
froot() { mariadb --no-defaults --socket=$fd/sock --user=root -N -e "$1"; }
start_far
echo "     the other server is MariaDB $(froot 'SELECT VERSION()')"
froot "CREATE USER 'chief'@'$address' IDENTIFIED BY 'Chief-\"pass\\\\\\\\word''1'; GRANT ALL PRIVILEGES ON *.* TO 'chief'@'$address' WITH GRANT OPTION; CREATE USER 'weak'@'$address' IDENTIFIED BY 'weak-pass'; GRANT ALL PRIVILEGES ON *.* TO 'weak'@'$address'"
secret="Chief-\"pass\\\\word'1"
cat > /usr/local/share/q.php <<'P'
<?php // HOST USER PASSWORD DATABASE STATEMENT...: what a customer's program does.
mysqli_report(MYSQLI_REPORT_OFF);
[, $host, $user, $password, $db] = $argv;
$c = @new mysqli($host, $user, $password, $db, 3306);
if ($c->connect_errno) { echo "REFUSED {$c->connect_errno}"; exit(1); }
foreach (array_slice($argv, 5) as $sql) {
    $r = $c->query($sql);
    if ($r === false) { echo "ERROR {$c->errno}"; exit(1); }
    if ($r !== true) echo implode(";", array_map(fn($x) => implode(",", $x), $r->fetch_all()));
}
P
q() { local a=$1; shift; as "$a" php /usr/local/share/q.php "$@" || true; }

echo "--- before"
for u in alice bob; do good "account $u" whm createacct username=$u domain=$u.example password=correct-horse-9; done
uapi alice create_database name=old >/dev/null; uapi alice create_user name=old password=old-password-1 >/dev/null
uapi alice set_privileges_on_database database=alice_old user=alice_old "privileges=ALL PRIVILEGES" >/dev/null
is "a database on this server" "$(q alice localhost alice_old old-password-1 alice_old 'CREATE TABLE t (s TEXT)' "INSERT INTO t VALUES ('here')" 'SELECT s FROM t')" here

echo "--- a profile"
profile() { whm remote_mysql_create_profile "name=$1" "mysql_host=$2" "mysql_port=$3" "mysql_user=$4" "mysql_pass=$5"; }
good "a profile" profile far $far 3306 chief wrong
has "a wrong password is told" "$(whm remote_mysql_validate_profile name=far || true)" "does not accept the user or the password"
good "the right one" whm remote_mysql_update_profile name=far "mysql_pass=$secret"
has "a server without the panel's rules is refused" "$(use far || true)" "symbolic-links=0"
has "and why else" "$(use far || true)" "mariadb-secure-installation"
is "this server stays active" "$(uapi alice locate_server)" '{"is_remote": 0, "remote_host": "localhost"}'
froot "DELETE FROM mysql.global_priv WHERE User = ''; DELETE FROM mysql.db WHERE User = '' OR (User = 'PUBLIC' AND Db LIKE 'test%'); FLUSH PRIVILEGES"
printf 'symbolic-links=0\n' >> $fd/my.cnf; stop_far; start_far
good "another port" profile closed $far 3999 chief x
start=$SECONDS; has "nothing listens there" "$(whm remote_mysql_validate_profile name=closed || true)" "nothing listens on port 3999"
good "a user who may not give rights" profile weak far.example 3306 weak weak-pass
echo "$far far.example" >> /etc/hosts
has "is refused" "$(whm remote_mysql_validate_profile name=weak || true)" "or the right to give them on"
good "test" whm remote_mysql_validate_profile name=far
good "activate" use far
has "the job is over" "$(whm remote_mysql_monitor_profile_activation)" '"status": "DONE"'
is "customers see it" "$(uapi alice locate_server)" "{\"is_remote\": 1, \"remote_host\": \"$far\"}"
is "the new list is empty" "$(uapi alice list_databases)" "[]"

echo "--- working there"
for u in alice bob; do
    good "$u makes a database" uapi $u create_database name=new
    good "and a user" uapi $u create_user name=new "password=$u-password-1"
    good "with rights" uapi $u set_privileges_on_database database=${u}_new user=${u}_new "privileges=ALL PRIVILEGES"
done
is "the program of alice uses it" "$(q alice $far alice_new alice-password-1 alice_new 'CREATE TABLE t (s TEXT)' "INSERT INTO t VALUES ('there')" 'SELECT s FROM t')" there
is "and the old one goes on" "$(q alice localhost alice_old old-password-1 alice_old 'SELECT s FROM t')" here
is "bob does not get into it" "$(q bob $far bob_new bob-password-1 alice_new 'SELECT 1')" "REFUSED 1044"
is "the databases are on the other server only" "$(root "SHOW DATABASES LIKE '%new'")$(froot "SHOW DATABASES LIKE '%new'" | tr '\n' ' ')" "alice_new bob_new "
is "the users may come from this machine only" "$(froot "SELECT User, Host FROM mysql.global_priv WHERE User LIKE '%new'" | tr '\t\n' '@ ')" "alice_new@$address bob_new@$address "
has "sizes" "$(uapi alice list_databases)" '"disk_usage": 16384'
good "rename a database" uapi alice rename_database oldname=alice_new newname=alice_shop
is "with its rights" "$(q alice $far alice_new alice-password-1 alice_shop 'SELECT s FROM t')" there
good "another password" uapi alice set_password user=alice_new password=alice-password-2
is "works at once" "$(q alice $far alice_new alice-password-2 alice_shop 'SELECT s FROM t')$(q alice $far alice_new alice-password-1 alice_shop 'SELECT 1')" "thereREFUSED 1045"
has "check a table" "$(uapi alice check_database name=alice_shop)" '"msg_text": "OK"'
has "running queries" "$(whm panelkeel_database_processes)" '"processes"'
has "its settings are not changed from here" "$(whm panelkeel_database_settings || true)" "Another machine"

echo "--- another name for an account with databases on both"
good "account dave" whm createacct username=dave domain=dave.example password=correct-horse-9
db() { # NAME: a database with a table and a user, on the server in use
    uapi dave create_database "name=$1" >/dev/null; uapi dave create_user "name=$1" password=dave-password-1 >/dev/null
    uapi dave set_privileges_on_database "database=dave_$1" "user=dave_$1" "privileges=ALL PRIVILEGES" >/dev/null
}
db two; use localhost >/dev/null; db one
q dave localhost dave_one dave-password-1 dave_one 'CREATE TABLE t (s TEXT)' "INSERT INTO t VALUES ('one')"
q dave $far dave_two dave-password-1 dave_two 'CREATE TABLE t (s TEXT)' "INSERT INTO t VALUES ('two')"
rename() { REASON=1 whm modifyacct user=dave newuser=david rename_database_objects=1; }
froot "CREATE VIEW dave_two.v AS SELECT 1"
has "a view on the other server stops it" "$(rename || true)" "has views"
froot "DROP VIEW dave_two.v"; stop_far; sleep 11
has "so does a server that does not answer" "$(rename || true)" "does not answer"
is "and the account is as before" "$(getent passwd dave david | cut -d: -f1)$(q dave localhost dave_one dave-password-1 dave_one 'SELECT s FROM t')" "daveone"
start_far; sleep 11
good "it gets another name" rename
is "the database here has it" "$(q david localhost david_one dave-password-1 david_one 'SELECT s FROM t')" one
is "and the one there" "$(q david $far david_two dave-password-1 david_two 'SELECT s FROM t')" two
is "nothing has the old one" "$(for s in root froot; do $s "SHOW DATABASES LIKE 'dave\\_%'"; $s "SELECT User FROM mysql.global_priv WHERE User LIKE 'dave%'"; $s "SELECT Db FROM mysql.db WHERE Db LIKE 'dave%'"; done)" ""
is "this server is still in use" "$(uapi alice locate_server)" '{"is_remote": 0, "remote_host": "localhost"}'
good "the account goes" whm removeacct username=david
is "with everything on both" "$(for s in root froot; do $s "SHOW DATABASES LIKE 'david%'"; $s "SELECT User FROM mysql.global_priv WHERE User LIKE 'david%'"; done)" ""
good "back to the other server" use far
has "a name of the old server cannot be used twice" "$(uapi alice create_database name=old || true)" "already exists"

echo "--- the web tool"
web() { curl -s --noproxy '*' -k --connect-to server.example.com:2083:127.0.0.1:2083 --connect-to server.example.com:2085:127.0.0.1:2085 "$@"; }
if [ -e /usr/share/phpmyadmin/index.php ]; then
    systemctl start "$(systemctl list-unit-files 'php*-fpm.service' --no-legend | awk '{print $1}' | tail -n 1)"
    url=$(whm create_user_session user=alice service=cpaneld preferred_domain=server.example.com | python3 -Ic 'import json,sys; print(json.load(sys.stdin)["url"])')
    web -o /dev/null -c /tmp/jar "$url"
    page=$(web -L -b /tmp/jar -c /tmp/jar "${url%%/login/*}/3rdparty/phpMyAdmin/index.php?db=alice_shop")
    has "phpMyAdmin shows the database there" "$page" alice_shop
    hasnt "and not bob's" "$page" bob_new
    pool=$(ls /etc/php/*/fpm/pool.d/panelkeel-alice-db.conf)
    word=$(sed -n 's/^env\[PANELKEEL_DB_PASSWORD\] = //p' "$pool")
    is "its password is in a file of root" "${#word} $(stat -c '%U %a' "$pool")" "40 root 600"
    hasnt "and not in the page" "$page" "$word"
fi

echo "--- attacks from an account"
for f in /run/panelkeel-link.sock /run/panelkeel/database-*.sock; do bad "alice cannot open ${f##*/}" as alice python3 -Ic 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])' "$f"; done
for f in /run/panelkeel/database-*.cnf; do bad "alice cannot read ${f##*/}" as alice cat "$f"; done
is "the files hold the password" "$(grep -lF 'Chief-' /run/panelkeel/database-*.cnf | wc -l)" 1
is "no program shows it" "$(grep -alE 'Chie[f]-' /proc/[0-9]*/cmdline /proc/[0-9]*/environ 2>/dev/null | grep -v "/proc/$$/" | head -n 3)" ""
is "no log has it" "$(journalctl --no-pager | grep -cF 'Chief-'; grep -rlF 'Chief-' /var/log 2>/dev/null)" 0
is "nor passwords of customers" "$(journalctl --no-pager | grep -cE 'alice-password|bob-password'; grep -rlE 'alice-password|bob-password' /var/log 2>/dev/null)" 0
is "alice has no way to other names" "$(q alice $far alice_new alice-password-2 alice_shop "SELECT COUNT(*) FROM mysql.global_priv")" "ERROR 1142"
has "a customer cannot see the profiles" "$("$bin/uapi" --user=alice Mysql/remote_mysql_read_profiles 2>&1 || true)" ""

echo "--- hosts for all accounts, and databases without an owner"
good "a computer for everybody" whm panelkeel_set_database_hosts host-0=203.0.113.0/24
is "on both servers" "$(root "SELECT User FROM mysql.global_priv WHERE Host = '203.0.113.0/255.255.255.0'") $(froot "SELECT User FROM mysql.global_priv WHERE Host = '203.0.113.0/255.255.255.0'" | tr '\n' ' ')" "alice_old alice_new bob_new "
good "nobody again" whm panelkeel_set_database_hosts
is "gone" "$(root "SELECT COUNT(*) FROM mysql.global_priv WHERE Host LIKE '203%'")$(froot "SELECT COUNT(*) FROM mysql.global_priv WHERE Host LIKE '203%'")" 00
froot "CREATE DATABASE legacy_app; CREATE DATABASE other_app; CREATE TABLE legacy_app.t (i INT); CREATE TABLE other_app.t (i INT);
    CREATE USER legacy@'$address' IDENTIFIED BY 'legacy-pass'; GRANT ALL PRIVILEGES ON legacy_app.* TO legacy@'$address';
    CREATE USER legacy@'%' IDENTIFIED BY 'open-pass'; GRANT ALL PRIVILEGES ON \`other\\_app\`.* TO legacy@'%';
    CREATE USER sly@'$address' IDENTIFIED BY 'sly-pass'; GRANT SELECT ON bob_new.* TO sly@'$address'; CREATE USER sly2@'$address' IDENTIFIED BY 'x-sly-pass'; GRANT SELECT ON other_app.t TO sly2@'$address';
    CREATE USER sly3@'$address' IDENTIFIED BY 'x-sly-pass'; GRANT SELECT ON \`%\`.* TO sly3@'$address'"
is "what belongs to nobody" "$(whm panelkeel_unowned_databases)" '{"databases": ["legacy_app", "other_app"], "users": ["legacy", "sly", "sly3"]}'
has "not a user who reaches bob" "$(whm panelkeel_adopt_databases user=alice database_user=sly || true)" "would not belong to the account"
has "nor one who reaches everything" "$(whm panelkeel_adopt_databases user=alice database_user=sly3 || true)" "would not belong to the account"
bad "nor one with rights on tables" whm panelkeel_adopt_databases user=alice database_user=sly2
froot "DROP USER sly@'$address', sly2@'$address', sly3@'$address'"
good "give the others" whm panelkeel_adopt_databases user=alice database-0=legacy_app database_user-0=legacy
is "alice uses it" "$(q alice $far legacy legacy-pass legacy_app 'SELECT COUNT(*) FROM t')" 0
is "with rights for this name alone" "$(froot "SELECT Db FROM mysql.db WHERE User = 'legacy'")" 'legacy\\_app'
is "the entry for everywhere is gone" "$(froot "SELECT Host FROM mysql.global_priv WHERE User = 'legacy'")" $address
good "a new password" uapi alice set_password user=legacy password=legacy-password-2
good "and delete it" uapi alice delete_database name=legacy_app
good "and its user" uapi alice delete_user name=legacy
froot "DROP DATABASE other_app"

echo "--- suspension and backups on both"
locked() { "$1" "SELECT COALESCE(JSON_VALUE(Priv, '\$.account_locked'), 0) FROM mysql.global_priv WHERE User = '$2'" | sed 's/true/1/;s/false/0/'; }
good "suspend alice" whm suspendacct user=alice
is "locked on both" "$(locked root alice_old)$(locked froot alice_new)$(locked froot bob_new)" 110
good "and back" whm unsuspendacct user=alice
is "open on both" "$(locked root alice_old)$(locked froot alice_new)" 00
mkdir /srv/store
good "a backup" /usr/libexec/panelkeel/pkgacct alice /srv/store
archive=$(ls /srv/store/*.tar.gz); mkdir /tmp/look; tar -C /tmp/look -xzf "$archive"
is "with the content of both servers" "$(cat /tmp/look/*/mysql/alice_old.sql | grep -c "'here'")$(cat /tmp/look/*/mysql/alice_shop.sql | grep -c "'there'")" 11
good "remove alice" whm removeacct username=alice
is "nothing is left on either" "$(root "SELECT COUNT(*) FROM mysql.global_priv WHERE User LIKE 'alice%'")$(root "SHOW DATABASES LIKE 'alice%'")$(froot "SELECT COUNT(*) FROM mysql.global_priv WHERE User LIKE 'alice%'")$(froot "SHOW DATABASES LIKE 'alice%'")" 00
is "bob's is" "$(q bob $far bob_new bob-password-1 bob_new 'SELECT 1')" 1
good "bring alice back" /usr/libexec/panelkeel/restorepkg "$archive"
is "both are on the active server now" "$(froot "SHOW DATABASES LIKE 'alice%'" | tr '\n' ' ')$(root "SHOW DATABASES LIKE 'alice%'")" "alice_old alice_shop "
is "with content and passwords" "$(q alice $far alice_old old-password-1 alice_old 'SELECT s FROM t')$(q alice $far alice_new alice-password-2 alice_shop 'SELECT s FROM t')" "herethere"
is "no file with a password is left" "$(ls /run/panelkeel/load-* 2>/dev/null)" ""

echo "--- the other server fails"
stop_far
start=$SECONDS; has "the answer says which" "$(uapi bob list_databases || true)" "The database server $far did not answer"
has "again at once" "$(uapi bob create_database name=x || true)" "nothing listens on port 3306"
good "the rest of the panel works" whm createacct username=carol domain=carol.example password=correct-horse-9
is "quickly" "$((SECONDS - start < 15))" 1
bad "an account with databases there cannot be removed now" whm removeacct username=bob
good "this server can become active" use localhost
good "and works" uapi carol create_database name=home
has "the other one cannot" "$(use far || true)" "did not answer"
start_far
sleep 11 # So long the panel does not ask a server again that failed.
good "bob can be removed when it is back" whm removeacct username=bob
is "completely" "$(froot "SHOW DATABASES LIKE 'bob%'")$(froot "SELECT COUNT(*) FROM mysql.global_priv WHERE User LIKE 'bob%'")" 0

echo "--- a false server"
good "active again" use far; stop_far
for kind in password file; do
    ip netns exec outside python3 -I tests/false-database-server.py $kind 3306 > /tmp/false-$kind 2>&1 & false_pid=$!
    sleep 11
    uapi alice list_databases >/dev/null || true; whm remote_mysql_validate_profile name=far >/dev/null || true
    /usr/libexec/panelkeel/pkgacct alice /srv/store >/dev/null 2>&1 || true
    kill $false_pid; wait $false_pid 2>/dev/null || true
    has "it was asked ($kind)" "$(cat /tmp/false-$kind)" CONNECTED
    hasnt "and got nothing" "$(cat /tmp/false-$kind)" "GOT b'"$'[^\']'
    is "no $kind" "$(grep -c "GOT b'[^']" /tmp/false-$kind || true)" 0
done
sleep 11; start_far

echo "--- over SSH"
mkdir -p /run/sshd /etc/ssh/far; ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/far/host
printf 'Port 2222\nHostKey /etc/ssh/far/host\nPermitRootLogin yes\nPasswordAuthentication yes\nUsePAM no\nPidFile none\nStrictModes no\n' > /etc/ssh/far/conf
ip netns exec outside /usr/sbin/sshd -f /etc/ssh/far/conf -E /tmp/sshd.log
echo 'root:Root-pass 1' | chpasswd; useradd -m -s /bin/bash helper; echo 'helper:Helper pass-2' | chpasswd
printf 'helper ALL=(ALL) ALL\n' > /etc/sudoers.d/helper; chmod 0440 /etc/sudoers.d/helper
mkdir -p -m 0700 /root/.ssh; ssh-keygen -q -t ed25519 -N 'Key phrase 3' -f /root/.ssh/far_key; cat /root/.ssh/far_key.pub > /root/.ssh/authorized_keys
# The root user of the database server there signs in with a socket at another place.
printf '[client]\nsocket=%s/sock\n' $fd > /root/.my.cnf
print=$(ssh-keygen -lf /etc/ssh/far/host.pub | cut -d ' ' -f 2)
use localhost >/dev/null
over() { local n=$1 u=$2; shift 2; REASON=1 whm remote_mysql_create_profile_via_ssh "name=$n" host=$far port=2222 "user=$u" "$@"; }
gone() { whm remote_mysql_delete_profile "name=$1" >/dev/null; froot "SELECT CONCAT('DROP USER ''', User, '''@''', Host, ''';') FROM mysql.global_priv WHERE User LIKE 'panelkeel\\_%'" | while read -r s; do froot "$s"; done; }
bad "two profiles for one server are refused" over two root "password=Root-pass 1"
use localhost >/dev/null; for p in far weak; do whm remote_mysql_delete_profile name=$p >/dev/null 2>&1 || true; done
if whm remote_mysql_read_profile name=far >/dev/null 2>&1; then
    has "a profile with databases stays" "$(whm remote_mysql_delete_profile name=far || true)" "alice"
    good "without alice" whm removeacct username=alice
    good "it goes" whm remote_mysql_delete_profile name=far
fi
froot "DROP USER 'chief'@'$address', 'weak'@'$address'"
has "a wrong password" "$(over ssh root password=wrong || true)" "did not accept"
is "leaves nothing" "$(froot "SELECT COUNT(*) FROM mysql.global_priv WHERE User LIKE 'panelkeel%'")$(whm remote_mysql_read_profiles | grep -c '"ssh"')" 00
try() { # NAME USER PARAMETERS...
    local n=$1 out; shift
    out=$(over ssh "$@" || true)
    has "$n" "$out" "$print"
    good "    it can be used" use ssh
    is "    and makes databases" "$(uapi carol create_database name=ssh; froot "SHOW DATABASES LIKE 'carol_ssh'")" $'null\ncarol_ssh'
    uapi carol delete_database name=carol_ssh >/dev/null; use localhost >/dev/null; gone ssh
}
try "root with a password" root "password=Root-pass 1"
try "root with a key" root sshkey_name=far_key "sshkey_passphrase=Key phrase 3"
try "another user with sudo" helper "password=Helper pass-2" root_escalation_method=sudo
try "another user with su" helper "password=Helper pass-2" root_escalation_method=su "root_password=Root-pass 1"
has "a wrong password for su" "$(over ssh helper "password=Helper pass-2" root_escalation_method=su root_password=wrong || true)" "password for root was not accepted"
has "for sudo" "$(over ssh helper "password=Helper pass-2" root_escalation_method=sudo root_password=wrong || true)" "password for root was not accepted"
has "a wrong passphrase" "$(over ssh root sshkey_name=far_key sshkey_passphrase=no || true)" "did not accept"
chown helper /root/.ssh/far_key
bad "a key that others can change" over ssh root sshkey_name=far_key "sshkey_passphrase=Key phrase 3"
chown root /root/.ssh/far_key
stop_far; start_far --bind-address=127.0.0.1
has "a server that is closed to the network" "$(over ssh root "password=Root-pass 1" || true)" "listens only for its own machine"
gone ssh; stop_far
has "one that does not run" "$(over ssh root "password=Root-pass 1" || true)" "does not run there"
is "no log has a password of these" "$(journalctl --no-pager | grep -cE 'Root-pass|Helper pass|Key phrase'; grep -rlE 'Root-pass|Helper pass|Key phrase' /var/log 2>/dev/null)" 0
is "the way left no program and no folder" "$(sleep 1; systemctl list-units --no-legend 'panelkeel-link@*' | wc -l)$(ls -d /tmp/panelkeel-link-* 2>/dev/null)" 0
finished=yes
[ $failed = 0 ] && echo "All good." || { echo "--- the broker's log"; journalctl --no-pager -u panelkeel-broker -u 'panelkeel-link@*' | tail -n 40; }
exit $failed
