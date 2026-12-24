#!/bin/bash
# A newer version of the database server, with the panel installed as on a server: a check, an upgrade that works,
# and ones that must go back: wrong signature, a version that does not start, settings it does not know, a stop
# in the middle. Works on a throwaway copy of this machine (tests/with-systemd.sh), so nothing has to be cleaned up:
#   NEW_DEBS=/srv/new PANELKEEL_E2E=1 tests/db-upgrade.sh [target/debug]
# NEW_DEBS holds the packages of MariaDB 11.8 for this system. They can come from MariaDB's repository, or from a copy
# of its image: dpkg-repack --root=FOLDER PACKAGE. The packages of the installed version are fetched from the system's.
# Build first: cargo build --workspace. Needs mariadb-server, dpkg-dev, gnupg and python3.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/panelkeel-broker" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
if [ "${2:-}" != inside ]; then
    ls "${NEW_DEBS:?names the folder with the packages of MariaDB 11.8}"/mariadb-server_*.deb >/dev/null
    # Only one test at a time may change this machine.
    exec 9>/run/lock/panelkeel-system-tests; flock 9
    # The copy has no internet, so its packages come from a folder below /srv, which it can see.
    store=$(mktemp -d /srv/panelkeel-debs.XXXXXX); trap 'rm -rf "$store"' EXIT
    chmod 755 "$store"; mkdir "$store/system" "$store/new"; cp "$NEW_DEBS"/*.deb "$store/new/"
    dpkg-query -W -f '${db:Status-Status} ${binary:Package}=${Version}\n' 'mariadb-*' 'libmariadb*' mysql-common 'galera-*' 2>/dev/null |
        sed -n 's/^installed //p' | (cd "$store/system" && xargs apt-get download -qq 2>/dev/null)
    # What the new ones need, and this system does not have yet.
    for deb in "$store"/new/*.deb; do dpkg-deb -f "$deb" Depends Pre-Depends; done | sed 's/^[A-Z][A-Za-z-]*: //' | tr ',' '\n' | sed 's/|.*//;s/(.*//;s/:any//;s/ //g' | sort -u |
        while read -r p; do [ -z "$p" ] || compgen -G "$store/new/${p}_*" >/dev/null || dpkg -s "$p" >/dev/null 2>&1 || echo "$p"; done | (cd "$store/system" && xargs -r apt-get download -qq 2>/dev/null)
    status=0; tests/with-systemd.sh "$PWD/tests/db-upgrade.sh" "$bin" inside "$store" 9>&- || status=$?
    exit $status
fi
store=$3
finished=
trap '[ $failed$finished = 0yes ] || { [ "$finished" ] || echo "FAIL the test did not reach its end"; for f in /var/lib/panelkeel/database-upgrade/*/log; do echo "=== $f"; tail -n 25 "$f"; done; journalctl --no-pager -u panelkeel-broker | tail -n 15; }' EXIT

failed=0
ok() { echo "ok   $1${PANELKEEL_TEST_TIME:+ ($SECONDS)}"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:1500}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
whm() { "$bin/whmapi1" --output=json "$@" | python3 -Ic 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
uapi() { local u=$1 f=$2; shift 2; "$bin/uapi" --output=json --user="$u" Mysql "$f" "$@" | python3 -Ic 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"]) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
get() { python3 -Ic 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
until_() { local end=$((SECONDS + $1)); shift; until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 0.2; done; }
as() { local u=$1; shift; setpriv --reuid "$u" --regid "$u" --clear-groups "$@"; }
root() { mariadb --no-defaults --user=root -N -e "$1"; }
version() { root "SELECT SUBSTRING_INDEX(VERSION(), '.', 2)"; }
packages() { dpkg-query -W -f '${db:Status-Status} ${binary:Package} ${Version}\n' 'mariadb-*' 'libmariadb*' mysql-common 'galera-*' 2>/dev/null | grep ^installed; }
login() { as "$1" php -n -d extension=mysqlnd -d extension=mysqli -r 'mysqli_report(0); $c = @new mysqli("localhost", $argv[1], $argv[2], $argv[3], 0, "/run/mysqld/mysqld.sock"); echo $c->connect_errno ?: $c->query("SELECT s FROM t")->fetch_row()[0];' "${@:2}"; }
state() { whm background_mysql_upgrade_status "upgrade_id=$1" | get state; }
over() { [ "$(state "$1")" != "in progress" ]; }
# How it ended, then the reasons.
end() { until_ 150 over "$1" || echo "never ended"; echo "$(state "$1") $(cat "/var/lib/panelkeel/database-upgrade/$1/errors")"; }
upgrade() { whm start_background_mysql_upgrade "version=$1" | get upgrade_id; }
log() { cat "/var/lib/panelkeel/database-upgrade/$1/log"; }

# --- Repositories: the system's, and MariaDB's with three series, all on this machine.
export GNUPGHOME=/tmp/gpg; mkdir -m 700 $GNUPGHOME
for who in right wrong; do gpg --batch --quiet --passphrase '' --quick-gen-key $who@example.com ed25519 sign never 2>/dev/null; done
gpg --export right@example.com > /tmp/right.gpg
. /etc/os-release
publish() { # FOLDER WITH debs/, SUITE, KEY
    local at=$1 lists="dists/$2/main/binary-$(dpkg --print-architecture)"
    mkdir -p "$at/$lists"; (cd "$at"; dpkg-scanpackages --multiversion debs 2>/dev/null > "$lists/Packages")
    (cd "$at/dists/$2"; { printf 'Suite: %s\nCodename: %s\nArchitectures: %s\nComponents: main\nDate: %s\nSHA256:\n' "$2" "$2" "$(dpkg --print-architecture)" "$(date -Ru)"
        f=${lists#dists/*/}/Packages; printf ' %s %s %s\n' "$(sha256sum "$f" | cut -d ' ' -f 1)" "$(stat -c %s "$f")" "$f"; } > /tmp/Release; mv /tmp/Release Release
        gpg --batch --quiet --local-user "$3@example.com" --clearsign -o InRelease Release)
}
www=/srv/www; for v in system 11.4 11.8 12.3; do mkdir -p $www/$v/$ID/debs; done
cp "$store"/system/*.deb $www/system/$ID/debs/
cp "$store"/new/*.deb $www/11.8/$ID/debs/
cp $www/11.8/$ID/debs/*.deb $www/11.4/$ID/debs/; cp $www/11.8/$ID/debs/*.deb $www/12.3/$ID/debs/
# A version that reads its settings, but does not start.
core=$(ls $www/12.3/$ID/debs/mariadb-server-core_*.deb); dpkg-deb -R "$core" /tmp/core; mv /tmp/core/usr/sbin/mariadbd /tmp/core/usr/sbin/mariadbd.real
printf '#!/bin/sh\ncase " $* " in *" --help "*) exec "${0}.real" "$@" ;; esac\necho "this one never starts" >&2; exit 1\n' > /tmp/core/usr/sbin/mariadbd; chmod 755 /tmp/core/usr/sbin/mariadbd
dpkg-deb -Zgzip -z1 -b /tmp/core "$core" >/dev/null; rm -r /tmp/core
publish $www/system/$ID "$VERSION_CODENAME" right; publish $www/11.4/$ID "$VERSION_CODENAME" wrong
publish $www/11.8/$ID "$VERSION_CODENAME" right; publish $www/12.3/$ID "$VERSION_CODENAME" right
python3 -m http.server --bind 127.0.0.1 --directory $www 8099 >/tmp/www.log 2>&1 &
rm -rf /etc/apt/sources.list.d/* /etc/apt/apt.conf.d/*proxy* ; : > /etc/apt/sources.list; install -d -m 755 /etc/apt/keyrings; install -m 644 /tmp/right.gpg /etc/apt/keyrings/system.gpg
echo "deb [signed-by=/etc/apt/keyrings/system.gpg] http://127.0.0.1:8099/system/$ID $VERSION_CODENAME main" > /etc/apt/sources.list.d/system.list
unset http_proxy https_proxy

# --- The panel.
# MariaDB's own repository has newer ones of these, but its image does not.
apt-get purge -y -qq 'mariadb-plugin-provider-*' >/dev/null 2>&1
until_ 20 root 'SELECT 1'
for part in 10-web 40-db; do address=198.51.100.10 sh -eu deploy/setup/$part.sh >/tmp/setup.log 2>&1 || { cat /tmp/setup.log; exit 1; }; done
install -d /usr/libexec/panelkeel/broker /etc/panelkeel
install -m 0755 "$bin"/panelkeel-{broker,function,gate} /usr/libexec/panelkeel/; install -m 0644 crates/broker/files/database-upgrade.sh /usr/libexec/panelkeel/broker/
printf 'PANELKEEL_DEBUG=1\nPANELKEEL_MARIADB_REPOSITORY=http://127.0.0.1:8099\nPANELKEEL_MARIADB_KEY=/tmp/right.gpg\n' > /etc/panelkeel/panelkeel.env
install -m 0644 deploy/panelkeel-{broker,gate,database-upgrade}.service deploy/panelkeel-gate.socket /etc/systemd/system/
systemctl daemon-reload; systemctl enable -q --now panelkeel-gate.socket; systemctl start panelkeel-broker; until_ 10 test -S /run/panelkeel/broker.sock
for u in alice bob; do
    good "account $u" whm createacct username=$u domain=$u.example password=correct-horse-9
    uapi $u create_database name=shop >/dev/null; uapi $u create_user name=shop password=$u-password-1 >/dev/null
    uapi $u set_privileges_on_database database=${u}_shop user=${u}_shop "privileges=ALL PRIVILEGES" >/dev/null
    root "CREATE TABLE ${u}_shop.t (s TEXT); INSERT INTO ${u}_shop.t VALUES ('of $u'); CREATE TABLE ${u}_shop.old (i INT) ENGINE=MyISAM; INSERT INTO ${u}_shop.old VALUES (7); CREATE VIEW ${u}_shop.v AS SELECT s FROM ${u}_shop.t"
done
is "alice signs in" "$(login alice alice_shop alice-password-1 alice_shop)" "of alice"
settings='SELECT @@local_infile, @@have_symlink, @@skip_networking, @@bind_address, @@skip_name_resolve'
had_settings=$(root "$settings")
before=$(version) had=$(packages) sources=$(ls /etc/apt/sources.list.d)
# Nothing changed: the version, the packages, the data, the way in, the sources and the service.
same() {
    is "    $1: the version and the packages are as before" "$(version) $(packages)" "$before $had"
    is "    the accounts work" "$(login alice alice_shop alice-password-1 alice_shop) $(login bob bob_shop bob-password-1 bob_shop) $(login bob bob_shop bob-password-1 alice_shop)" "of alice of bob 1044"
    is "    the sources too" "$(ls /etc/apt/sources.list.d)" "$sources"
    is "    nothing is left" "$(ls -d /run/panelkeel-database-upgrade /var/lib/mysql.* /etc/systemd/system/mariadb.service.d /var/lib/panelkeel/database-upgrade/{before,work,changing,request} /var/cache/apt/panelkeel-mariadb 2>/dev/null || true; systemctl is-enabled panelkeel-database-upgrade 2>/dev/null || true)" disabled
    is "    it listens as before" "$(root 'SELECT @@skip_networking')" 0
}

echo "--- what is refused"
has "the versions" "$(whm panelkeel_database_upgrades)" "\"versions\": [\"$before\", \"11.4\", \"11.8\", \"12.3\"]"
has "an older one" "$(whm start_background_mysql_upgrade version=10.6 || true)" "cannot go back"
has "one that does not exist" "$(whm start_background_mysql_upgrade version=11.9 || true)" "not one of those"
bad "something else" whm start_background_mysql_upgrade "version=11.8;id"
bad "the log of another folder" whm background_mysql_upgrade_status upgrade_id=mysql_upgrade.../../../etc
mv /etc/apt/sources.list.d/system.list /tmp/
id=$(upgrade 11.8); has "without a way back" "$(end "$id")" "cannot be fetched any more"
mv /tmp/system.list /etc/apt/sources.list.d/; same refused
sleep 1; id=$(upgrade 11.4); has "a wrong signature" "$(end "$id")" "signature is wrong"; same "wrong signature"
sleep 1; printf '[mariadbd]\nmax_tmp_tables=5\n' > /etc/mysql/mariadb.conf.d/99-old.cnf
id=$(upgrade 11.8); has "a setting that it does not know" "$(end "$id")" "does not accept this server's settings"; rm /etc/mysql/mariadb.conf.d/99-old.cnf; same "settings"

echo "--- a check"
sleep 1; id=$(whm background_mysql_upgrade_checker_run | get log_entry)
bad "no second one at the same time" whm background_mysql_upgrade_checker_run
has "it succeeds" "$(end "$id")" success; has "with a reason" "$(log "$id")" "The upgrade can be done"; same check

echo "--- a version that does not start"
sleep 1; id=$(upgrade 12.3)
until_ 60 test -e /run/panelkeel-database-upgrade
until_ 60 test -e /var/lib/panelkeel/database-upgrade/before/data/complete
is "nobody comes in meanwhile" "$(login alice alice_shop alice-password-1 alice_shop)" 2002
bad "nor reads the copy" as alice ls /var/lib/panelkeel/database-upgrade
has "the panel says why" "$(uapi alice create_database name=late || true)" "upgraded"
good "the rest of the panel works" whm listaccts
has "it goes back" "$(end "$id")" "failed The new version does not start"
has "and says so" "$(log "$id")" "The version from before runs again"; same "went back"

echo "--- a stop in the middle"
sleep 1; id=$(upgrade 11.8)
until_ 60 grep -q "^Installing" "/var/lib/panelkeel/database-upgrade/$id/log"; until_ 60 grep -q "^Unpacking mariadb-server " "/var/lib/panelkeel/database-upgrade/$id/log"; sleep 0.1
systemctl kill -s KILL panelkeel-database-upgrade; sleep 1
is "the panel knows" "$(state "$id")" failed
is "it is ready for the next start" "$(systemctl is-enabled panelkeel-database-upgrade)" enabled
# The server's next start.
systemctl stop mariadb || true; rm -f /run/panelkeel-database-upgrade; systemctl start mariadb >/dev/null 2>&1 || true
is "until then only root comes in" "$(login alice alice_shop alice-password-1 alice_shop)" 2002
systemctl start panelkeel-database-upgrade || true
has "it went back" "$(log "$id")" "The version from before runs again"; has "and tells it" "$(end "$id")" "interrupted"; same "interrupted"

echo "--- one that works"
sleep 1; id=$(upgrade 11.8); is "it succeeds" "$(end "$id")" "success "
is "the version" "$(version)" 11.8
is "the accounts" "$(login alice alice_shop alice-password-1 alice_shop) $(login bob bob_shop bob-password-1 bob_shop) $(login bob bob_shop bob-password-1 alice_shop)" "of alice of bob 1044"
is "their other tables" "$(root 'SELECT i FROM alice_shop.old; SELECT s FROM bob_shop.v')" $'7\nof bob'
is "the panel's settings" "$(root "$settings")" "$had_settings"
is "nothing is left" "$(ls -d /run/panelkeel-database-upgrade /var/lib/mysql.* /etc/systemd/system/mariadb.service.d/panelkeel-upgrade.conf /var/lib/panelkeel/database-upgrade/{before,work,changing,request} /var/cache/apt/panelkeel-mariadb 2>/dev/null || true; systemctl is-enabled panelkeel-database-upgrade 2>/dev/null || true)" disabled
has "updates come from its source" "$(cat /etc/apt/sources.list.d/panelkeel-mariadb.sources)" "http://127.0.0.1:8099/11.8/$ID"
good "and apt accepts it" apt-get update -o APT::Update::Error-Mode=any
good "the panel goes on" uapi alice create_database name=more
good "a user" uapi alice create_user name=more password=another-pass-7
good "with rights" uapi alice set_privileges_on_database database=alice_more user=alice_more "privileges=SELECT, INSERT"
has "the versions now" "$(whm panelkeel_database_upgrades)" '"versions": ["11.8", "12.3"]'
echo "--- install the same version again"
rm /usr/bin/mariadb-check; sleep 1; id=$(upgrade 11.8)
has "a missing program is told" "$(end "$id")" "failed"
printf '#!/bin/sh\nexit 0\n' > /usr/bin/mariadb-check; chmod 755 /usr/bin/mariadb-check
sleep 1; id=$(upgrade 11.8); is "it succeeds" "$(end "$id")" "success "
is "the file is the package's again" "$(stat -c %s /usr/bin/mariadb-check | awk '{print ($1 > 1000)}')" 1
is "the accounts work" "$(login alice alice_shop alice-password-1 alice_shop)" "of alice"
is "no log has a password" "$(grep -rlE 'alice-password|bob-password|\*[0-9A-F]{40}' /var/lib/panelkeel/database-upgrade /var/log 2>/dev/null; journalctl --no-pager | grep -cE 'alice-password|bob-password')" 0
finished=yes
[ $failed = 0 ] && echo "All good."
exit $failed
