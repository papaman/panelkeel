#!/bin/bash
# Uses every screen in a real browser, as a customer and as an administrator would, with REAL accounts.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/screens.sh [target/debug]
# Needs Chrome, Node, mariadb-server, postgresql, pdns-server, pdns-backend-bind, sqlite3, phpmyadmin and adminer, a running PHP, libapache2-mod-security2,
# modsecurity-crs, zip and what deploy/setup/50-mail.sh and 62-viruses.sh install. PUPPETEER names a folder outside the repository with
# puppeteer-core, axe-core and jsqr in its node_modules; without it they are fetched into a temporary one.
# WordPress comes from wordpress.org, or from WORDPRESS_FROM as in apps.sh.
# SHOTS=folder also saves a picture of every screen.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
# Before the machine's own DNS is out of sight.
export PUPPETEER=${PUPPETEER:-/tmp/panelkeel-test-tools}
[ -d "$PUPPETEER/node_modules/axe-core" ] && [ -d "$PUPPETEER/node_modules/jsqr" ] || (mkdir -p "$PUPPETEER"; cd "$PUPPETEER"; npm init -y >/dev/null; npm install --silent puppeteer-core axe-core jsqr)
# shellcheck source=tests/protection-servers.sh
. "$(dirname "$0")/protection-servers.sh"
own_dns "$0" "$@"
# Only for this script. Lists need a server name with a domain.
hostname host.example
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
here=$(realpath "$(dirname "$0")")
users="scrone scrthree scrtwo"
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
for f in /etc/powerdns/pdns.d/panelkeel.conf /etc/powerdns/pdns.d/panelkeel-keys.conf /var/named /var/lib/panelkeel-dns; do [ ! -e $f ] || { echo "$f already exists" >&2; exit 1; }; done
! (exec 3<>/dev/tcp/127.0.0.1/5300) 2>/dev/null || { echo "port 5300 is in use" >&2; exit 1; }
mail_is_free; lists_are_free; protection_is_free
waf=/etc/apache2/mods-available/security2.conf
[ -e $waf ] && [ -d /usr/share/modsecurity-crs ] || { echo "install libapache2-mod-security2 and modsecurity-crs" >&2; exit 1; }
[ ! -e /etc/panelkeel-waf ] || { echo "/etc/panelkeel-waf already exists" >&2; exit 1; }
dir=$(mktemp -d); chmod 755 "$dir"; touch "$dir/began"
# Backups must lie where only root can change every folder on the way, so not in /tmp.
backups=$(mktemp -d /srv/panelkeel-screens.XXXXXX); mkdir "$backups-disk"
pids=() enabled=() made_user= own_files= audit=no; [ ! -s /var/log/apache2/modsec_audit.log ] || audit=yes
finish() {
    local status=$?
    [ $status = 0 ] || tail -n 20 "$dir"/*.log >&2 || true
    for u in $users; do "$bin/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || { kill "${pids[@]}" 2>/dev/null || true; wait "${pids[@]}" 2>/dev/null || true; }
    [ ! -e "$dir/pgdata/postmaster.pid" ] || pg pg_ctl -D "$dir/pgdata" -m immediate stop || true
    for file in "$dir"/kept/etc/php/*/fpm/php.ini; do [ ! -e "$file" ] || cp "$file" "${file#"$dir"/kept}"; done
    local left=""
    command -v stop_watch >/dev/null && stop_watch
    command -v openid_stop >/dev/null && openid_stop
    lists_stop; mail_stop; protection_stop; stop_gate; software_stop
    nft delete table inet panelkeel_access 2>/dev/null || true
    # If the panel could not remove an account: a PHP pool of a missing user would stop PHP for the whole machine.
    for u in $users; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/php/*/fpm/pool.d/panelkeel-$u-db.conf /var/lib/panelkeel-databases/accounts/$u /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || left+=" $u"
    done
    [ -z "$made_user" ] || userdel panelkeel-apps
    [ -z "$own_files" ] || rm -rf /etc/panelkeel
    if [ -n "$left" ]; then
        # Its PHP processes would keep the user.
        for p in /run/php/php*-fpm.pid; do kill -USR2 "$(cat "$p")" 2>/dev/null || true; done; sleep 1
        for u in $left; do crontab -r -u $u 2>/dev/null || true; userdel -r $u 2>/dev/null || true; done
    fi
    [ ${#enabled[@]} = 0 ] || a2dismod -q -f "${enabled[@]}" >/dev/null
    [ ! -e "$dir/security2.conf" ] || { cp -p "$dir/security2.conf" $waf; rm -rf /etc/panelkeel-waf; }
    apache2ctl graceful 9>&- || true
    [ $audit = yes ] || rm -f /var/log/apache2/modsec_audit.log
    rmdir /run/panelkeel 2>/dev/null || true
    nft delete table inet panelkeel_guard 2>/dev/null || true
    [ ! -d /run/systemd/system ] || systemctl stop pdns || true
    rm -rf /var/named /var/lib/panelkeel-dns /etc/powerdns/pdns.d/panelkeel.conf /etc/powerdns/pdns.d/panelkeel-keys.conf
    # What the server itself stored during this test: keys, requests, logs.
    [ ! -d /var/lib/panelkeel/ssl/system ] || find /var/lib/panelkeel/ssl/system -type f -newer "$dir/began" -delete
    rm -rf "$dir" "$backups" "$backups-disk"
}
# shellcheck source=tests/gate.sh
. "$here/gate.sh"
# shellcheck source=tests/software-source.sh
. "$here/software-source.sh"
trap finish EXIT
# The test empties one of these through its screen.
for file in /etc/php/*/fpm/php.ini; do install -D "$file" "$dir/kept$file"; done
# Leaves the machine's Apache as it was.
cp -p $waf "$dir/"
install -d /etc/panelkeel-waf
install -m 0644 "$here/../deploy/waf/base.conf" /etc/panelkeel-waf/
install -m 0644 "$here/../deploy/security/security2.conf" $waf
for m in socache_shmcb ssl proxy_http unique_id security2; do a2query -q -m $m >/dev/null 2>&1 || { a2enmod -q $m >/dev/null; enabled+=($m); }; done
# Apache starts if it does not run, and would keep the lock.
apache2ctl graceful 9>&-; sleep 1

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
nobody=$(id -u nobody); chown nobody "$dir/key.pem"
# The user that stands in for the program that requests certificates.
agent=$(id -u daemon)
install -m 755 "$bin/panelkeel-web" "$bin/panelkeel-verify" "$dir/"
verify=$dir/panelkeel-verify; export PANELKEEL_VERIFY=$verify
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_AUTOSSL_SOCKET=$dir/autossl.sock PANELKEEL_AUTOSSL_UID=$agent
# Visitors are counted soon, so that the statistics have something to show.
export PANELKEEL_COUNT_SECONDS=2
# In a container, the first process has a network that nobody may open.
export PANELKEEL_NETWORK=/proc/$$/ns/net
export PANELKEEL_STATE=$dir/state/state.json PANELKEEL_WEB_UID=$nobody PANELKEEL_SHARED_IP=192.0.2.10 PANELKEEL_DB_SOCKET=$dir/run/db.sock
export PANELKEEL_APPS_SOCKET=$dir/apps/runner.sock PANELKEEL_APPS_SITES=$dir/apps/sites
export PANELKEEL_DB_SETTINGS=$dir/changed.cnf PANELKEEL_PG_SOCKET=$dir/pgrun PANELKEEL_PG_PORT=33980

mkdir "$dir/data" "$dir/run"; chown mysql "$dir/data" "$dir/run"
mariadb-install-db --no-defaults --user=mysql --datadir="$dir/data" --auth-root-authentication-method=socket --skip-test-db >"$dir/install.log" 2>&1
mariadbd --defaults-file="$here/../deploy/mariadb-panelkeel.cnf" --user=mysql --datadir="$dir/data" --skip-networking --socket="$PANELKEEL_DB_SOCKET" --pid-file="$dir/run/pid" >>"$dir/db.log" 2>&1 9>&- & pids+=($!)
# The service that runs customers' apps, as its unit starts it, with this machine's own certificates where a customer can read them.
if [ -n "${PIP_CERT:-}" ]; then cp "$PIP_CERT" "$dir/ca.crt"; chmod 644 "$dir/ca.crt"; for v in PIP_CERT REQUESTS_CA_BUNDLE SSL_CERT_FILE CURL_CA_BUNDLE GIT_SSL_CAINFO NODE_EXTRA_CA_CERTS; do export $v="$dir/ca.crt"; done; fi
getent passwd panelkeel-apps >/dev/null || { useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-apps; made_user=1; }
install -d -o panelkeel-apps "$dir/apps"; mkdir "$dir/files"; cp "$here"/../crates/apps/files/* "$dir/files/"
[ -z "${WORDPRESS_FROM:-}" ] || export PANELKEEL_WORDPRESS_VERSIONS=$WORDPRESS_FROM
caps=-all,+setuid,+setgid,+kill
PANELKEEL_APPS_FILES=$dir/files setpriv --reuid panelkeel-apps --regid panelkeel-apps --groups "$(getent group www-data | cut -d: -f3)" \
    --bounding-set $caps --inh-caps $caps --ambient-caps $caps --no-new-privs "$bin/panelkeel-apps" 2>"$dir/apps.log" 9>&- & pids+=($!)
programs=$(echo /usr/lib/postgresql/*/bin | awk '{print $NF}')
pg() { (cd /; setpriv --reuid postgres --regid postgres --init-groups "$programs/$@" >>"$dir/pg.log" 2>&1 9>&-); }
mkdir "$dir/pgdata" "$dir/pgrun"; chown postgres "$dir/pgdata" "$dir/pgrun"
pg initdb -D "$dir/pgdata" --auth-local=peer --auth-host=scram-sha-256
printf "listen_addresses = ''\nport = 33980\nunix_socket_directories = '%s'\nfsync = off\n" "$dir/pgrun" >>"$dir/pgdata/postgresql.conf"
pg pg_ctl -D "$dir/pgdata" -l "$dir/pgrun/log" -w start
mail_start
protection_start
publish Acme 1 "SecRule ARGS:q \"@streq rotten\" \"id:7700001,phase:2,deny,status:403,log,msg:'Acme says no'\""
address=127.0.0.1 port=5300 sh -eu "$here/../deploy/setup/20-dns.sh"; sh -eu "$here/../deploy/setup/25-dns-keys.sh"
if [ -d /run/systemd/system ]; then systemctl restart pdns; else
    install -d -o pdns -g pdns /run/pdns
    setpriv --reuid pdns --regid pdns --clear-groups pdns_server --guardian=no --daemon=no --write-pid=no >>"$dir/pdns.log" 2>&1 9>&- & pids+=($!)
fi
for _ in $(seq 50); do pdns_control rping >/dev/null 2>&1 && break; sleep 0.1; done
# The network-seeing helper and a stand-in DNS, so a customer adding a domain
# through a screen can prove it owns it. watch.sh starts the helper on
# /run/panelkeel-watch.sock pointed at the stand-in; every .example name points
# to this server, so second.example and alias.example prove themselves.
watch_here=192.0.2.10
# It also has to trust the provider of rules, and the one for signing in.
# shellcheck source=tests/openid.sh
. "$here/openid.sh"; openid_start
cat "$dir/rules-cert.pem" "$openid/cert.pem" > "$dir/trusted.pem"
CURL_CA_BUNDLE="$dir/trusted.pem" no_proxy=rules.example,127.0.0.1 . "$here/watch.sh"
lists_start
software_source
# The panel's own certificate, in its place, for the screen that changes it.
[ ! -e /etc/panelkeel ] || { echo "/etc/panelkeel already exists" >&2; exit 1; }
own_files=yes; install -d /etc/panelkeel/tls
(umask 077; cat "$dir/cert.pem" "$dir/key.pem" > /etc/panelkeel/tls/panel.pem)
mkdir "$dir/notes" "$dir/notes/broker" "$dir/notes/web"; chown nobody "$dir/notes/web"
export PANELKEEL_LOG_DIRS=$dir/notes/broker:$dir/notes/web PANELKEEL_DEBUG_SWITCH=$dir/debug
PANELKEEL_LOG_DIR=$dir/notes/broker "$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
env PANELKEEL_LOG_DIR="$dir/notes/web" PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20833 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20873 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20823 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20863 PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20853 \
    PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20963 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20953 \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20783 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20773 PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20803 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20793 \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & pids+=($!)
for _ in $(seq 100); do [ -S "$PANELKEEL_USER_SOCKET" ] && [ -S "$PANELKEEL_DB_SOCKET" ] && (exec 3<>/dev/tcp/127.0.0.1/20863) 2>/dev/null && break; sleep 0.2; done

# A certificate whose authority has a name that is an attack on whoever looks at it.
( cd "$dir"
  bad='<img src=x onerror=window.pwned=1>'
  openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj "/O=$bad/CN=$bad" -keyout ca.key -out ca.pem
  openssl req -newkey rsa:2048 -nodes -subj "/O=$bad/CN=scrone.example" -keyout site.key -out site.csr
  openssl x509 -req -in site.csr -CA ca.pem -CAkey ca.key -days 60 -extfile <(echo "subjectAltName=DNS:scrone.example,DNS:www.scrone.example") -out site.pem
  openssl x509 -req -in site.csr -CA ca.pem -CAkey ca.key -days 5 -extfile <(echo "subjectAltName=DNS:scrone.example") -out second.pem
) 2>"$dir/openssl.log"

VIRUS=$virus BIN=$bin DIR=$dir AGENT=$agent SHOTS=${SHOTS:-} BACKUPS=$backups timeout 1500 node "$here/screens.mjs" 9>&-
