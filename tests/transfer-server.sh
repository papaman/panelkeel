#!/bin/bash
# Started by transfer.sh, never alone: becomes the first process of a whole server of its own, with its own
# files, processes, users and network. What it changes is only in $1, so the machine stays as it was.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$$" = 1 ] || { echo "started by transfer.sh only" >&2; exit 1; }
if [ "${3:-}" != inside ]; then
    layer=$1; name=$2
    mount --make-rprivate /
    mkdir -p "$layer/up" "$layer/work" "$layer/root"
    mount -t overlay overlay -o "lowerdir=/,upperdir=$layer/up,workdir=$layer/work" "$layer/root"
    cd "$layer/root"
    mount -t proc proc proc; mount --rbind /dev dev; mount -t sysfs -o ro sysfs sys 2>/dev/null || true
    mount -t tmpfs tmpfs run; mount -t tmpfs tmpfs tmp; chmod 1777 tmp
    hostname "$name.example"
    exec chroot . /bin/bash "$(realpath "$0")" / "$name" inside
fi
ip link set lo up
mkdir -p /run/lock /run/php /run/apache2 /run/user /srv/data/{db,pg,pgrun,run,agent} /srv/backups /etc/panelkeel/tls
chmod 755 /srv/data; chmod 700 /srv/backups
. /opt/panelkeel/env
( cd /etc/panelkeel/tls; openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$2.example" -keyout panel.pem -out cert.pem 2>/dev/null; cat cert.pem >> panel.pem; chown nobody panel.pem )
chown mysql /srv/data/{db,run}; chown postgres /srv/data/{pg,pgrun}; chown daemon /srv/data/agent; chmod 700 /srv/data/agent
(
    mariadb-install-db --no-defaults --user=mysql --datadir=/srv/data/db --auth-root-authentication-method=socket --skip-test-db
    exec mariadbd --defaults-file=/opt/panelkeel/mariadb.cnf --user=mysql --datadir=/srv/data/db --skip-networking --socket="$PANELKEEL_DB_SOCKET" --pid-file=/srv/data/run/pid
) >/srv/data/mariadb.log 2>&1 &
programs=$(echo /usr/lib/postgresql/*/bin | awk '{print $NF}')
(
    cd /; as="setpriv --reuid postgres --regid postgres --clear-groups"
    $as "$programs/initdb" -D /srv/data/pg --auth-local=peer --auth-host=scram-sha-256
    exec $as "$programs/postgres" -D /srv/data/pg -h 127.0.0.1 -p "$PANELKEEL_PG_PORT" -k "$PANELKEEL_PG_SOCKET" -c fsync=off
) >/srv/data/postgresql.log 2>&1 &
# Apache and PHP as deploy/setup/10-web.sh leaves them.
a2enmod -q proxy_fcgi proxy_http rewrite headers expires setenvif ssl socache_shmcb >/dev/null; a2dismod -q -f status >/dev/null
for pool in /etc/php/*/fpm/pool.d/www.conf; do
    printf '[panelkeel-unused]\nuser = nobody\ngroup = nogroup\nlisten = /run/php/panelkeel-unused.sock\nlisten.mode = 0600\npm = ondemand\npm.max_children = 1\n' > "$pool"
done
getent passwd panelkeel-gate >/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-gate
/opt/panelkeel/panelkeel-gate /run/panelkeel-gate.sock 2>/srv/data/gate.log &
for _ in $(seq 100); do [ ! -S /run/panelkeel-gate.sock ] || break; sleep 0.1; done
chown www-data /run/panelkeel-gate.sock; chmod 0600 /run/panelkeel-gate.sock
for php in /usr/sbin/php-fpm*; do "$php" --daemonize; done
apache2ctl start
# Services that the test stops and starts again.
service() {
    case $1 in
        broker) unshare --net /opt/panelkeel/panelkeel-broker 2>>/srv/data/broker.log & ;;
        transport) env STATE_DIRECTORY=/srv/data/agent setpriv --reuid daemon --regid daemon --clear-groups /opt/panelkeel/panelkeel-transport 2>>/srv/data/transport.log & ;;
        web) setpriv --reuid nobody --regid nogroup --clear-groups /opt/panelkeel/panelkeel-web 2>>/srv/data/web.log & ;;
    esac
    echo $! > "/run/$1.pid"
}
# The mail server, as for the other tests.
echo "nameserver 127.0.0.77" > /tmp/resolv.conf; mount --bind /tmp/resolv.conf "$(realpath /etc/resolv.conf)"
dir=/srv/data
# shellcheck source=tests/mail-servers.sh
. "$(dirname "$0")/mail-servers.sh"
cd "$(dirname "$0")/.."
mail_start >/srv/data/mail.log 2>&1
cd /; service broker
for _ in $(seq 200); do [ -S "$PANELKEEL_USER_SOCKET" ] && [ -S "$PANELKEEL_DB_SOCKET" ] && break; sleep 0.1; done
service transport; service web
touch /run/ready
# The first process has to take leave of those whose parent has ended.
while true; do
    for s in broker transport web; do [ ! -e "/run/restart-$s" ] || { rm "/run/restart-$s"; service $s; }; done
    sleep 0.2 & wait $! || true
done
