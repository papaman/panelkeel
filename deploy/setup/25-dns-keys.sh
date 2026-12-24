# Signing keys for DNS zones (DNSSEC), and copies of zones between servers, after 20-dns.sh.
# Packages: sqlite3 pdns-server
# Packages(redhat): sqlite pdns
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
[ -e $NAMESERVER_CONF/panelkeel.conf ] || exit 0
command -v sqlite3 >/dev/null && command -v pdnsutil >/dev/null || needs
# The name server's user owns this: SQLite writes next to its database. No other user may read it.
install -d -o pdns -g pdns -m 0700 /var/lib/panelkeel-dns /var/lib/panelkeel-dns/copies
keys=/var/lib/panelkeel-dns/keys.db
[ -s $keys ] || setpriv --reuid pdns --regid pdns --clear-groups sh -c "umask 077; cd /; pdnsutil --config-dir=/nonexistent create-bind-db $keys" >/dev/null 2>&1
[ -s $keys ] || { echo "could not make the database for DNS keys" >&2; exit 1; }
umask 022
cat > $NAMESERVER_CONF/panelkeel-keys.conf <<CONF
# Written by the panel's setup.
bind-dnssec-db=$keys
# Only the partner servers in the panel's list get zones or bring some, each with its key.
primary=yes
secondary=yes
only-notify=
xfr-max-received-mbytes=20
# Signatures are renewed every week. The number tells the partners to fetch them.
default-soa-edit-signed=INCEPTION-INCREMENT
CONF
[ -d /run/systemd/system ] || exit 0
systemctl restart pdns
