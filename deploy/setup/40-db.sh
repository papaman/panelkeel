# MariaDB from the distribution.
# Ports: 3306
# Conflicts: mysql-server mariadb-server
# Packages: mariadb-server openssh-client
# Conflicts(redhat): mysql-server mariadb-server
# Packages(redhat): mariadb-server openssh-clients
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
# The SSH client is for adding a database server on another machine.
needs
id panelkeel-link >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-link
install -m 0644 deploy/mariadb-panelkeel.cnf $MARIADB_CONF/90-panelkeel.cnf
systemctl enable -q mariadb
systemctl restart mariadb
# The broker signs in as root over the socket. Root keeps no password.
client="mariadb --no-defaults --socket=$MARIADB_SOCKET --user=root --batch --skip-column-names"
$client -e 'SELECT 1' >/dev/null || { echo "root cannot sign in to MariaDB over its socket" >&2; exit 1; }
# Some installations have users without a name, and give everybody (also as PUBLIC) a “test” database.
# Both would let accounts reach each other.
$client -e "SELECT CONCAT('DROP USER ', QUOTE(User), '@', QUOTE(Host), ';') FROM mysql.global_priv WHERE User = '' AND Host <> ''" | $client
$client -e "DELETE FROM mysql.db WHERE User = '' OR (User = 'PUBLIC' AND Db LIKE 'test%'); FLUSH PRIVILEGES"
