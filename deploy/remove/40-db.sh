# MariaDB without the panel's settings. Databases and users stay.
. "$(dirname "$0")/../system.sh"
rm -f $MARIADB_CONF/90-panelkeel.cnf $MARIADB_CONF/95-panelkeel-changed.cnf /run/panelkeel-link.sock
systemctl restart mariadb
