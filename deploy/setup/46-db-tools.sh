# The web tools for databases, from the distribution. PANELKEEL_DATABASE_TOOLS=0 leaves them out.
# Ports: 2085
# Packages: dbconfig-no-thanks phpmyadmin adminer php-fpm php-mysql php-pgsql php-mbstring php-zip php-gd php-curl php-xml php-bz2
# Packages(redhat): phpMyAdmin php-fpm php-mysqlnd php-mbstring php-pecl-zip php-gd php-xml
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
[ "${PANELKEEL_DATABASE_TOOLS:-1}" = 1 ] || exit 0
if [ "$FAMILY" = redhat ]; then
    # There is no package of Adminer, so these systems have no web tool for PostgreSQL.
    needs
    # Alias for every website.
    keep_original $APACHE_CONF/phpMyAdmin.conf
    echo "# Emptied by the panel: only the panel opens this program." > $APACHE_CONF/phpMyAdmin.conf
    # It runs as the account that uses it, and signs in without a password, so there is nothing to hide.
    keep_original /etc/phpMyAdmin/config.inc.php
    chmod 0751 /etc/phpMyAdmin
    printf '<?php\n// Written by the panel. Changes here are overwritten.\ninclude "%s";\n' $PHPMYADMIN_CONF > /etc/phpMyAdmin/config.inc.php
    chmod 0644 /etc/phpMyAdmin/config.inc.php
    [ ! -d /run/systemd/system ] || systemctl reload $APACHE_SERVICE
    exit 0
fi
# No database of its own (dbconfig-no-thanks), and no address on the customers' web server: only the panel opens them.
# Answers must not be stored with debconf-set-selections: they outlive a purge, and then the package can neither come back nor go.
needs --no-install-recommends
for name in phpmyadmin adminer; do
    ! a2query -q -c $name >/dev/null 2>&1 || a2disconf -q $name >/dev/null
done
