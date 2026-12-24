# The panel's settings for the web tools. Apache does not show them afterwards either.
. "$(dirname "$0")/../system.sh"
rm -f $PHPMYADMIN_CONF
if [ "$FAMILY" = redhat ]; then
    original /etc/phpMyAdmin/config.inc.php
    chmod 0750 /etc/phpMyAdmin
    original $APACHE_CONF/phpMyAdmin.conf
fi
rm -rf /var/lib/panelkeel-databases
