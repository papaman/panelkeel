# Apache and PHP-FPM without the panel's settings. Runs only when no account is left.
. "$(dirname "$0")/../system.sh"
rm -f /etc/systemd/system/$APACHE_SERVICE.service.d/panelkeel.conf $APACHE_CONF/*panelkeel*.conf /etc/logrotate.d/panelkeel-websites
rm -f /etc/php/*/fpm/conf.d/99-panelkeel.ini /etc/php/*/fpm/pool.d/panelkeel-*.conf
rm -rf $APACHE_ROOT/panelkeel-sites $APACHE_LOGS/domlogs /var/lib/panelkeel-challenges /var/lib/panelkeel-pages
[ ! -L /etc/apache2/panelkeel-before-000-default.conf ] ||
    mv /etc/apache2/panelkeel-before-000-default.conf /etc/apache2/sites-enabled/000-default.conf
if [ -e /etc/apache2/panelkeel-before-modules ]; then
    for mod in $(sort -u /etc/apache2/panelkeel-before-modules); do a2enmod -q "$mod"; done
    rm -f /etc/apache2/panelkeel-before-modules
fi
for pool in /etc/php/*/fpm/pool.d/www.conf.before-panel; do
    [ ! -e "$pool" ] || mv "$pool" "${pool%.before-panel}"
done
rm -f /run/panelkeel-gate.sock
if [ "$FAMILY" = redhat ]; then
    rm -f /etc/php-fpm.d/panelkeel-*.conf /etc/php.d/99-panelkeel.ini /etc/tmpfiles.d/panelkeel-php.conf
    for file in $APACHE_CONF/*.before-panel $APACHE_ROOT/conf.modules.d/*.before-panel /etc/php-fpm.d/www.conf.before-panel; do
        [ ! -e "$file" ] || original "${file%.before-panel}"
    done
    systemctl daemon-reload
    # Makes the certificate that the distribution's own settings name, if it was never needed before.
    systemctl start httpd-init
    $APACHE_CONTROL configtest
    systemctl restart $APACHE_SERVICE php-fpm
    exit 0
fi
sed -i "/^APACHE_ULIMIT_MAX_FILES='ulimit -n 65536'$/d" /etc/apache2/envvars
systemctl daemon-reload
apache2ctl configtest
systemctl restart apache2 'php*-fpm'
