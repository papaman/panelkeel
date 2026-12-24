# Apache and PHP-FPM.
# Ports: 80 443 2077 2078 2079 2080 2082 2083 2086 2087
# Conflicts: apache2 nginx lighttpd caddy
# Conflicts(redhat): httpd nginx lighttpd caddy
# Packages: apache2 php-fpm php-mysql php-gd php-curl php-mbstring php-xml php-zip openssl
# Packages(redhat): httpd mod_ssl php-fpm php-cli php-mysqlnd php-gd php-mbstring php-xml php-pecl-zip php-opcache php-process openssl diffutils
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
needs
# A repair comes here with a damaged file of the panel too, and no command of Apache works with that.
# The panel writes it again, with all websites, when it starts.
own=$APACHE_CONF/panelkeel.conf
if [ -e $own ] && ! $APACHE_CONTROL configtest >/dev/null 2>&1; then
    mv $own $own.damaged
    # Something else is wrong, so the websites' settings stay.
    if $APACHE_CONTROL configtest >/dev/null 2>&1; then rm $own.damaged; else mv $own.damaged $own; fi
fi
if [ "$FAMILY" = redhat ]; then
    sh -eu deploy/apache/httpd.sh
else
    # The status and info handlers can be reached from a customer's .htaccess
    # (RewriteRule ... [H=server-status]) and would show other accounts' visitors
    # and requested addresses. The panel does not use them.
    for mod in status info; do
        [ ! -e "/etc/apache2/mods-enabled/$mod.load" ] || { a2dismod -q -f "$mod"; echo "$mod" >> /etc/apache2/panelkeel-before-modules; }
    done
fi
apache_modules proxy_fcgi proxy_http rewrite headers expires setenvif
for conf in /etc/apache2/conf-enabled/php*-fpm.conf; do
    [ ! -e "$conf" ] || a2disconf -q "$(basename "$conf" .conf)"
done
# The distribution's welcome page takes the server's own name, for which the panel has to answer.
[ ! -L /etc/apache2/sites-enabled/000-default.conf ] ||
    mv /etc/apache2/sites-enabled/000-default.conf /etc/apache2/panelkeel-before-000-default.conf
# The only user that may open the PHP sockets of the accounts, see crates/gate.
id panelkeel-gate >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-gate
[ "$FAMILY" != redhat ] || sh -eu deploy/php/pool.sh main
for folder in /etc/php/*/fpm; do
    [ ! -d "$folder" ] || sh -eu deploy/php/pool.sh "$(basename "$(dirname "$folder")")"
done
# The distribution's own rule for Apache does not cover this folder.
cat > /etc/logrotate.d/panelkeel-websites <<EOF
$APACHE_LOGS/domlogs/* {
    weekly
    rotate 4
    compress
    delaycompress
    missingok
    notifempty
    olddir old
    createolddir 0750 root root
    sharedscripts
    postrotate
        systemctl reload $APACHE_SERVICE >/dev/null 2>&1 || true
    endscript
}
EOF
# Apache keeps two logs open for every website, and ends if it may not open them all.
install -d /etc/systemd/system/$APACHE_SERVICE.service.d
if [ "$FAMILY" = debian ]; then
    grep -q '^APACHE_ULIMIT_MAX_FILES=' /etc/apache2/envvars || echo "APACHE_ULIMIT_MAX_FILES='ulimit -n 65536'" >> /etc/apache2/envvars
    # The unit does not say which process is Apache. When systemd guesses wrong, a restart waits 90 seconds with every website down.
    printf '[Service]\nPIDFile=%s\nTimeoutStopSec=20\n' $APACHE_PID
else printf '[Service]\nLimitNOFILE=65536\nTimeoutStopSec=20\n'; fi > /etc/systemd/system/$APACHE_SERVICE.service.d/panelkeel.conf
[ ! -d /run/systemd/system ] || systemctl daemon-reload
[ "$FAMILY" = debian ] || systemctl enable -q $APACHE_SERVICE php-fpm
systemctl restart $APACHE_SERVICE
