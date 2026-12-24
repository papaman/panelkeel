# Roundcube, an open source webmail program (GPL-3.0-or-later), as its makers publish it.
# Not the distribution's package: that one gets few of the security fixes.
# A new version needs its number and checksum here, from https://roundcube.net/download/
# For tests only: webmail_archive, the file instead of a download; smtp_ports and imap_ports as in 50-mail.sh.
# Ports: 2095 2096
# Packages: php-fpm php-cli php-intl php-mbstring php-xml php-zip php-sqlite3 php-gd curl openssl media-types
# Packages(redhat): php-fpm php-cli php-intl php-mbstring php-xml php-pecl-zip php-pdo php-gd curl openssl mailcap
version=1.7.7
checksum=cc9358a27cda7b3e62c4b6758897bc0f132fe58420d02b2e842be7e10a1dd3fb
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
# shellcheck disable=SC2046
[ "$FAMILY" = debian ] && installed $(sed -n 's/^# Packages: //p' "$0") || needs --no-install-recommends
id panelkeel-webmail >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin panelkeel-webmail
# The web service speaks to the program over its socket.
! id panelkeel-web >/dev/null 2>&1 || usermod -aG panelkeel-webmail panelkeel-web
app=/usr/share/panelkeel/webmail-$version
if [ ! -e "$app" ]; then
    work=$(mktemp -d)
    # For a server that cannot reach the download: put the file here before the installation.
    given=/var/cache/panelkeel/roundcubemail-$version-complete.tar.gz
    [ -n "${webmail_archive:-}" ] || [ ! -e "$given" ] || webmail_archive=$given
    archive=${webmail_archive:-$work/webmail.tar.gz}
    [ -n "${webmail_archive:-}" ] ||
        curl -fsSL --proto '=https' -o "$archive" "https://github.com/roundcube/roundcubemail/releases/download/$version/roundcubemail-$version-complete.tar.gz"
    echo "$checksum  $archive" | sha256sum -c --quiet
    mkdir "$work/app"
    tar -xzf "$archive" -C "$work/app" --strip-components=1 --no-same-owner --no-same-permissions
    # What is not there cannot be reached by mistake.
    rm -rf "$work/app/installer" "$work/app/public_html/installer.php" "$work/app/temp" "$work/app/logs"
    chown -R root:root "$work/app"
    chmod -R u=rwX,go=rX "$work/app"
    install -d /usr/share/panelkeel
    mv "$work/app" "$app"
    rm -rf "$work"
fi
install -d "$app/plugins/panelkeel"
install -m 0644 deploy/webmail/panelkeel/panelkeel.php deploy/webmail/panelkeel/panelkeel.js "$app/plugins/panelkeel/"
before=$(readlink /usr/share/panelkeel/webmail || true)
ln -sfn "$app" /usr/share/panelkeel/webmail

etc=/etc/panelkeel-webmail
install -d -o root -g panelkeel-webmail -m 0750 $etc
install -d -o panelkeel-webmail -g panelkeel-webmail -m 0700 /var/lib/panelkeel-webmail /var/lib/panelkeel-webmail/data /var/lib/panelkeel-webmail/temp /var/log/panelkeel-webmail
install -o root -g panelkeel-webmail -m 0640 deploy/webmail/config.inc.php $etc/config.inc.php
# The program looks for its own two files here too.
ln -sfn /usr/share/panelkeel/webmail/config/defaults.inc.php $etc/defaults.inc.php
ln -sfn /usr/share/panelkeel/webmail/config/mimetypes.php $etc/mimetypes.php
umask 027
[ -e $etc/key ] || openssl rand -hex 16 > $etc/key
# shellcheck disable=SC2086
set -- ${smtp_ports:-25 465 587} ${imap_ports:-143 993 110 995}
cat > $etc/local.php <<PHP
<?php
// Written by the panel's setup.
return [
    'des_key' => '$(cat $etc/key)',
    'imap_host' => '127.0.0.1:$4',
    'smtp_host' => 'tls://127.0.0.1:$3',
];
PHP
chgrp panelkeel-webmail $etc/key $etc/local.php
umask 022
cat > $etc/php-fpm.conf <<'CONF'
; Written by the panel's setup.
[global]
error_log = /var/log/panelkeel-webmail/php-fpm.log
[webmail]
listen = /run/panelkeel-webmail/php.sock
listen.mode = 0660
pm = ondemand
pm.max_children = 40
pm.process_idle_timeout = 30s
pm.max_requests = 500
request_terminate_timeout = 130s
env[ROUNDCUBE_CONFIG_DIR] = /etc/panelkeel-webmail
env[PATH] = /usr/bin:/bin
php_admin_value[open_basedir] = /usr/share/panelkeel/:/etc/panelkeel-webmail/:/var/lib/panelkeel-webmail/:/var/log/panelkeel-webmail/:/etc/mime.types
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,pcntl_fork,mail,dl,symlink,link
php_admin_value[error_log] = /var/log/panelkeel-webmail/php.log
php_admin_value[upload_tmp_dir] = /var/lib/panelkeel-webmail/temp
php_admin_value[sys_temp_dir] = /var/lib/panelkeel-webmail/temp
php_admin_value[upload_max_filesize] = 36M
php_admin_value[post_max_size] = 50M
php_admin_value[memory_limit] = 256M
; Both need memory that is writable and executable, which the service forbids.
php_admin_value[pcre.jit] = 0
php_admin_value[opcache.jit] = off
php_admin_value[ffi.enable] = 0
php_admin_flag[allow_url_fopen] = off
php_admin_flag[expose_php] = off
php_admin_flag[display_errors] = off
php_admin_flag[log_errors] = on
CONF
cat > /etc/logrotate.d/panelkeel-webmail <<'CONF'
/var/log/panelkeel-webmail/*.log {
    su panelkeel-webmail panelkeel-webmail
    weekly
    rotate 4
    compress
    missingok
    notifempty
    copytruncate
}
CONF
# The version that the distribution's php-fpm stands for, not one that was added for websites.
php=''
[ "$FAMILY" = redhat ] || php=$(dpkg-query -W -f '${Depends}' php-fpm | grep -o 'php[0-9.]*-fpm' | head -n 1 | tr -dc '0-9.')
ln -sfn "/usr/sbin/php-fpm$php" $etc/php-fpm
[ ! -d /run/systemd/system ] || systemctl stop -q panelkeel-webmail 2>/dev/null || true
# A new version may want other tables in the mailboxes' files.
if [ -n "$before" ] && [ "$before" != "$app" ]; then
    for file in /var/lib/panelkeel-webmail/data/*.db; do
        [ -e "$file" ] || continue
        runuser -u panelkeel-webmail -- env ROUNDCUBE_CONFIG_DIR=$etc PANELKEEL_STORE="$(basename "$file" .db)" \
            "php$php" "$app/bin/updatedb.sh" --package=roundcube --dir="$app/SQL"
    done
fi
