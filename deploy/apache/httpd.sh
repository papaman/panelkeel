# The web server of AlmaLinux, Rocky Linux and their relatives, made like the one that Debian brings.
# Files are emptied, not deleted: the package would bring a deleted one back with its next update.
. "$(dirname "$0")/../system.sh"

# Only the modules that Debian switches on, with those that the panel needs. The package switches on
# everything, and a customer's .htaccess could use handlers of modules such as status, lua, cgid and
# proxy_balancer to look at other accounts or to run programs as the web server.
wanted=' access_compat alias auth_basic authn_core authn_file authz_core authz_host authz_user autoindex
 deflate dir env expires filter headers include log_config logio mime mpm_event negotiation proxy proxy_fcgi
 proxy_http reqtimeout rewrite security2 setenvif socache_shmcb ssl systemd unique_id unixd version watchdog '
for file in "$APACHE_ROOT"/conf.modules.d/*.conf; do
    [ -e "$file" ] || continue
    awk -v wanted="$(printf %s "$wanted" | tr '\n' ' ')" '
        $1 == "LoadModule" { name = $2; sub(/_module$/, "", name); if (!index(wanted, " " name " ")) printf "#panelkeel# " }
        { print }' "$file" > "$file.new"
    if cmp -s "$file.new" "$file"; then rm "$file.new"; continue; fi
    keep_original "$file"
    # Keeps the file's rights.
    cat "$file.new" > "$file" && rm "$file.new"
done

empty() {
    [ -s "$1" ] && ! grep -q '^# Emptied by the panel' "$1" || return 0
    keep_original "$1"
    echo "# Emptied by the panel. $2" > "$1"
}
empty $APACHE_CONF/welcome.conf "It would show the distribution's page instead of a website's own error."
empty $APACHE_CONF/userdir.conf "Its module is off."
# It sends every website to one shared PHP. The panel gives each account its own.
if ! grep -q '^# Written by the panel' $APACHE_CONF/php.conf; then
    keep_original $APACHE_CONF/php.conf
    cat > $APACHE_CONF/php.conf <<'CONF'
# Written by the panel's setup.
DirectoryIndex index.html index.cgi index.pl index.php index.xhtml index.htm
# A website says itself in which letters it is written.
AddDefaultCharset Off
CONF
fi
# Port 443 and the settings for HTTPS stay, but not the example, which would answer for every address.
if grep -q '^<VirtualHost' $APACHE_CONF/ssl.conf; then
    keep_original $APACHE_CONF/ssl.conf
    sed '/^<VirtualHost/,/^<\/VirtualHost>/d' $APACHE_CONF/ssl.conf.before-panel > $APACHE_CONF/ssl.conf
fi
# PHP finds its sockets where the panel puts them on every system.
printf 'd /run/php 0755 root root -\n' > /etc/tmpfiles.d/panelkeel-php.conf
install -d -m 0755 /run/php
