# Gives the PHP versions named as arguments the panel's own default pool. Works before a version is
# installed too: then its service never runs with the distribution's pool, not even for a moment.
#
# Every account gets its own PHP-FPM pool, running as that account inside its
# own open_basedir. The distribution's default pool runs code as one shared web
# user with no limits, and a customer's .htaccess can send its own script there
# (RewriteRule ... [H=proxy:unix:/run/php/<default>.sock]) to read every home.
# php-fpm needs a pool to start, so replace it with one no request can reach.
. "$(dirname "$0")/../system.sh"
for ver in "$@"; do
    pool=/etc/php/$ver/fpm/pool.d/www.conf program=php-fpm$ver service=php$ver-fpm
    # One version, without a number in its names.
    [ "$FAMILY" != redhat ] || { pool=/etc/php-fpm.d/www.conf program=php-fpm service=php-fpm; }
    install -d "$(dirname "$pool")"
    # What the package brings later lies beside ours.
    if [ -e "$pool.dpkg-dist" ]; then mv "$pool.dpkg-dist" "$pool.before-panel"
    elif [ -e "$pool" ] && [ ! -e "$pool.before-panel" ] && ! grep -q '^; Written by the panel' "$pool"; then cp -p "$pool" "$pool.before-panel"; fi
    cat > "$pool.new" <<EOF
; Written by the panel. Changes here are overwritten.
[global]
; Every change of a website reloads PHP. Requests that run may take this long to finish; without it
; they end at once, for all websites. New visitors wait meanwhile, so it is short.
process_control_timeout = 5s
[panelkeel-unused]
user = nobody
group = $NOBODY_GROUP
listen = /run/php/panelkeel-unused-$ver.sock
listen.owner = root
listen.group = root
listen.mode = 0600
pm = ondemand
pm.max_children = 1
EOF
    if cmp -s "$pool.new" "$pool"; then rm "$pool.new"; continue; fi
    mv "$pool.new" "$pool"
    [ ! -e "/usr/sbin/$program" ] || systemctl restart $service 2>/dev/null || true
done
