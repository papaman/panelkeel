# What websites may use besides pages: own error pages, lists of files, and more versions of PHP.
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
apache_modules include autoindex
if [ -n "${PHP_VERSIONS:-}" ] && [ "$FAMILY" != debian ]; then
    echo "PHP_VERSIONS: more versions of PHP are not supported on this system" >&2
    exit 1
fi
# More versions only when they are asked for, such as PHP_VERSIONS="8.2 8.4", because they come from
# another source than the distribution. docs/parts/php.md says which, and why.
if [ -n "${PHP_VERSIONS:-}" ]; then
    sh -eu deploy/php/source.sh
    for v in $PHP_VERSIONS; do
        case $v in [5-9].[0-9]) ;; *) echo "PHP_VERSIONS needs versions such as 8.4, not “$v”" >&2; exit 1 ;; esac
        # First, so that its service never starts with the distribution's pool.
        sh -eu deploy/php/pool.sh "$v"
        apt-get install -y -qq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "php$v-fpm" "php$v-mysql" "php$v-gd" "php$v-curl" "php$v-mbstring" "php$v-xml" "php$v-zip" >/dev/null
        [ ! -d /run/systemd/system ] || systemctl enable -q "php$v-fpm"
    done
    # The packages' own pools and rules for Apache must go, as for the first version.
    sh -eu "$(dirname "$0")/10-web.sh"
fi
[ ! -d /run/systemd/system ] || systemctl restart $APACHE_SERVICE
