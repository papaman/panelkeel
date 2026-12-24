# Adds the source of more versions of PHP, once. docs/parts/php.md says which, and why.
[ ! -e /etc/apt/sources.list.d/panelkeel-php.list ] || exit 0
command -v curl >/dev/null || apt-get install -y -qq ca-certificates curl >/dev/null
key=$(mktemp --suffix=.deb)
curl -fsSL --proto =https --max-time 120 -o "$key" https://packages.sury.org/debsuryorg-archive-keyring.deb
dpkg -i "$key" >/dev/null
rm -f "$key"
. /etc/os-release
# First the rules, so that the source never counts without them. Packages without a number, and those
# of the distribution's own version, stay the distribution's. Its module for Apache would run the
# code of every website as one user.
own=$(dpkg-query -W -f '${Depends}' php-fpm 2>/dev/null | grep -o 'php[0-9]\.[0-9]' | head -n 1) || own=
{
    printf 'Package: php-fpm php-cli php-cgi php-mysql php-gd php-curl php-mbstring php-xml php-zip php-pgsql php-bz2 php-intl php-sqlite3\nPin: origin packages.sury.org\nPin-Priority: -1\n\n'
    printf 'Package: libapache2-mod-php*\nPin: origin packages.sury.org\nPin-Priority: -1\n'
    [ -z "$own" ] || printf '\nPackage: %s %s-*\nPin: origin packages.sury.org\nPin-Priority: -1\n' "$own" "$own"
} > /etc/apt/preferences.d/panelkeel-php
echo "deb [signed-by=/usr/share/keyrings/debsuryorg-archive-keyring.gpg] https://packages.sury.org/php/ $VERSION_CODENAME main" \
    > /etc/apt/sources.list.d/panelkeel-php.list
apt-get update -qq
