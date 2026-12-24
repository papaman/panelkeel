# What customers' WordPress sites, repositories and apps need.
# Packages: git curl gnupg openssh-client php-cli nodejs npm python3-venv python3-waitress cpanminus make php-pear
# Packages(redhat): git curl gnupg2 openssh-clients php-cli nodejs npm python3 python3-waitress tar xz libatomic perl-App-cpanminus make php-pear
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
needs
apache_modules proxy_http rewrite headers
[ ! -d /run/systemd/system ] || systemctl restart $APACHE_SERVICE
# It starts everything of customers. It is in the web server's group only to give it the apps' sockets.
id panelkeel-apps >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-apps
# The distribution's Node.js is too old for many web applications. Without nodejs.org, the panel works with that one.
[ -e /usr/lib/panelkeel-node ] || sh deploy/node.sh add lts >/dev/null || echo "Add versions of Node.js later: sh /usr/share/panelkeel/deploy/node.sh add lts" >&2
