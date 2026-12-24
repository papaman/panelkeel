#!/bin/bash
# Installs and removes REAL packages and versions of PHP through the panel, on a real systemd, and
# attacks that from an account. The packages are fetched first, because the copy of this machine in
# which everything happens (tests/with-systemd.sh) has no way to the internet.
#   PANELKEEL_E2E=1 tests/software.sh [target/debug]
# Build first: cargo build --workspace. The packages of deploy/setup/10-web.sh must be installed.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/panelkeel-software" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
stage=/var/cache/panelkeel-software-test new=8.4
if [ "${2:-}" != inside ]; then
    # Only one test at a time may change this machine.
    exec 9>/run/lock/panelkeel-system-tests; flock 9
    had=; [ ! -e /etc/apt/sources.list.d/panelkeel-php.list ] || had=yes
    # Kept between runs, because it takes most of the time. KEEP=0 deletes it.
    mkdir -p $stage/archives/partial
    finish() {
        [ "${KEEP:-1}" = 1 ] || rm -rf $stage
        [ -n "$had" ] || { rm -f /etc/apt/sources.list.d/panelkeel-php.list /etc/apt/preferences.d/panelkeel-php \
            /var/lib/apt/lists/packages.sury.org_*; dpkg --purge debsuryorg-archive-keyring >/dev/null 2>&1 || true; }
    }
    trap finish EXIT
    ! dpkg-query -W -f '${db:Status-Status}' php$new-fpm 2>/dev/null | grep -qx installed || { echo "PHP $new must not be installed" >&2; exit 1; }
    sh -eu deploy/php/source.sh 9>&-
    own=$(php-config --version 2>/dev/null | cut -c1-3) || own=
    own=${own:-$(ls /etc/php | sort -V | head -n 1)}
    apt-get -o Dir::Cache::archives=$stage/archives install -y -qq --no-install-recommends --download-only \
        php$new-fpm php$new-gd php$new-mysql "php$own-bz2" >/dev/null 9>&-
    status=0; tests/with-systemd.sh "$PWD/tests/software.sh" "$bin" inside "$own" 9>&- || status=$?
    exit $status
fi
own=$3

failed=0
ok() { echo "ok   $1${PANELKEEL_TEST_TIME:+ ($SECONDS)}"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:900}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
whm() { "$bin/whmapi1" --output=json "$@" | python3 -I -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if m["result"] and a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
field() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
as() { setpriv --reuid alice --regid alice --clear-groups "$@"; }
until_() { local end=$((SECONDS + $1)); shift; until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 0.2; done; }
# Waits for the end of the newest job, and prints whether it worked and what it says.
job() {
    local j
    for _ in $(seq 150); do
        j=$(whm panelkeel_software_jobs | field '"{active} {ok} {message}".format(**d["jobs"][0])') || true
        [[ "$j" != 0* ]] || { j=${j#0 }; echo "${j% }"; return; }
        sleep 0.2
    done
    echo "it did not end: $j"
}
installed() { dpkg-query -W -f '${db:Status-Status}' "$1" 2>/dev/null | grep -qx installed; }
get() { curl -s --noproxy '*' --max-time 10 -H "Host: alice.example" "http://127.0.0.1$1"; }

# --- The panel, as the installer sets it up.
# No waiting for sources that cannot be reached here.
printf 'Acquire::Retries "0";\nAcquire::http::Timeout "2";\nAcquire::https::Timeout "2";\n' > /etc/apt/apt.conf.d/99test
echo 'nameserver 127.0.0.1' > /etc/resolv.conf
sh -eu deploy/setup/10-web.sh >/tmp/setup.log 2>&1 || { cat /tmp/setup.log; exit 1; }
# Images of containers delete fetched packages at once, and start no services.
rm -f /usr/sbin/policy-rc.d
grep -l 'archives' /etc/apt/apt.conf.d/* 2>/dev/null | xargs -r rm
mkdir -p /var/cache/apt/archives; cp $stage/archives/*.deb /var/cache/apt/archives/
useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-web
install -d /usr/libexec/panelkeel /usr/share/panelkeel /etc/panelkeel; cp -r deploy /usr/share/panelkeel/
install -m 0755 "$bin"/panelkeel-{broker,gate,software,function} /usr/libexec/panelkeel/
printf 'PANELKEEL_WEB_UID=%s\nPANELKEEL_SHARED_IP=198.51.100.10\n' "$(id -u panelkeel-web)" > /etc/panelkeel/panelkeel.env
install -m 0644 deploy/panelkeel-{broker,gate,software@}.service deploy/panelkeel-gate.socket /etc/systemd/system/
systemctl daemon-reload; systemctl start panelkeel-gate.socket panelkeel-broker
until_ 10 test -S /run/panelkeel/broker.sock
good "an account" whm createacct username=alice domain=alice.example password=correct-horse-9
echo '<?php echo PHP_VERSION, " ", get_current_user(), " ", extension_loaded("bz2") ? "bz2" : "-";' | as tee /home/alice/public_html/v.php >/dev/null
has "its website uses the distribution's PHP" "$(get /v.php)" "$own."

# --- What would open the walls, or end the panel.
for name in libapache2-mod-php libapache2-mod-php$own libapache2-mod-perl2; do
    has "$name is refused" "$(whm package_manager_submit_actions install=$name 2>&1 || true)" "inside the web server"
done
has "what the panel needs stays" "$(whm package_manager_submit_actions uninstall=apache2 2>&1 || true)" "needs"
has "also if something else would go with it" "$(whm package_manager_submit_actions uninstall=apache2-data 2>&1 || true)" "needs"
has "a version that a website uses stays" "$(whm package_manager_submit_actions uninstall="php$own-fpm" 2>&1 || true)" "Nothing was changed"
bad "an option is no package" whm package_manager_submit_actions install=--allow-unauthenticated
bad "a file is no package" whm package_manager_submit_actions install=/tmp/x.deb
installed apache2 && ok "nothing was removed" || no "nothing was removed"

# --- Another version of PHP.
( while [ ! -e /tmp/stop ]; do get /v.php >/tmp/page; grep -q "^$own" /tmp/page || cat /tmp/page; echo; sleep 0.05; done | sort -u > /tmp/pages ) & load=$!
plan=$(whm panelkeel_plan_packages install=php$new-fpm install=php$new-gd install=php$new-mysql)
has "what a new version brings is shown first" "$plan" "php$new-common"
good "install it" whm package_manager_submit_actions install=php$new-fpm install=php$new-gd install=php$new-mysql
is "one job at a time" "$(whm package_manager_submit_actions install="php$own-bz2" 2>&1 >/dev/null; whm panelkeel_software_jobs | field 'sum(j["active"] for j in d["jobs"])')" 1
state=$(job) well="1 Not every list of packages could be read before."
[[ "$state" == 1* ]] || { cat /var/lib/panelkeel/software/*log* /var/log/panelkeel/software* 2>/dev/null; exit 1; }
is "it works, and says what it could not read" "$state" "$well"
log=$(whm package_manager_get_build_log build=1 offset=0)
has "the log names the packages" "$log" "Installs"
touch /tmp/stop; wait $load; is "the website went on meanwhile" "$(tr -d '\n' < /tmp/pages)" ""
is "the service runs, also after a restart" "$(systemctl is-active php$new-fpm) $(systemctl is-enabled php$new-fpm)" "active enabled"
is "it never had a shared pool" "$(ls /run/php/ | grep -c "^php$new-fpm.sock" || true) $(grep -c '^listen = /run/php/panelkeel-unused' /etc/php/$new/fpm/pool.d/www.conf)" "0 1"
is "Apache has no rule for it" "$(ls /etc/apache2/conf-enabled | grep -c "php$new" || true)" 0
has "the panel offers it" "$(whm php_get_installed_versions)" "ea-php${new/./}"
good "a website uses it" whm php_set_vhost_versions version=ea-php${new/./} vhost=alice.example
has "really" "$(get /v.php)" "$new."
has "now it cannot go" "$(whm package_manager_submit_actions uninstall=php$new-common 2>&1 || true)" "still used by 1 website"

# --- An extension.
good "back to the first version" whm php_set_vhost_versions version=inherit vhost=alice.example
if ! installed "php$own-bz2"; then
    has "without the extension" "$(get /v.php)" "alice -"
    good "install an extension" whm package_manager_submit_actions install="php$own-bz2"
    is "it works" "$(job)" "$well"
    has "the website has it" "$(get /v.php)" "alice bz2"
    good "remove it" whm package_manager_submit_actions uninstall="php$own-bz2"
    is "it works" "$(job)" "$well"
    has "it is gone" "$(get /v.php)" "alice -"
fi

# --- Attacks from the account.
as cp "$bin/whmapi1" /tmp/ 2>/dev/null || install -m 0755 "$bin/whmapi1" /tmp/whmapi1
has "an account cannot install" "$(as /tmp/whmapi1 --output=json package_manager_submit_actions install=php$new-xml 2>/dev/null)" '"result":0'
bad "nor see the jobs" as sh -c 'ls /var/lib/panelkeel/software || cat /var/lib/panelkeel/software/*'
bad "nor start one" as systemctl start --no-ask-password panelkeel-software@1.service
bad "nor run the program" as /usr/libexec/panelkeel/panelkeel-software 1
is "nor write where it reads" "$(as find /usr/share/panelkeel /etc/php /etc/apt /var/cache/apt /var/lib/panelkeel -writable ! -type l 2>/dev/null || true)" ""
printf 'RewriteEngine On\nRewriteRule ^x$ /home/alice/public_html/v.php [H=proxy:unix:/run/php/panelkeel-unused-%s.sock|fcgi://localhost]\n' $new | as tee /home/alice/public_html/.htaccess >/dev/null
if [[ "$(get /x)" != *"$new"* ]]; then ok "nor reach the new version's own pool"; else no "the unused pool" "$(get /x)"; fi
as rm /home/alice/public_html/.htaccess

# --- Removing the version.
good "remove the version" whm package_manager_submit_actions uninstall=php$new-common
is "it works" "$(job)" "$well"
bad "it is gone" test -e /usr/sbin/php-fpm$new
is "with the pools of accounts" "$(ls /etc/php/$new/fpm/pool.d 2>/dev/null | grep -c panelkeel- || true)" 0
if [[ "$(whm php_get_installed_versions)" != *"ea-php${new/./}"* ]]; then ok "the panel does not offer it"; else no "the panel does not offer it"; fi
good "install it again" whm package_manager_submit_actions install=php$new-fpm
is "it works" "$(job)" "$well"
is "it runs" "$(systemctl is-active php$new-fpm)" active

# --- Updates, from a source of our own, because the real ones cannot be reached here.
mkdir -p /srv/repo
deb() { # name, version, more lines, commands after the installation
    local d=/tmp/deb; rm -rf $d; mkdir -p $d/DEBIAN $d/usr/share/$1; echo "$2" > $d/usr/share/$1/version
    printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: test <test@example.com>\nDescription: test\n%b' "$1" "$2" "$3" > $d/DEBIAN/control
    printf '#!/bin/sh\n%s\n' "${4:-true}" > $d/DEBIAN/postinst; chmod 755 $d/DEBIAN/postinst
    dpkg-deb --root-owner-group --build $d "/srv/repo/$1_$2.deb" >/dev/null
}
publish() {
    ( cd /srv/repo; for f in *.deb; do dpkg-deb -f "$f"; printf 'Filename: ./%s\nSize: %s\nSHA256: %s\n\n' "$f" "$(stat -c %s "$f")" "$(sha256sum < "$f" | cut -d' ' -f1)"; done > Packages )
}
deb demo-tool 1 ''; deb linux-image-demo 1 ''; dpkg -i /srv/repo/*.deb >/dev/null 2>&1; apt-mark auto demo-tool >/dev/null
deb demo-tool 2 ''; deb linux-image-demo 2 ''; deb demo-slow 1 '' 'touch /tmp/slow; sleep 5'; publish
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
echo 'deb [trusted=yes] file:/srv/repo ./' > /etc/apt/sources.list.d/demo.list
good "read the lists" whm panelkeel_refresh_packages
is "it works" "$(job)" 1
is "updates are shown" "$(whm panelkeel_updates | field '" ".join(sorted(p["package"] for p in d["packages"]))')" "demo-tool linux-image-demo"
good "update the system" whm panelkeel_update_system kernel=0
is "it says what it left" "$(job)" "1 Updated packages: 1. The kernel was not updated."
is "really" "$(cat /usr/share/demo-tool/version /usr/share/linux-image-demo/version | tr '\n' ' ')" "2 1 "
is "what came by itself still counts as that" "$(apt-mark showauto demo-tool)" demo-tool
good "the kernel too" whm panelkeel_update_system kernel=1
is "it says how many" "$(job)" "1 Updated packages: 1."
is "really" "$(cat /usr/share/linux-image-demo/version)" 2
deb demo-tool 3 'Conflicts: linux-image-demo\n'; publish
good "an update that would remove something" whm panelkeel_refresh_packages; job >/dev/null
whm panelkeel_update_system kernel=0 >/dev/null 2>&1 || true
job >/dev/null; is "removes nothing" "$(cat /usr/share/linux-image-demo/version)" 2

# --- Interruptions.
good "a slow package" whm package_manager_submit_actions install=demo-slow
until_ 20 test -e /tmp/slow
bad "a job cannot be stopped by accident" systemctl stop 'panelkeel-software@*.service'
systemctl restart panelkeel-broker; until_ 10 whm version
is "it survives a restart of the panel" "$(systemctl list-units --plain --no-legend 'panelkeel-software@*' | wc -l)" 1
systemctl kill -s KILL 'panelkeel-software@*.service'; sleep 0.5
is "a job that was killed is not called finished" "$(job)" "0 It was interrupted, for example by a restart of the server."
is "the package is half installed" "$(dpkg-query -W -f '${db:Status-Status}' demo-slow)" half-configured
good "the next job" whm package_manager_submit_actions install=demo-slow; job >/dev/null
good "ends what was interrupted" installed demo-slow
good "repair" whm panelkeel_refresh_packages repair=1; is "it works" "$(job)" 1
echo 'deb [trusted=yes] file:/srv/nothing ./' > /etc/apt/sources.list.d/broken.list
whm panelkeel_refresh_packages >/dev/null 2>&1 || true
is "a source that cannot be read is told" "$(job)" "0 Not every list of packages could be read. The log says which one."
if [ -d /var/lib/panelkeel/software ]; then is "only root can read the jobs" "$(stat -c '%a %U' /var/lib/panelkeel/software)" "700 root"; fi
is "no service failed" "$(systemctl --failed --no-legend | grep -c 'php\|apache2\|broker' || true)" 0

# --- New versions of the panel. A stand-in for the command "panelkeel", which tests/install.sh tries.
bad "without an address, the panel does not look for versions" whm panelkeel_look_for_update
site=/srv/releases; mkdir -p $site
printf '#!/bin/sh\ncase $1 in version) cat /tmp/version ;; update) test -s "$2.sig" && cat "$2" > /tmp/updated && echo 9.0.1 > /tmp/version ;; repair) touch /tmp/repaired ;; esac\n' > /usr/sbin/panelkeel
chmod 755 /usr/sbin/panelkeel; echo 0.0.1 > /tmp/version
for key in ours other; do openssl genpkey -algorithm ed25519 -out /tmp/$key.key 2>/dev/null; done
openssl pkey -in /tmp/ours.key -pubout -out /usr/share/panelkeel/release-key.pem
openssl req -x509 -newkey rsa:2048 -nodes -days 5 -subj /CN=releases.example -addext subjectAltName=DNS:releases.example -keyout /tmp/site.key -out /usr/local/share/ca-certificates/releases.crt 2>/dev/null
cat /usr/local/share/ca-certificates/releases.crt >> /tmp/site.key; update-ca-certificates >/dev/null 2>&1
echo '127.0.0.1 releases.example' >> /etc/hosts
( cd $site; python3 -I -c 'import http.server, ssl
s = http.server.ThreadingHTTPServer(("127.0.0.1", 8443), http.server.SimpleHTTPRequestHandler)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("/tmp/site.key"); s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()' >/dev/null 2>&1 & )
echo https://releases.example:8443 > /usr/share/panelkeel/release-address
arch=$(dpkg --print-architecture) file=panelkeel-9.0.1-$(dpkg --print-architecture).sh
sign() { openssl pkeyutl -sign -inkey "/tmp/$1.key" -rawin -in "$2" -out "$2.sig"; }
list() { PANELKEEL_SIGNING_KEY=/tmp/$1.key sh deploy/releases.sh $site release=9.0.1 >/dev/null; }
echo 'the new version' > $site/$file; sign ours $site/$file
look() { whm panelkeel_look_for_update >/dev/null 2>&1 || true; job; }
update() { whm start_cpanel_update >/dev/null 2>&1 || true; job; }
list other
has "a list that somebody else signed is refused" "$(look)" "0 The signature does not fit"
list ours; cp $site/releases.json /tmp/old.json; cp $site/releases.json.sig /tmp/old.sig
is "ours is read" "$(look)" "1 The newest version is 9.0.1."
is "and shown" "$(whm get_update_availability | field 'd["update_available"], d["newest_version"]')" "1 9.0.1"
sleep 1.1; list ours; look >/dev/null; cp /tmp/old.json $site/releases.json; cp /tmp/old.sig $site/releases.json.sig
has "an older list, which could hide a new version, is refused" "$(look)" "0 The list of versions is older"
sleep 1.1; list ours; echo 'another file' > $site/$file; sign ours $site/$file
has "a file that is not the one in the list is refused" "$(update)" "0 The file is not the one"
bad "nothing was updated" test -e /tmp/updated
list ours; is "the update" "$(update)" "1 The panel has version 9.0.1 now."
is "with the right file" "$(cat /tmp/updated)" "another file"
is "a second one does nothing" "$(update)" "1 Version 9.0.1 is the newest."
good "repair" whm start_cpanel_update mode=sync; is "it works" "$(job)" 1; good "really" test -e /tmp/repaired
echo http://releases.example > /usr/share/panelkeel/release-address
bad "an address without encryption counts as none" whm panelkeel_look_for_update

[ $failed = 0 ] && echo "all checks passed" || { echo "some checks failed"; exit 1; }
