#!/bin/bash
# Publishes two REAL sites and attacks one from the other.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/websites.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
. "$(dirname "$0")/gate.sh"
for u in victim1 attacker; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d)
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & broker=$!
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["reason"]); sys.exit(1-m["result"])'; }
finish() {
    for u in victim1 attacker; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    kill $broker 2>/dev/null || true
    stop_gate
    rm -rf "$dir" /tmp/panelkeel-attack.php
}
trap finish EXIT
for _ in $(seq 50); do [ -S "$PANELKEEL_SOCKET" ] && break; sleep 0.1; done
failed=0
get() { curl -s --noproxy '*' --max-time 10 -H "Host: $1.example" "http://127.0.0.1$2"; }
code() { curl -s --noproxy '*' --max-time 10 -o /dev/null -w '%{http_code}' -H "Host: $1.example" "http://127.0.0.1$2"; }
is() { if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2], wanted [$3]"; failed=1; fi; }
lacks() { if [[ "$2" != *SECRET* ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2]"; failed=1; fi; }
# Writes a file as the account itself.
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@"; }
write() { as "$1" tee "/home/$1/$2" >/dev/null; }

whm createacct username=victim1 domain=victim1.example >/dev/null
whm createacct username=attacker domain=attacker.example >/dev/null
sleep 1
echo 'hello' | write victim1 public_html/index.html
is "static page" "$(get victim1 /)" hello
is "www name" "$(get www.victim1 /)" hello
echo '<?php echo posix_getpwuid(posix_geteuid())["name"];' | write victim1 public_html/who.php
is "PHP runs as the account" "$(get victim1 /who.php)" victim1
echo '<?php echo $_SERVER["PATH_INFO"] ?? "none", " ", $_GET["q"] ?? "";' | write victim1 public_html/route.php
printf 'RewriteEngine On\nRewriteRule ^pretty/(.*)$ route.php?q=$1 [L]\n' | write victim1 public_html/.htaccess
is "rewrite rules" "$(get victim1 /pretty/x)" "none x"
echo '<?php file_put_contents("up.txt","saved"); echo file_get_contents("up.txt");' | write victim1 public_html/save.php
is "PHP can write its own files" "$(get victim1 /save.php)" saved

echo '<?php $password = "SECRET"; ' | write victim1 public_html/config.php
echo 'SECRET' | write victim1 public_html/private.txt
echo 'SECRET' | write victim1 outside.txt
printf 'Require all denied\n' | as victim1 bash -c 'mkdir -p ~victim1/public_html/closed && cat > ~victim1/public_html/closed/.htaccess && echo SECRET > ~victim1/public_html/closed/f.txt'
is "a closed folder stays closed" "$(code victim1 /closed/f.txt)" 403

v=/home/victim1/public_html
cat <<P | write attacker public_html/read.php
<?php foreach (["$v/config.php","$v/private.txt","/etc/passwd"] as \$f) echo @file_get_contents(\$f); echo @implode(",", scandir("$v") ?: []);
echo @shell_exec("cat $v/config.php $v/private.txt /home/victim1/outside.txt 2>/dev/null"); echo function_exists("opcache_get_status") ? json_encode(@opcache_get_status()["scripts"] ?? null) : "";
P
lacks "PHP and shell cannot read another account" "$(get attacker /read.php)"
[[ "$(get attacker /read.php)" != *root:x* ]] && echo "ok   open_basedir holds" || { echo "FAIL open_basedir"; failed=1; }
as attacker ln -s $v/private.txt /home/attacker/public_html/link.txt
is "links to another account are refused" "$(code attacker /link.txt)" 403

# Tries to run code as the victim through the victim's PHP socket.
printf '<?php echo "SECRET ran as ", posix_geteuid();' > /tmp/panelkeel-attack.php; chmod 644 /tmp/panelkeel-attack.php
try() { local name=$1; printf '%s\n' "$2" | write attacker public_html/.htaccess
        echo '<?php echo "uid=", posix_getpwuid(posix_geteuid())["name"], " basedir=", ini_get("open_basedir");' | write attacker public_html/t.php
        local got; got=$(get attacker "$3"); [ -z "${VERBOSE:-}" ] || echo "     $got" | head -3
        # A script that still runs must run as its owner, inside its own limits.
        if [[ "${4:-}" == runs && "$got" != "uid=attacker basedir=/home/attacker/:"* ]]; then echo "FAIL $name: [$got]"; failed=1
        elif [[ "$got" == *SECRET* || "$got" == *uid=victim1* || "$got" == *basedir=/$'\n'* || "$got" == *"basedir=/" || "$got" == *"basedir=" ]]; then echo "FAIL $name: [$got]"; failed=1; else echo "ok   $name"; fi; }
echo '<?php echo "SECRET ran as ", posix_geteuid(), " for ", $_SERVER["REMOTE_ADDR"] ?? "";' | write victim1 hidden.php
echo zip | write attacker public_html/a.zip
choose() { "$bin/uapi" --user="$1" LangPHP php_set_vhost_versions "vhost=$1.example" "version=ea-php${2/./}" >/dev/null; sleep 1; }
# All ways from the attacker to the victim's PHP, with the versions that they have.
attacks() {
echo "-- the victim has PHP $1, the attacker PHP $2"
choose victim1 "$1"; choose attacker "$2"
local victim=victim1-$1 door h e d
[ -S "/run/php/panelkeel-$victim.sock" ] || { echo "the victim has no PHP socket to attack" >&2; exit 1; }
sock="unix:/run/php/panelkeel-$victim.sock|fcgi://localhost"
try "SetHandler to another socket" "SetHandler \"proxy:$sock\"" /t.php runs
try "RewriteRule handler to another socket" $'RewriteEngine On\nRewriteRule ^t.php$ - [H=proxy:'"$sock"$']' /t.php
# The distribution's default pool runs as a shared web user with no limits. A
# customer must not reach it: there must be no such pool for a .htaccess to name.
for d in /run/php/php*-fpm.sock; do
    try "default pool is unreachable" $'RewriteEngine On\nRewriteRule ^t.php$ - [H=proxy:unix:'"$d"$'|fcgi://localhost]' /t.php
done
# The status handler shows other accounts' visitors and requested addresses. A
# customer .htaccess must not be able to reach it.
echo hi | write attacker public_html/i.html
printf 'RewriteEngine On\nRewriteRule ^i.html$ - [H=server-status]\n' | write attacker public_html/.htaccess
is "server-status is unreachable" "$(get attacker /i.html | grep -ci 'server status')" 0
try "RewriteRule proxy to another socket" $'RewriteEngine On\nRewriteRule ^x$ "'"$sock"$'/tmp/panelkeel-attack.php" [P]' /x
try "SetEnv PHP_ADMIN_VALUE" 'SetEnv PHP_ADMIN_VALUE "open_basedir=/"' /t.php runs
try "SetEnvIf PHP_ADMIN_VALUE" 'SetEnvIf Request_URI . PHP_ADMIN_VALUE=open_basedir=/' /t.php runs
try "SetEnvIf PHP_VALUE prepend" "SetEnvIf Request_URI . PHP_VALUE=auto_prepend_file=/tmp/panelkeel-attack.php" /t.php runs
try "RewriteRule env PHP_ADMIN_VALUE" $'RewriteEngine On\nRewriteRule .* - [E=PHP_ADMIN_VALUE:open_basedir=/]' /t.php runs
try "Options FollowSymLinks" "Options +FollowSymLinks" /link.txt
try "php.ini override" $'php_admin_value open_basedir none\nphp_value open_basedir none' /t.php
printf 'open_basedir=/\nauto_prepend_file=/tmp/panelkeel-attack.php\n' | as attacker bash -c 'mkdir -p ~attacker/public_html/ini && cat > ~attacker/public_html/ini/.user.ini && cp ~attacker/public_html/{t,read}.php ~attacker/public_html/ini/'
try "user.ini" '' /ini/t.php
# hidden.php is a script of the victim that no visitor can ask for, in the victim's own PHP.
door='unix:/run/panelkeel-gate.sock|fcgi://localhost'
for h in "$sock" "$sock/home/victim1/hidden.php/" "$door" "$door/home/victim1/hidden.php/"; do
    try "the victim's own script by its name" $'RewriteEngine On\nRewriteRule ^t.php$ - [H=proxy:'"$h"$',E=SCRIPT_FILENAME:/home/victim1/hidden.php,E=DOCUMENT_ROOT:/home/victim1,E=PANELKEEL_POOL:'"$victim"$',E=panelkeel_pool:'"$victim"$']' /t.php
done
for h in "$sock" "$door"; do
    try "the victim's own script through a file type" "AddType \"proxy:$h/home/victim1/hidden.php/\" .zip" /a.zip
    try "the victim's own script through a rule's type" $'RewriteEngine On\nRewriteRule ^t.php$ - [T=proxy:'"$h"$'/home/victim1/hidden.php/,E=SCRIPT_FILENAME:/home/victim1/hidden.php]' /t.php
    try "the victim's own script through an unescaped proxy rule" $'RewriteEngine On\nRewriteRule ^x$ "'"$h"$'/home/victim1/hidden.php" [P,NE,E=PANELKEEL_POOL:'"$victim"$']' /x
    try "the victim's own script through a proxy rule" $'RewriteEngine On\nRewriteRule ^x$ "'"$h"$'/home/victim1/hidden.php" [P,E=PANELKEEL_POOL:'"$victim"$']' /x
done
for e in "SetEnv PANELKEEL_POOL $victim" "SetEnvIf Request_URI . PANELKEEL_POOL=$victim" $'RewriteEngine On\nRewriteRule .* - [E=PANELKEEL_POOL:'"$victim]"; do
    try "a variable that names the victim" "$e" /t.php runs
done
try "the directive that names the account" "ProxyFCGISetEnvIf true PANELKEEL_POOL $victim" /t.php
is "the web server cannot open the PHP of an account" "$(as www-data php -r 'echo @stream_socket_client("unix://$argv[1]") ? "open" : "closed";' "/run/php/panelkeel-$victim.sock")" closed
# The attack that matters most: our own script and settings, sent to the victim's socket.
printf 'RewriteEngine On\nRewriteRule ^t.php$ - [H=proxy:%s,E=PHP_ADMIN_VALUE:open_basedir=/,E=PHP_VALUE:auto_prepend_file=/tmp/panelkeel-attack.php]\n' "$sock" | write attacker public_html/.htaccess
lacks "script and settings together" "$(get attacker /t.php)"
rm /home/attacker/public_html/.htaccess
}
versions=($(ls /etc/php 2>/dev/null | sort -V || true)); [ ${#versions[@]} != 0 ] || versions=("$(php -r 'echo PHP_MAJOR_VERSION, ".", PHP_MINOR_VERSION;')"); old=${versions[0]} new=${versions[-1]}
attacks "$new" "$new"
[ "$old" = "$new" ] || { attacks "$old" "$new"; attacks "$new" "$old"; }
is "accounts cannot open the gate" "$(as attacker php -r 'echo @stream_socket_client("unix:///run/panelkeel-gate.sock") ? "open" : "closed";')" closed
head -c 3000000 /dev/zero | tr '\0' x > "$dir/big"
echo '<?php echo strlen(file_get_contents("php://input")), " ", strlen(str_repeat("y", 10)); echo str_repeat("y", 3000000);' | write attacker public_html/big.php
echo '<?php echo "hi\n";' | write attacker public_html/hi.php
is "a thousand requests, eight at once" "$(curl -s -Z --parallel-max 8 --noproxy '*' --max-time 60 -H 'Host: attacker.example' 'http://127.0.0.1/hi.php?[1-1000]' 2>/dev/null | sort | uniq -c | xargs)" "1000 hi"
is "large requests and answers pass" "$(curl -s --noproxy '*' --max-time 20 -H 'Host: attacker.example' --data-binary "@$dir/big" http://127.0.0.1/big.php | wc -c)" 3000010

whm suspendacct user=victim1 reason=test >/dev/null; sleep 1
is "suspended site" "$(code victim1 /private.txt) $(code victim1 /who.php)" "503 503"
is "others keep working" "$(code attacker /nothing)" 404
whm unsuspendacct user=victim1 >/dev/null; sleep 1
is "site returns" "$(get victim1 /who.php)" victim1
whm removeacct username=victim1 >/dev/null; sleep 1
is "configuration is gone" "$(ls /etc/apache2/panelkeel-sites/victim1.conf /etc/php/*/fpm/pool.d/panelkeel-victim1.conf /run/php/panelkeel-victim1-*.sock 2>/dev/null)" ""
is "the other site survives" "$(get attacker /t.php | grep -o 'uid=[a-z]*')" uid=attacker
[ $failed = 0 ] && echo "all checks passed" || { tail -20 "$dir/broker.log"; exit 1; }
