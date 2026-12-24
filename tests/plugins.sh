#!/bin/bash
# Installs REAL plugins, opens their pages as customers and as root, and attacks them.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/plugins.sh [target/debug]
# Needs deploy/setup/95-extensions.sh to have run.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
users="plugone plugtwo"
root=/usr/local/cpanel
theme=$root/base/frontend/jupiter/panelkeel_test third=$root/base/3rdparty/panelkeel_test
cgi=$root/whostmgr/docroot/cgi/panelkeel_test picture=$root/whostmgr/docroot/addon_plugins/panelkeel_test.png
ini=$root/3rdparty/panelkeel_test
[ -e $root/3rdparty/bin/php ] || { echo "run deploy/setup/95-extensions.sh first" >&2; exit 1; }
for u in $users; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
for f in $theme $third $cgi $picture $ini /var/cpanel/apps/panelkeel_test*; do [ ! -e "$f" ] || { echo "$f already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
pids=() links=()
finish() {
    [ $? = 0 ] || tail -n 25 "$dir"/*.log >&2 || true
    for u in $users; do "$dir/whmapi1" removeacct username=$u >/dev/null 2>&1 || true; done
    [ ${#pids[@]} = 0 ] || kill "${pids[@]}" 2>/dev/null || true
    for u in $users; do getent passwd $u >/dev/null && userdel -r $u 2>/dev/null || true; done
    [ ${#links[@]} = 0 ] || rm -f "${links[@]}"
    rm -rf "$dir" $theme $third $cgi $picture $ini /var/cpanel/apps/panelkeel_test*
}
trap finish EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
nobody=$(id -u nobody); chown nobody "$dir/key.pem"
# Outside the build folder, which other users may not be able to open.
install -m 755 "$bin"/{panelkeel-broker,panelkeel-function,panelkeel-runner,panelkeel-web,panelkeel-extensions,whmapi1,uapi,cpapi2} "$dir/"
for name in install_plugin uninstall_plugin register_appconfig unregister_appconfig is_registered_with_appconfig show_appconfig; do
    ln -s panelkeel-extensions "$dir/$name"
done
# The PHP class calls the commands where an installation puts them.
for name in uapi cpapi2; do
    [ -e /usr/bin/$name ] || { ln -s "$dir/$name" /usr/bin/$name; links+=(/usr/bin/$name); }
done
install -m 644 integrations/php/*.php $root/php/
export PANELKEEL_WEB_UID=$nobody PANELKEEL_SHARED_IP=192.0.2.10
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_USER_SOCKET=$dir/user.sock PANELKEEL_STATE=$dir/state/state.json
export PANELKEEL_RUNNER_SOCKET=$dir/runner.sock
"$dir/panelkeel-runner" 2>"$dir/runner.log" 9>&- & pids+=($!)
"$dir/panelkeel-broker" 2>"$dir/broker.log" 9>&- & pids+=($!)
for _ in $(seq 50); do [ -S "$PANELKEEL_USER_SOCKET" ] && [ -S "$PANELKEEL_RUNNER_SOCKET" ] && break; sleep 0.1; done
env PANELKEEL_TLS_CERT="$dir/cert.pem" PANELKEEL_TLS_KEY="$dir/key.pem" \
    PANELKEEL_CUSTOMER_ADDRESS=127.0.0.1:20835 PANELKEEL_ADMIN_ADDRESS=127.0.0.1:20875 \
    PANELKEEL_CUSTOMER_PLAIN_ADDRESS=127.0.0.1:20825 PANELKEEL_ADMIN_PLAIN_ADDRESS=127.0.0.1:20865 \
    PANELKEEL_DATABASE_ADDRESS=127.0.0.1:20855 PANELKEEL_WEBMAIL_ADDRESS=127.0.0.1:20965 PANELKEEL_WEBMAIL_PLAIN_ADDRESS=127.0.0.1:20955 \
    PANELKEEL_WEBDISK_ADDRESS=127.0.0.1:20785 PANELKEEL_WEBDISK_PLAIN_ADDRESS=127.0.0.1:20775 PANELKEEL_CALENDARS_ADDRESS=127.0.0.1:20805 PANELKEEL_CALENDARS_PLAIN_ADDRESS=127.0.0.1:20795 \
    setpriv --reuid "$nobody" --regid "$nobody" --clear-groups "$dir/panelkeel-web" 2>"$dir/web.log" 9>&- & pids+=($!)
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/20865) 2>/dev/null && break; sleep 0.1; done

failed=0; slow=()
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1: $2"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "got [${2:0:600}], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else bad "$1" "[$3] is not in [${2:0:900}]"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else bad "$1" "[$3] is in [${2:0:900}]"; fi; }
web() { curl -s --noproxy '*' --cacert "$dir/cert.pem" --path-as-is --connect-to localhost:2083:127.0.0.1:20835 --connect-to localhost:2087:127.0.0.1:20875 "$@"; }
get() { python3 -c 'import json,sys
v=json.load(sys.stdin)
for k in sys.argv[1].split("."): v=v[int(k)] if isinstance(v,list) else v.get(k)
print(v if not isinstance(v,(dict,list)) else json.dumps(v))' "$1"; }
whm() { "$dir/whmapi1" --output=json "$@"; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@"; }
# sign_in JAR USER SERVICE: prints the address up to the security token.
sign_in() {
    local url; url=$(whm create_user_session user="$2" service="$3" preferred_domain=localhost | get data.url)
    web -o /dev/null -c "$dir/$1" "$url"; echo "${url%%/login*}"
}
# The panel's cookies belong to one path. A cookie of our own shows that others pass.
page() { local jar=$1; shift; web -b "$dir/$jar" "$@"; }
code() { local jar=$1; shift; web -b "$dir/$jar" -o /dev/null -w '%{http_code}' "$@"; }
run() { "$@" 2>&1 || true; }

whm createacct username=plugone domain=plugone.example password=first-long-pass >/dev/null
whm createacct username=plugtwo domain=plugtwo.example password=second-long-pass >/dev/null
customer=$(sign_in one plugone cpaneld) other=$(sign_in two plugtwo cpaneld) server=$(sign_in root root whostmgrd)

echo "== Files of the plugin, as its own installer copies them"
mkdir -p $theme/sub $third $cgi $ini
cat > $theme/index.live.php <<'P'
<?php
require_once '/usr/local/cpanel/php/cpanel.php';
$cpanel = new CPANEL();
print $cpanel->header('Shop <b>');
$info = $cpanel->uapi('Variables', 'get_user_information', array('name' => 'domain'));
$subs = $cpanel->api2('SubDomain', 'listsubdomains', array());
$wrong = $cpanel->uapi('No', 'function');
echo '<pre id="result">', json_encode(array(
    'uid' => posix_getuid(), 'groups' => array_merge(array(posix_getgid()), posix_getgroups()), 'domain' => $info['cpanelresult']['result']['data']['domain'],
    'api2' => $subs['cpanelresult']['data'], 'last' => $cpanel->get_result(), 'wrong' => $wrong['cpanelresult']['result']['status'],
    'user' => $cpanel->cpanelprint('$user'), 'email' => $cpanel->cpanelprint('$CPDATA{\'DOMAIN\'}'),
    'if' => array($cpanel->cpanelif('$user'), $cpanel->cpanelif('$user == plugone'), $cpanel->cpanelif('!$user'), $cpanel->cpanelif('4=gtet=5')),
    'feature' => array($cpanel->cpanelfeature('panelkeel_web'), $cpanel->cpanelfeature('mysql')),
    'remote' => $_ENV['REMOTE_USER'], 'token' => getenv('cp_security_token'), 'get' => $_GET, 'post' => $_POST,
    'cookie' => isset($_SERVER['HTTP_COOKIE']) ? $_SERVER['HTTP_COOKIE'] : null, 'proxy' => getenv('HTTP_PROXY'),
    'all' => getenv(), 'path' => isset($_SERVER['PATH_INFO']) ? $_SERVER['PATH_INFO'] : null,
)), '</pre>';
print $cpanel->footer();
$cpanel->end();
P
cat > $theme/headers.php <<'P'
<?php
header('X-Frame-Options: ALLOWALL'); header('Access-Control-Allow-Origin: *'); header('Service-Worker-Allowed: /');
header('Content-Security-Policy: img-src *'); setcookie('own', '1');
header('Set-Cookie: __Secure-panelkeel_session=stolen; Path=/; Secure', false);
http_response_code(201); echo 'made';
P

echo '<?php echo str_repeat("x", 20000000);' > $theme/large.php
echo '<?php sleep(3); echo "slept";' > $theme/slow.php
echo 'body { color: red }' > $theme/style.css; echo 'secret' > $theme/config.conf; echo 'secret' > $theme/.hidden.css
echo '<p>static</p>' > $theme/sub/index.html
echo 'root only' > $theme/closed.txt; chmod 600 $theme/closed.txt
ln -s /etc/shadow $theme/shadow.txt
printf '#!/bin/sh\nprintf "Content-Type: text/plain\\r\\n\\r\\n"; id -u; cat\n' > $third/run.cgi; chmod 755 $third/run.cgi
cp $third/run.cgi $third/other.cgi
cat > $cgi/index.php <<'P'
<?php
require_once '/usr/local/cpanel/php/WHM.php';
WHM::header('Server shop', 0, 0);
echo '<pre id="result">', json_encode(array('uid' => posix_getuid(), 'remote' => $_ENV['REMOTE_USER'], 'limit' => ini_get('memory_limit'),
    'cookie' => isset($_SERVER['HTTP_COOKIE']) ? $_SERVER['HTTP_COOKIE'] : null)), '</pre>';
WHM::footer();
P
cp $third/run.cgi $cgi/unregistered.cgi
echo 'memory_limit = 77M' > $ini/php.ini
printf '\x89PNG\r\n\x1a\n' > $picture

echo "== Commands"
mkdir "$dir/plugin"
cat > "$dir/plugin/install.json" <<'J'
[ {"type": "group", "id": "panelkeel_test", "name": "Test <i>group</i>", "order": 3, "icon": "group.svg"},
  {"type": "link", "id": "panelkeel_shop", "name": "Shop & more", "order": "1", "icon": "shop.png", "group_id": "panelkeel_test",
   "uri": "panelkeel_test/index.live.php", "description": "Sells things"},
  {"type": "link", "id": "panelkeel_web", "name": "Far away", "order": 2, "icon": "none.svg", "group_id": "software",
   "uri": "https://example.com/?a=1&b=2", "target": "_blank", "implements": "x"},
  {"type": "account_enhancement", "name": "More", "id": "more", "plugin_id": "panelkeel_test"} ]
J
echo '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>' > "$dir/plugin/shop.svg"
ln -s /etc/shadow "$dir/plugin/none.svg"
tar -C "$dir" -czf "$dir/plugin.tar.gz" plugin; tar -C "$dir/plugin" -cjf "$dir/plugin.tar.bz2" .
(cd "$dir" && python3 -c 'import shutil; shutil.make_archive("zipped", "zip", ".", "plugin")')
for kind in plugin zipped.zip plugin.tar.bz2 plugin.tar.gz; do
    out=$(run "$dir/install_plugin" "$dir/$kind" --theme jupiter)
    has "$kind is installed" "$out" "Registered 3 groups and links"
done
has "the account enhancement is known" "$(whm list_account_enhancements)" "more"
has "a link is no icon" "$out" "panelkeel_web has no icon"
mkdir "$dir/broken"; printf '[\n {"type": "group"\n  "id": "x"}\n]' > "$dir/broken/install.json"
has "a mistake is shown with its line" "$(run "$dir/install_plugin" "$dir/broken")" "line 3"
mkdir "$dir/empty"; has "a plugin needs its list" "$(run "$dir/install_plugin" "$dir/empty")" "install.json"
cat > "$dir/panelkeel_test.conf" <<'C'
# For customers
service=cpanel
url=/3rdparty/panelkeel_test/run.cgi
features=any
C
cat > "$dir/panelkeel_test_server.conf" <<'C'
name=panelkeel_shop
service=whostmgr
url=/cgi/panelkeel_test/index.php
acls=any
user=root
entryurl=cgi/panelkeel_test/index.php
displayname=Server <shop>
icon=panelkeel_test.png
phpConfig=panelkeel_test
C
is "an application is registered" "$(run "$dir/register_appconfig" "$dir/panelkeel_test.conf")" "panelkeel_test registered"
run "$dir/register_appconfig" "$dir/panelkeel_test_server.conf" >/dev/null
is "in a file for root only" "$(stat -c '%a %U' /var/cpanel/apps/panelkeel_test.conf)" "600 root"
is "it can be asked for" "$("$dir/is_registered_with_appconfig" whostmgr panelkeel_shop) $("$dir/is_registered_with_appconfig" cpanel panelkeel_shop)" "1 0"
has "and is in the list" "$("$dir/show_appconfig")" "name: panelkeel_shop"
has "and in the API" "$(whm get_appconfig_application_list | get data.whostmgr)" '"displayname": "Server <shop>"'
printf 'service=cpanel\nurl=/3rdparty/x.cgi\nfeatures=any\nuser=root\n' > "$dir/panelkeel_test_bad.conf"
has "a page for customers cannot run as root" "$(run "$dir/register_appconfig" "$dir/panelkeel_test_bad.conf")" "cannot run as root"
has "a customer cannot install" "$(run as plugone "$dir/install_plugin" "$dir/plugin")" "may only be executed by root"
has "or register" "$(run as plugone "$dir/register_appconfig" "$dir/panelkeel_test.conf")" "may only be executed by root"

echo "== Menus"
home=$(page one "$customer/")
has "the customer sees the group" "$home" "Test &lt;i&gt;group&lt;/i&gt;"
has "and the link" "$home" "/frontend/jupiter/panelkeel_test/index.live.php\""
has "and a link to another site" "$home" 'href="https://example.com/?a=1&amp;b=2" target="_blank" rel="noopener noreferrer"'
icon=$(page one -D "$dir/icon.txt" "$customer/plugin-icon/panelkeel_shop")
has "the icon is the SVG" "$icon" "<svg"
has "which runs no script" "$(cat "$dir/icon.txt")" "sandbox"
has "the administrator sees the application" "$(page root "$server/")" "Server &lt;shop&gt;"
is "and its picture" "$(code root "$server/addon_plugins/panelkeel_test.png")" 200

echo "== Pages of customers"
result() { python3 -c 'import html,re,sys; print(html.unescape(re.search(r"<pre id=\"result\">(.*?)</pre>", sys.stdin.read(), re.S)[1]))'; }
out=$(page one -D "$dir/head.txt" -b "own=1" -H 'Proxy: http://evil' "$customer/frontend/jupiter/panelkeel_test/index.live.php?a=1&b[]=2" 2>&1)
has "a page has the panel's frame" "$out" '<nav id="menu"'
has "with its title as text" "$out" "<h1>Shop &lt;b&gt;</h1>"
echo "$out" | result > "$dir/one.json" || bad "the page" "$out"
v() { get "$1" < "$dir/one.json"; }
is "it runs as the customer" "$(v uid) $(v groups) $(v user) $(v remote)" "$(id -u plugone) [$(id -g plugone)] plugone plugone"
is "UAPI answers" "$(v domain) $(v wrong) $(v email)" "plugone.example 0 plugone.example"
is "API 2 answers" "$(v api2) $(v last)" "[] []"
is "conditions" "$(v if)" "[1, 1, 0, 0]"
is "it knows the security token" "$(v token)" "/${customer##*/}"
is "it gets the query" "$(v get)" '{"a": "1", "b": ["2"]}'
is "and no proxy from the browser" "$(v proxy)" False
page one -d 'c=3&d=ä' "$customer/frontend/jupiter/panelkeel_test/index.live.php/more/here" | result > "$dir/one.json"
is "a form arrives" "$(v post.c) $(v post.d) $(v path)" "3 ä /more/here"
page two "$other/frontend/jupiter/panelkeel_test/index.live.php" | result > "$dir/one.json"
is "another customer is another user" "$(v uid) $(v domain)" "$(id -u plugtwo) plugtwo.example"
is "a page of its own service" "$(page one -d hello "$customer/3rdparty/panelkeel_test/run.cgi")" "$(id -u plugone)
hello"
has "a folder has a first page" "$(page one -L "$customer/frontend/jupiter/panelkeel_test/sub")" "static"
has "files are served" "$(page one "$customer/frontend/jupiter/panelkeel_test/style.css")" "color: red"

echo "== Pages of the administrator"
page root "$server/cgi/panelkeel_test/index.php" > "$dir/page.html"; result < "$dir/page.html" > "$dir/one.json"
is "a page runs as root" "$(v uid) $(v remote)" "0 root"
is "with its own php.ini" "$(v limit)" 77M
has "and the frame" "$(cat "$dir/page.html")" "<h1>Server shop</h1>"
is "without registration it does not run" "$(code root "$server/cgi/panelkeel_test/unregistered.cgi")" 403

echo "== Cookies"
# An administrator opens a customer's panel in the same browser, and sends every cookie on purpose.
cp "$dir/root" "$dir/both"; url=$(whm create_user_session user=plugone service=cpaneld preferred_domain=localhost | get data.url)
web -o /dev/null -b "$dir/both" -c "$dir/both" "$url"; both=${url%%/login*}
stolen=$(awk '$6 ~ /panelkeel/ {printf "%s=%s; ", $6, $7}' "$dir/root"); own=$(awk -v p="/${both##*/}" '$3 == p {print $6"="$7}' "$dir/both")
[ -n "$stolen" ] && [ -n "$own" ] || bad "the test" "no cookies"
web -H "Cookie: $own; ${stolen}shop=7" "$both/frontend/jupiter/panelkeel_test/index.live.php" | result > "$dir/one.json"
is "the customer's page sees only cookies of plugins" "$(v cookie)" "shop=7"
lacks "nor anywhere else" "$(cat "$dir/one.json")" "$(awk '$6 ~ /panelkeel/ {print $7; exit}' "$dir/root")"
is "and runs as the customer" "$(v uid)" "$(id -u plugone)"
web -H "Cookie: ${stolen}shop=7" "$server/cgi/panelkeel_test/index.php" | result > "$dir/one.json"
is "also a page as root" "$(v cookie)" "shop=7"

echo "== What a page may answer"
page one -D "$dir/head.txt" -o "$dir/body.txt" "$customer/frontend/jupiter/panelkeel_test/headers.php"; head=$(tr -d '\r' < "$dir/head.txt")
has "its status" "$head" "201"
has "a cookie of its own" "$head" "own=1"
for no in stolen ALLOWALL Access-Control Service-Worker; do lacks "not $no" "${head,,}" "${no,,}"; done
has "the panel's policy stays" "$head" "frame-ancestors 'self'"
has "other pages keep theirs" "$(page one -D - -o /dev/null "$customer/")" "script-src 'self'"
is "a page that is too large" "$(code one "$customer/frontend/jupiter/panelkeel_test/large.php")" 504

echo "== Feature lists and resellers"
shop=frontend/jupiter/panelkeel_test
has "a plugin's link is a feature" "$(whm get_feature_names | get data)" '"panelkeel_shop"'
whm add_override_features_for_user user=plugone features='{"panelkeel_web":0}' >/dev/null
page one "$customer/$shop/index.live.php" | result > "$dir/one.json"
is "a page can ask for features" "$(v feature)" "[0, 1]"
lacks "a link without its feature is not in the menu" "$(page one "$customer/")" "Far away"
whm add_override_features_for_user user=plugone features='{"panelkeel_shop":0}' >/dev/null
lacks "nor is the other" "$(page one "$customer/")" "/$shop/"
is "and its pages are closed" "$(for f in index.live.php index.live.php/x '' headers.php style.css sub/ %69ndex.live.php; do code one "$customer/$shop/$f"; done)" 403403403403403403403
is "for this customer only" "$(code two "$other/$shop/index.live.php")" 200
whm remove_override_features_for_user user=plugone features='["panelkeel_shop","panelkeel_web"]' >/dev/null
is "and open again" "$(code one "$customer/$shop/index.live.php")" 200
whm setupreseller user=plugtwo >/dev/null; whm setacls reseller=plugtwo acl-create-acct=1 acl-list-accts=1 >/dev/null
is "plugins can look up what a reseller may do" "$(cat /var/cpanel/resellers) $(stat -c '%a %U' /var/cpanel/resellers)" "plugtwo:create-acct,list-accts 600 root"
reseller=$(sign_in seller plugtwo whostmgrd)
page seller "$reseller/cgi/panelkeel_test/index.php" | result > "$dir/one.json"
is "a page for every reseller knows which one it is" "$(v uid) $(v remote)" "0 plugtwo"
for f in /var/cpanel/apps/panelkeel_test_server.conf; do sed -i 's/^acls=.*/acls=all/' $f; done
is "a page for administrators only is closed" "$(code seller "$reseller/cgi/panelkeel_test/index.php") $(code root "$server/cgi/panelkeel_test/index.php")" "403 200"
lacks "and not in the menu" "$(page seller "$reseller/")" "Server &lt;shop&gt;"
for f in list_hooks "delete_hook?id=x" "edit_hook?id=x" "reorder_hooks?ids=x" get_appconfig_application_list panelkeel_list_plugins "panelkeel_remove_plugin?id=panelkeel_shop&type=link" "panelkeel_unregister_application?name=panelkeel_shop"; do
    case $f in *\?*) f="$f&";; *) f="$f?";; esac
    is "a reseller cannot use ${f%%\?*}" "$(page seller "$reseller/json-api/${f}api.version=1" | get metadata.result)" 0
done
has "nor the commands" "$(run as plugtwo "$dir/register_appconfig" "$dir/panelkeel_test.conf")" "may only be executed by root"
whm unsetupreseller user=plugtwo >/dev/null
is "the end of a reseller" "$(cat /var/cpanel/resellers)$(code seller "$reseller/cgi/panelkeel_test/index.php")" 303

echo "== Attacks"
base=$customer/frontend/jupiter/panelkeel_test
for path in config.conf .hidden.css shadow.txt ../../../../../../../etc/passwd %2e%2e/%2e%2e/x.css sub%2findex.html nothing.php; do
    is "no way to $path" "$(code one "$base/$path")" 404
done
lacks "root's files stay closed" "$(page one "$base/closed.txt")" "root only"
is "an unregistered page of the other folder" "$(code one "$customer/3rdparty/panelkeel_test/other.cgi")" 403
is "no page of the server for customers" "$(code one "$customer/cgi/panelkeel_test/index.php")" 404
is "not without a session" "$(web -o /dev/null -w '%{http_code} %{redirect_url}' "$base/index.live.php")" "303 https://localhost:2083/login/"
is "not with another's cookie" "$(code two "$base/index.live.php")" 303
is "nor on the server's port" "$(web -b "$dir/one" -H "Cookie: $own" -o /dev/null -w '%{http_code}' "${both/2083/2087}/cgi/panelkeel_test/index.php")" 303
chown plugone $theme/slow.php
is "a file of a customer is no page" "$(code one "$base/slow.php")" 404
chown root $theme/slow.php; chmod 777 $theme/sub
is "nor one in a folder that others can change" "$(code one "$base/sub/index.html")" 404
chmod 755 $theme/sub
for _ in 1 2 3 4 5 6; do code one "$base/slow.php" > "$dir/slow.$_" & slow+=($!); done; wait "${slow[@]}"
is "a customer has a few pages at once" "$(cat "$dir"/slow.* | grep -o 200 | wc -l) $(cat "$dir"/slow.* | grep -o 503 | wc -l)" "4 2"
send() { as "$1" python3 - "$2" "$3" <<'P'
import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n"); print(s.makefile().readline().strip() or "closed")
except OSError as e:
    print("closed", e)
P
}
has "no registration at the open socket" "$(send plugone "$PANELKEEL_USER_SOCKET" '{"auth":"local_user","op":{"plugins":{"register":{"file":"x","text":"x"}}}}')" access_denied
token=$(whm api_token_create token_name=reseller acl-1=create-acct acl-2=cpanel-api acl-3=thirdparty | get data.token)
denied=$(python3 - "$PANELKEEL_SOCKET" "$token" <<'P'
import json, socket, sys
item = {"group": {"id": "x", "name": "x", "order": 1}}
page = {"path": "cgi/panelkeel_test/index.php", "query": "", "post": False, "headers": {}, "body": "", "header": "", "footer": ""}
for op in ("items", {"install": {"theme": "jupiter", "items": [item]}}, {"register": {"file": "x", "text": ""}}, {"unregister": {"name": "x"}}, {"page": page}):
    s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
    auth = {"token": {"user": "root", "token": sys.argv[2], "ip": "127.0.0.1"}}
    s.sendall(json.dumps({"auth": auth, "op": {"plugins": op}}).encode() + b"\n")
    e = json.loads(s.makefile().readline())["Err"]
    print(e if isinstance(e, str) else e.get("missing_privilege", e))
P
)
is "administrators with some rights cannot install, and tokens open no page" "$(echo $denied)" "all all all all access_denied"
lacks "forms and tokens stay out of the log" "$(cat "$dir"/*.log)" "${customer##*/}"

echo "== Removal"
has "a plugin is removed" "$(run "$dir/uninstall_plugin" "$dir/plugin.tar.gz")" "Removed the plugin from the menu"
lacks "from the menu too" "$(page one "$customer/")" "panelkeel_test"
run "$dir/unregister_appconfig" panelkeel_shop >/dev/null; run "$dir/unregister_appconfig" "$dir/panelkeel_test.conf" >/dev/null
is "applications too" "$(code root "$server/cgi/panelkeel_test/index.php") $(code one "$customer/3rdparty/panelkeel_test/run.cgi") $(ls /var/cpanel/apps)" "403 403 "
[ $failed = 0 ] && echo "all checks passed"
exit $failed
