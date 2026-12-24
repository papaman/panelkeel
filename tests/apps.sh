#!/bin/bash
# Installs a REAL WordPress, deploys a repository, runs Node.js and Python apps behind a real Apache, and attacks
# all of it from another account.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/apps.sh [target/debug]
# Needs a running Apache with proxy_http, PHP-FPM, mariadb-server, nodejs, npm, python3-venv, python3-waitress and git.
# WordPress comes from wordpress.org. WORDPRESS_FROM=http://127.0.0.1:PORT/versions.json takes it from elsewhere,
# for example an older version, which is then updated if wordpress.org can be reached.
# Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}"); cd "$(dirname "$0")/.."
[ -x "$bin/panelkeel-apps" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
for u in appone apptwo; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
# Backups must lie where only root can change every folder on the way, so not in /tmp.
store=$(mktemp -d /srv/panelkeel-apps.XXXXXX)
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
export PANELKEEL_DB_SOCKET=$dir/run/db.sock PANELKEEL_APPS_SOCKET=$dir/apps/runner.sock PANELKEEL_APPS_SITES=$dir/apps/sites
export PANELKEEL_LOG_DIR=$dir/log NO_PROXY=127.0.0.1,localhost,.example no_proxy=127.0.0.1,localhost,.example
# This machine's own certificates, where a customer can read them.
if [ -n "${PIP_CERT:-}" ]; then cp "$PIP_CERT" "$dir/ca.crt"; chmod 644 "$dir/ca.crt"; for v in PIP_CERT REQUESTS_CA_BUNDLE SSL_CERT_FILE CURL_CA_BUNDLE GIT_SSL_CAINFO NODE_EXTRA_CA_CERTS; do export $v="$dir/ca.crt"; done; fi
broker=; server=; service=; made_user=
. tests/gate.sh
json() { python3 -c 'import json,sys
v=json.load(sys.stdin)
for k in sys.argv[1:]: v=v[int(k)] if isinstance(v,list) else v[k]
print(v if isinstance(v,str) else json.dumps(v))' "$@"; }
whm() { "$bin/whmapi1" --output=json "$@" | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["reason"]); sys.exit(1-m["result"])'; }
# api ACCOUNT MODULE FUNCTION key=value...: prints the data or the error.
api() { local u=$1; shift; "$bin/uapi" --output=json --user="$u" "$@" | python3 -c 'import json,sys; a=json.load(sys.stdin)["result"]; print(json.dumps(a["data"]) if a["status"] else a["errors"][0]); sys.exit(1-a["status"])'; }
stop() { [ -z "$1" ] || { kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }; }
finish() {
    local status=$? line=$1
    # The command that failed may have sent its output elsewhere.
    exec >&2
    [ $status = 0 ] || [ "${failed:-0}" = 1 ] || echo "ended at line $line"
    [ $status = 0 ] || { echo "--- the broker's log"; tail -15 "$dir/broker.log"; echo "--- the service's log"; tail -15 "$dir/apps.log"; }
    [ $status = 0 ] || { echo "--- the web server's log"; grep -hv ":notice\]" /var/log/apache2/error.log | tail -8; tail -n 12 /var/log/apache2/domlogs/*app{one,two}.example*error* 2>/dev/null || true; } 
    for u in appone apptwo; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    stop "$broker"; stop "$service"; stop "$server"; stop_gate
    # If the panel could not remove an account: a PHP pool of a missing user would stop PHP for the whole machine.
    for u in appone apptwo; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    [ -z "$made_user" ] || userdel panelkeel-apps
    rm -rf "$dir" "$store" /var/log/apache2/domlogs/*app{one,two}.example*
}
trap 'finish $LINENO' EXIT
failed=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1: ${2:-}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [${2:0:600}], wanted [$3] in it"; fi; }
lacks() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "has [$3]"; fi; }
bad() { local n=$1 out; shift; if out=$("$@"); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups env HOME=/home/$u USER=$u "$@" 9>&-; }
# visit SITE PATH [curl options...]
visit() { local host=$1 path=$2; shift 2; curl -s --path-as-is --max-time 20 -H "Host: $host.example" "$@" "http://127.0.0.1$path"; }
code() { visit "$@" -o /dev/null -w '%{http_code}'; }
# until SECONDS WANTED COMMAND...: waits until the output has the wanted text.
until_has() { local end=$((SECONDS + $1)) want=$2 out=; shift 2; while [ $SECONDS -lt $end ]; do out=$("$@" 2>&1 || true); [[ "$out" != *"$want"* ]] || { echo "$out"; return; }; sleep 0.3; done; echo "$out"; }
# done_job ACCOUNT NAME: waits for the newest job, and checks that it went well.
job() { api "$1" PanelKeelApps list_jobs | json 0; }
ended() { local end=$((SECONDS + ${2:-90})) j=; while [ $SECONDS -lt $end ]; do j=$(job "$1"); [[ "$j" == *'"ended": null'* ]] || break; sleep 0.3; done; echo "$j"; }
good_job() { local j; j=$(ended "$2"); if [[ "$j" == *'"state": "succeeded"'* ]]; then ok "$1"; else no "$1" "$j $(tail -5 "$(json log <<<"$j")")"; fi; }

mkdir -p "$dir/data" "$dir/run" "$dir/files" "$dir/log"; chown mysql "$dir/data" "$dir/run"
cp crates/apps/files/* "$dir/files/"
mariadb-install-db --no-defaults --user=mysql --datadir="$dir/data" --auth-root-authentication-method=socket --skip-test-db >"$dir/install.log" 2>&1
mariadbd --defaults-file=deploy/mariadb-panelkeel.cnf --user=mysql --datadir="$dir/data" --skip-networking --socket="$PANELKEEL_DB_SOCKET" --pid-file="$dir/run/pid" >"$dir/db.log" 2>&1 9>&- & server=$!
getent passwd panelkeel-apps >/dev/null || { useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-apps; made_user=1; }
install -d -o panelkeel-apps "$dir/apps" "$dir/log-apps"
# As the unit starts it.
start_service() {
    local caps=-all,+setuid,+setgid,+kill
    [ -z "${WORDPRESS_FROM:-}" ] || export PANELKEEL_WORDPRESS_VERSIONS=$WORDPRESS_FROM
    PANELKEEL_APPS_FILES=$dir/files PANELKEEL_LOG_DIR=$dir/log-apps setpriv --reuid panelkeel-apps --regid panelkeel-apps \
        --groups "$(getent group www-data | cut -d: -f3)" --bounding-set $caps --inh-caps $caps --ambient-caps $caps --no-new-privs \
        "$bin/panelkeel-apps" 2>>"$dir/apps.log" 9>&- & service=$!
    for _ in $(seq 50); do [ -S "$PANELKEEL_APPS_SOCKET" ] && break; sleep 0.1; done
}
start_service
# Outside the build folder, which other users may not be able to open.
install -m 755 "$bin/panelkeel-broker" "$bin"/{panelkeel-function,uapi,pkgacct,restorepkg} "$dir/"
"$dir/panelkeel-broker" 2>"$dir/broker.log" 9>&- & broker=$!
for _ in $(seq 50); do [ -S "$PANELKEEL_SOCKET" ] && break; sleep 0.1; done
# This test has websites outside of public_html, which a new server does not allow.
whm set_tweaksetting key=publichtmlsubsonly value=0 >/dev/null
whm createacct username=appone domain=appone.example >/dev/null
whm createacct username=apptwo domain=apptwo.example >/dev/null
one=/home/appone two=/home/apptwo

echo "== WordPress"
export secret="p'a\\s \"w\$rd-91"
# The password comes on standard input, or this command itself would show it.
install_wp() {
    printf '{"domain": "%s.example", "title": "It'"'"'s <b>mine</b>", "user": "boss", "password": %s, "email": "boss@example.com"}' "$1" "$(python3 -c 'import json,os; print(json.dumps(os.environ["secret"]))')" |
        api "$1" --input=json PanelKeelWordPress install_site
}
# A look at every program's arguments while it is installed.
(while :; do ps -eo args; sleep 0.05; done > "$dir/ps" 2>/dev/null 9>&-) & look=$!
install_wp appone >/dev/null; install_wp apptwo >/dev/null
good_job "it is installed" appone; good_job "for a second account at the same time" apptwo
kill $look; wait $look 2>/dev/null || true
site=$(api appone PanelKeelWordPress list_sites | json 0); id=$(json id <<<"$site")
db=$(json database <<<"$site"); dbpass=$(grep DB_PASSWORD $one/public_html/wp-config.php | cut -d"'" -f4)
lacks "no database password in any argument" "$(cat "$dir/ps")" "$dbpass"
lacks "no administrator's password either" "$(cat "$dir/ps")" 'rd-91'
lacks "nor in a log" "$(cat "$dir"/log*/* "$dir/broker.log" "$dir/apps.log" $one/.panelkeel/logs/*)" "$dbpass"
lacks "nor the administrator's" "$(cat "$dir"/log*/* "$dir/broker.log" "$dir/apps.log" $one/.panelkeel/logs/*)" 'rd-91'
is "every file belongs to the customer" "$(find $one -not -user appone | head -3)" ""
is "the configuration is closed" "$(stat -c %a $one/public_html/wp-config.php)" 600
has "the site answers" "$(visit appone /)" "It&#039;s &lt;b&gt;mine"
has "addresses without index.php" "$(code appone /hello-world/)" 200
bad "no second one in the same place" install_wp appone
bad "nobody else can read the configuration" as apptwo cat $one/public_html/wp-config.php
has "a full folder is refused" "$(as appone mkdir $one/public_html/full; as appone touch $one/public_html/full/x; api appone PanelKeelWordPress install_site domain=appone.example folder=full title=x user=x password=long-enough-1 email=a@example.com >/dev/null; ended appone)" "has files already"
is "and leaves no database" "$(api appone Mysql list_databases | grep -o '"database"' | wc -l) $(ls $one/public_html/full)" "1 x"
as appone rm -r $one/public_html/full

sign_in() { api "$1" PanelKeelWordPress create_sign_in_address id="$2" "${@:3}"; }
url=$(sign_in appone "$id" | json url); path=${url#http://appone.example}
has "the sign-in address is on the site" "$url" "http://appone.example/panelkeel-sign-in-"
bad "another account gets none" sign_in apptwo "$id"
bad "an unknown user gets none" sign_in appone "$id" user=nobody
# Twice at the same moment: only one may get in.
visit appone "$path" -D "$dir/h1" -c "$dir/c1" -o /dev/null & a=$!; visit appone "$path" -D "$dir/h2" -c "$dir/c2" -o /dev/null & b=$!; wait $a $b
is "it works exactly once" "$(cat "$dir"/h[12] | grep -ci 'location: http://appone.example/wp-admin/')" 1
jar=$dir/c1; grep -q logged_in "$jar" || jar=$dir/c2
has "and signs the administrator in" "$(curl -s --max-time 20 --resolve appone.example:80:127.0.0.1 -b "$jar" http://appone.example/wp-admin/profile.php)" 'value="boss"'
is "nothing is left in the folder" "$(ls $one/public_html | grep -c sign-in)" 0
is "used addresses are dead" "$(code appone "$path")" 404
url=$(sign_in appone "$id" | json url); path=${url#http://appone.example}
as appone sed -i -E 's/time\(\) > [0-9]+/time() > 1/' "$one/public_html$path"
has "an old address does not sign in" "$(visit appone "$path" -i)" "410 Gone"
# A customer's plugin that lies about the address must not send anybody elsewhere.
as appone mkdir -p $one/public_html/wp-content/mu-plugins
echo '<?php add_filter("site_url", fn() => "https://evil.example");' | as appone tee $one/public_html/wp-content/mu-plugins/x.php >/dev/null
has "a site that names another host is refused" "$(sign_in appone "$id" || true)" "another address"
echo '<?php file_put_contents(getenv("HOME")."/who", posix_geteuid()." ".implode(",", posix_getgroups())." ".getenv("PANELKEEL_DB_SOCKET")); echo str_repeat("noise", 1000); trigger_error("x", E_USER_ERROR);' | as appone tee $one/public_html/wp-content/mu-plugins/x.php >/dev/null
has "a broken plugin gives a clear error" "$(api appone PanelKeelWordPress get_site id="$id" || true)" "stopped"
is "a plugin runs as the customer, without groups" "$(cat $one/who)" "$(id -u appone)  "
echo '<?php while (true) { sleep(1); }' | as appone tee $one/public_html/wp-content/mu-plugins/x.php >/dev/null
api appone PanelKeelWordPress get_site id="$id" >/dev/null 2>&1 & waiting=$!; sleep 1
is "a site that never answers does not hold up others" "$(SECONDS=0; api apptwo PanelKeelWordPress list_sites >/dev/null; [ $SECONDS -lt 3 ] && echo fast)" fast
pkill -u appone php; wait $waiting || true
as appone rm -r $one/public_html/wp-content/mu-plugins

q() { mariadb --no-defaults --default-character-set=utf8mb4 --socket="$PANELKEEL_DB_SOCKET" --user=root --batch --skip-column-names -e "$1"; }
q "INSERT INTO \`$db\`.wp_options (option_name, option_value) VALUES ('packed', 'a:2:{s:1:\"u\";s:27:\"http://appone.example/über\";s:1:\"p\";s:$((${#one}+12)):\"$one/public_html\";}'), ('json', '{\"u\":\"http:\\\\/\\\\/appone.example\\\\/x\"}'), ('other', 'http://appone.example.org/')"
q "CREATE TABLE \`$db\`.wp_bytes (b BLOB, n INT); INSERT INTO \`$db\`.wp_bytes VALUES (0x00FF27, NULL)"
# Someone else's site inside of this one must not be copied.
api appone SubDomain addsubdomain domain=sub rootdomain=appone.example dir=public_html/sub >/dev/null
as appone touch $one/public_html/sub/other
api appone PanelKeelWordPress copy_site id="$id" domain=appone.example folder=test >/dev/null
good_job "a test copy is made" appone
copy=$(api appone PanelKeelWordPress list_sites | json 1); copyid=$(json id <<<"$copy"); copydb=$(json database <<<"$copy")
has "the copy answers" "$(visit appone /test/)" "It&#039;s &lt;b&gt;mine"
lacks "and does not lead back" "$(visit appone /test/)" '"http://appone.example/hello'
has "addresses without index.php in the copy" "$(code appone /test/hello-world/)" 200
is "addresses inside serialized values" "$(q "SELECT option_value FROM \`$copydb\`.wp_options WHERE option_name = 'packed'")" "a:2:{s:1:\"u\";s:32:\"http://appone.example/test/über\";s:1:\"p\";s:$((${#one}+17)):\"$one/public_html/test\";}"
is "in JSON, and not in similar names" "$(q "SELECT option_value FROM \`$copydb\`.wp_options WHERE option_name IN ('json', 'other') ORDER BY option_name" | tr '\n' ' ')" '{"u":"http:\\/\\/appone.example\\/test\\/x"} http://appone.example.org/ '
is "bytes stay as they are" "$(q "SELECT HEX(b), n FROM \`$copydb\`.wp_bytes")" "00FF27	NULL"
is "other websites are left out" "$(ls -d $one/public_html/test/sub $one/public_html/test/test 2>/dev/null)" ""
is "the original is unchanged" "$(q "SELECT option_value FROM \`$db\`.wp_options WHERE option_name = 'home'") $(q "SELECT option_value FROM \`$db\`.wp_options WHERE option_name = 'blog_public'")" "http://appone.example 1"
is "search engines are asked to stay away from the copy" "$(api appone PanelKeelWordPress get_site id="$copyid" | json hidden_from_search)" 1
as appone touch $one/public_html/test/mine.txt
api appone PanelKeelWordPress remove_site id="$copyid" >/dev/null; good_job "the copy is removed" appone
is "with its database, but not other files" "$(ls -A $one/public_html/test) $(q 'SHOW DATABASES' | grep -c "^$copydb$")" "mine.txt 0"
is "the original still works" "$(code appone /hello-world/)" 200
# Behind a proxy that does the look-up of names, WordPress takes every address for a bad one, and does not know the proxy's certificate.
if [ -f "$dir/ca.crt" ] && ! getent hosts downloads.wordpress.org >/dev/null; then
    as appone mkdir -p $one/public_html/wp-content/mu-plugins
    as appone tee $one/public_html/wp-content/mu-plugins/proxy.php >/dev/null <<P
<?php
add_filter('http_request_args', fn(\$args, \$url) => preg_match('#^https://(api|downloads)\.wordpress\.org/#', \$url)
    ? ['reject_unsafe_urls' => false, 'sslcertificates' => '$dir/ca.crt'] + \$args : \$args, 10, 2);
P
fi
version() { api appone PanelKeelWordPress get_site id="$id" | json version; }
old=$(version)
api appone PanelKeelWordPress update_site id="$id" core=1 plugins=1 themes=1 >/dev/null
if curl -sf --max-time 20 -o /dev/null https://api.wordpress.org/core/version-check/1.7/; then
    good_job "updating everything" appone
    [ -z "${WORDPRESS_FROM:-}" ] || bad "from $old to $(version)" [ "$(version)" = "$old" ]
    is "then nothing is left to update" "$(api appone PanelKeelWordPress get_site id="$id" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["update_checked"], d["update"], [p["name"] for p in d["plugins"] + d["themes"] if p["update"]])')" "1 None []"
else
    has "without wordpress.org, an update is no success" "$(ended appone)" "wordpress.org did not answer"
    is "and nobody is told that all is up to date" "$(api appone PanelKeelWordPress get_site id="$id" | json update_checked)" 0
fi
is "and it still works" "$(code appone /hello-world/)" 200

echo "== repositories"
as appone bash -c 'cd; git config --global user.email a@example.com; git config --global user.name One; git init -q -b main src; cd src
printf -- "---\ndeployment:\n  tasks:\n    - export OUT=\$HOME/public_html/shipped\n    - /bin/mkdir -p \$OUT\n    - /bin/cp page.html \$OUT/\n" > .cpanel.yml; echo first > page.html; git add .; git commit -qm first'
as appone git clone -q --bare $one/src $one/public_html/hub.git
as appone git -C $one/public_html/hub.git update-server-info
bad "a folder of another account" api appone VersionControl create name=x type=git repository_root=$two/x
# Over HTTP, from the customer's own website.
source='{"remote_name":"origin","url":"http://127.0.0.1/hub.git"}'
as appone git config --global url.http://appone.example/.insteadOf http://127.0.0.1/
as appone git config --global http.curloptResolve appone.example:80:127.0.0.1
api appone VersionControl create name=Site type=git repository_root=$one/code source_repository="$source" >/dev/null; good_job "a repository is cloned" appone
has "it can be deployed" "$(api appone VersionControl retrieve)" '"deployable": 1'
api appone VersionControlDeployment create repository_root=$one/code >/dev/null; good_job "it is deployed" appone
is "the website has the file" "$(visit appone /shipped/page.html)" first
has "the deployment has its commit" "$(api appone VersionControlDeployment retrieve)" '"message": "first"'
# Pushing deploys, through the command that every account has.
sed -i "s|/usr/bin/uapi|$dir/uapi|" $one/code/.git/hooks/post-receive
as appone bash -c "cd ~/src; echo second > page.html; git commit -qam second; PANELKEEL_USER_SOCKET=$dir/user.sock git push ~/code main" >"$dir/push" 2>&1 || cat "$dir/push"
until_has 20 second visit appone /shipped/page.html >/dev/null
is "a push deploys" "$(visit appone /shipped/page.html)" second; [ "$(visit appone /shipped/page.html)" = second ] || cat "$dir/push"
as appone bash -c 'cd ~/code; printf "deployment:\n  tasks:\n    - echo before\n    - false\n    - touch ~/after\n" > .cpanel.yml; git commit -qam broken'
api appone VersionControlDeployment create repository_root=$one/code >/dev/null
has "a failed step ends the deployment" "$(ended appone)" '"state": "failed"'
is "and nothing after it runs" "$(ls $one/after 2>/dev/null)" ""
as appone bash -c 'cd ~/code; printf "deployment:\n  tasks:\n    - sleep 100 & sleep 100\n" > .cpanel.yml; git commit -qam slow'
deploy=$(api appone VersionControlDeployment create repository_root=$one/code | json deploy_id)
until_has 10 '"active"' api appone VersionControlDeployment retrieve >/dev/null; sleep 0.5
bad "another account cannot cancel it" api apptwo VersionControlDeployment delete deploy_id="$deploy"
api appone VersionControlDeployment delete deploy_id="$deploy" >/dev/null
has "a deployment can be canceled" "$(ended appone)" '"state": "canceled"'
is "with everything that it started" "$(ps -u appone -o stat=,args= | grep '[s]leep 100' || true)" ""
as appone git init -q $one/public_html/site; as appone ln -s $one/src/.git $one/public_html/linked
is "the history of a website is not public" "$(code appone /site/.git/config) $(code appone /site/.git/HEAD)" "403 403"

echo "== apps"
as appone mkdir -p $one/shop/public $one/shop/tmp $one/api $one/bad
as appone tee $one/shop/app.js >/dev/null <<'J'
const http = require('http'), crypto = require('crypto');
const server = http.createServer((q, r) => {
  let body = ''; q.on('data', (d) => (body += d)); q.on('end', () => r.end(JSON.stringify({ url: q.url, headers: q.headers, body, key: process.env.KEY, uid: process.getuid(), pid: process.pid })));
});
server.on('upgrade', (q, s) => {
  const key = crypto.createHash('sha1').update(q.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  s.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${key}\r\n\r\n`);
  s.on('data', (d) => s.write('echo:' + d));
});
server.listen(process.env.PORT || 3000, () => console.log('ready on', server.address().port));
J
echo static | as appone tee $one/shop/public/style.css >/dev/null
printf 'import os, sys\nimport colorsys\ndef application(e, s):\n    s("200 OK", [("Content-Type", "text/plain")])\n    return [repr((e["SCRIPT_NAME"], e["PATH_INFO"], e["REMOTE_ADDR"], e["HTTP_HOST"], sys.prefix)).encode()]\n' | as appone tee $one/api/passenger_wsgi.py >/dev/null
echo 'throw new Error("boom")' | as appone tee $one/bad/app.js >/dev/null
whm createacct username=x domain=x >/dev/null 2>&1 || true
api appone SubDomain addsubdomain domain=shop rootdomain=appone.example dir=shopsite >/dev/null
app() { api appone PassengerApps register_application "$@"; }
app name=Shop domain=shop.appone.example path=shop envvar_name=KEY envvar_value=s3cret-value >/dev/null
app name=Api domain=shop.appone.example path=api base_uri=/api/v1 >/dev/null
app name=Bad domain=shop.appone.example path=bad base_uri=/bad >/dev/null
bad "an app in another account's folder" app name=Evil domain=shop.appone.example path=$two/public_html base_uri=/e
bad "an app on another account's domain" app name=Evil domain=apptwo.example path=shop
answer=$(until_has 20 '"uid"' visit shop.appone '/a%2Fb/c%20d/%C3%A9?x=1&y=%26' -H 'X-Forwarded-For: 6.6.6.6' -H 'X-Real-IP: 6.6.6.6' -H 'Forwarded: for=6.6.6.6' -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-Host: evil' -d 'some=body')
is "the app gets the address as it was sent" "$(json url <<<"$answer")" '/a%2Fb/c%20d/%C3%A9?x=1&y=%26'
is "with body and variables" "$(json body <<<"$answer") $(json key <<<"$answer")" "some=body s3cret-value"
is "as the customer" "$(json uid <<<"$answer")" "$(id -u appone)"
is "the visitor's address comes from the server" "$(json headers x-forwarded-for <<<"$answer") $(json headers x-forwarded-proto <<<"$answer") $(json headers x-forwarded-host <<<"$answer")" "127.0.0.1 http shop.appone.example"
lacks "and nothing from the visitor" "$answer" 6.6.6.6
is "static files do not need the app" "$(visit shop.appone /style.css)" static
lacks "files outside of public are not reachable" "$(visit shop.appone /../app.js; visit shop.appone /%2e%2e/app.js; visit shop.appone /..%2fapp.js)" createServer
answer=$(until_has 15 "('/api/v1'" visit shop.appone /api/v1/x%20y -H 'X-Forwarded-For: 6.6.6.6')
is "a Python app below another address" "$answer" "('/api/v1', '/x y', '127.0.0.1', 'shop.appone.example', '/usr')"
is "similar addresses belong to the other app" "$(visit shop.appone /api/v10 | json url)" /api/v10
is "an app that ends at once" "$(code shop.appone /bad/)" 503
has "is reported" "$(until_has 10 failed api appone PanelKeelApps list_apps)" '"problem": "The app ended by itself'
has "with its log" "$(api appone PanelKeelApps get_app_log name=Bad)" boom
bad "nobody else reads that" api apptwo PanelKeelApps get_app_log name=Bad
is "an answer to a WebSocket" "$(python3 - <<'P'
import socket
s = socket.create_connection(("127.0.0.1", 80), 5); s.settimeout(5)
s.sendall(b"GET /live HTTP/1.1\r\nHost: shop.appone.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
got = s.recv(4096).decode(); s.sendall(b"hello"); print(got.split()[1], s.recv(100).decode())
P
)" "101 echo:hello"
sock=$(ls "$PANELKEEL_APPS_SITES" | head -1)
is "accounts do not reach the sockets of apps" "$(as apptwo curl -s --unix-socket "$PANELKEEL_APPS_SITES/$sock" http://x/ || echo "$?") $(as apptwo ls "$PANELKEEL_APPS_SITES" 2>/dev/null | wc -l)" "7 0"
bad "nor replace them" as appone rm "$PANELKEEL_APPS_SITES/$sock"
bad "nor talk to the service" as apptwo curl -s --unix-socket "$PANELKEEL_APPS_SOCKET" http://x/
# Whoever knows the name can reach the app through .htaccess, so nobody may learn it.
name=${sock%.sock}
is "the name is long and random" "$(grep -cE '^[a-z0-9]{26}$' <<<"$name")" 1
bad "others cannot read it in the web server's configuration" as apptwo grep -rs "$name" /etc/apache2
is "nor anywhere in /proc" "$(echo "$name" | as apptwo bash -c 'grep -asf - /proc/net/unix /proc/[0-9]*/{cmdline,environ,maps}' | wc -l)" 0
lacks "nor in a log" "$(cat "$dir"/log*/* "$dir/broker.log" "$dir/apps.log" $one/.panelkeel/logs/*)" "$name"
as apptwo mkdir $two/public_html/t; echo x | as apptwo tee $two/public_html/t/x.txt >/dev/null
attack() { as apptwo tee $two/public_html/t/.htaccess >/dev/null; lacks "$1" "$(visit apptwo /t/x.txt)" s3cret; }
# The address of a socket that everybody can see, then the folder of all sockets.
for target in $(grep -o "$PANELKEEL_APPS_SITES.*" /proc/net/unix | sort -u | head -1) "$PANELKEEL_APPS_SITES/"; do
    to="unix:$target|http://localhost/"
    printf 'RewriteEngine On\nRewriteRule ^x.txt$ "%s" [P,NE]\n' "$to" | attack "a rewrite to it"
    printf 'RewriteEngine On\nRewriteRule ^x.txt$ - [H=proxy:%s]\n' "$to" | attack "a handler"
    printf 'RewriteEngine On\nRewriteRule ^x.txt$ - [T=proxy:%s]\n' "$to" | attack "a type"
    printf 'AddType "proxy:%s" .txt\n' "$to" | attack "a type for a file name"
done
printf 'RewriteEngine On\nRewriteRule ^x.txt$ "http://panelkeel-app-%s/" [P]\n' "$(api appone PanelKeelApps list_apps | json 0 id 2>/dev/null || echo 15)" | attack "the name that the other website uses inside the web server"
# Apache's expressions could read files as the web server.
for e in '%{file:/etc/apache2/panelkeel-sites/appone.conf}' '%{HANDLER} %{REQUEST_FILENAME} %{osenv:PATH}'; do
    printf 'Header always set X-A "expr=%s"\nErrorDocument 404 "%s"\n' "$e" "$e" | as apptwo tee $two/public_html/t/.htaccess >/dev/null
    lacks "an expression of Apache does not show it" "$(visit apptwo /t/x.txt -i; visit apptwo /t/none -i)" "$name"
done
as apptwo rm -r $two/public_html/t
node=$(visit shop.appone / | json pid)
bad "another account cannot read the app's variables" as apptwo cat "/proc/$node/environ"
lacks "the service's rights are gone" "$(grep -E '^Cap(Inh|Prm|Eff|Amb)' "/proc/$node/status" | grep -v 0000000000000000 || true)" Cap
is "groups too, and no other way up" "$(awk '/^Groups/ {print NF} /^NoNewPrivs/ {print $2}' "/proc/$node/status" | tr '\n' ' ')" "1 1 "
is "it has only its own open files" "$(find "/proc/$node/fd" -lname '*runner*' -o -lname '*state*' | wc -l)" 0
sleep 1; as appone touch $one/shop/tmp/restart.txt; sleep 2
answer=$(until_has 15 '"pid"' visit shop.appone / | json pid)
[ "$answer" != "$node" ] && ok "restart.txt restarts it" || no "restart.txt restarts it"
kill -9 "$answer"; sleep 2.5
[ "$(until_has 15 '"pid"' visit shop.appone / | json pid)" != "$answer" ] && ok "a killed app comes back" || no "a killed app comes back"
echo '{"name":"x","version":"1.0.0","dependencies":{"ms":"2.1.3"}}' | as appone tee $one/shop/package.json >/dev/null
api appone PassengerApps ensure_deps app_path=shop type=npm >/dev/null; good_job "npm installs packages" appone
is "for the customer" "$(stat -c %U $one/shop/node_modules/ms/index.js)" appone
echo 'idna==3.7' | as appone tee $one/api/requirements.txt >/dev/null
api appone PassengerApps ensure_deps app_path=api type=pip >/dev/null; good_job "pip installs packages" appone
has "the app uses them after that" "$(until_has 20 "$one/api/venv" visit shop.appone /api/v1/)" "$one/api/venv"
# Many processes at once: the account's own limit stops them, not the server's.
as appone tee $one/bad/app.js >/dev/null <<<'const { spawn } = require("child_process"); let n = 0; for (let i = 0; i < 600; i++) { const c = spawn("sleep", ["20"]); c.on("error", () => {}); if (c.pid) n++; } require("fs").writeFileSync(process.env.HOME + "/count", String(n)); setTimeout(() => {}, 1e6);'
api appone PanelKeelApps restart_app name=Bad >/dev/null
until_has 20 "" test -s $one/count >/dev/null; sleep 3
[ "$(ps -u appone -o pid= | wc -l)" -lt 310 ] && ok "one account cannot take all processes ($(cat $one/count 2>/dev/null) started)" || no "one account cannot take all processes" "$(ps -u appone -o pid= | wc -l)"
is "others go on" "$(code apptwo /hello-world/)" 200
api appone PassengerApps unregister_application name=Bad >/dev/null; sleep 1

echo "== backups of WordPress"
wp() { api appone "WordPressBackup" "$1" site=appone.example "${@:2}"; }
idle() { local end=$((SECONDS + 60)); while [ $SECONDS -lt $end ] && [[ "$(api appone PanelKeelWordPress list_backup_jobs)" =~ \"(waiting|running)\" ]]; do sleep 0.3; done; api appone PanelKeelWordPress list_backup_jobs | python3 -c 'import json,sys; j=max(json.load(sys.stdin), key=lambda j: (j["created"], j["id"])); print(j["state"], j["problem"], j["warnings"])'; }
post() { q "SELECT post_title FROM \`$db\`.wp_posts WHERE ID = 1"; }
title=$(post)
wp start >/dev/null; is "one is made" "$(idle)" "succeeded  []"
saved=$(wp get_available_backups | json available 0 path)
is "of the customer alone" "$(stat -c '%a %U' "$saved")" "600 appone"
lacks "without other websites in its folder" "$(tar -tzf "$saved")" "files/sub/"
q "UPDATE \`$db\`.wp_posts SET post_title = 'broken' WHERE ID = 1; DROP TABLE \`$db\`.wp_options"
as appone sh -c 'rm -r ~/public_html/wp-includes; echo "<?php broken" > ~/public_html/index.php'
lacks "the site is broken" "$(visit appone /)" "It&#039;s &lt;b&gt;mine"
api appone WordPressRestore start site=appone.example backup_path="$saved" >/dev/null; is "it is restored" "$(idle)" "succeeded  []"
has "the site works again" "$(visit appone /)" "It&#039;s &lt;b&gt;mine"
is "with its posts" "$(post)" "$title"
is "and the other website in its folder stays" "$(ls $one/public_html/sub)" other
bad "another account cannot restore it" api apptwo WordPressRestore start site=apptwo.example backup_path="$saved"
as appone rm -r $one/wordpress-backups

echo "== restarts, suspension, removal"
kill -9 $service; wait $service 2>/dev/null || true; pkill -9 -u appone || true; start_service
has "apps come back after a restart of the service" "$(until_has 25 '"uid"' visit shop.appone /)" '"uid"'
whm suspendacct user=appone reason=test >/dev/null; sleep 1.5
is "a suspended account runs nothing" "$(ps -u appone -o stat=,args= | grep -v '^Z' || true)" ""
is "its app is closed" "$(code shop.appone /)" 503
bad "nothing new starts" api appone VersionControlDeployment create repository_root=$one/code
sleep 6
is "and nothing comes back" "$(ps -u appone -o stat=,args= | grep -v '^Z' || true)" ""
whm unsuspendacct user=appone >/dev/null
has "after that it runs again" "$(until_has 25 '"uid"' visit shop.appone /)" '"uid"'

echo "== backup and restore"
records() { api appone PanelKeelWordPress list_sites | python3 -c 'import json,sys; print(sorted((s["path"], s["version"], s["database"] or "") for s in json.load(sys.stdin)))'; api appone PassengerApps list_applications; api appone VersionControl retrieve fields=name,repository_root,source_repository; }
sockets() { ls "$PANELKEEL_APPS_SITES" | sort; }
before=$(records); names=$(sockets)
"$dir/pkgacct" appone "$store" >"$dir/pack.log" 2>&1 || no "an archive" "$(tail -3 "$dir/pack.log")"
whm removeacct username=appone >/dev/null
others=$(sockets)
"$dir/restorepkg" "$store/cpmove-appone.tar.gz" >"$dir/restore.log" 2>&1 || true
is "nothing failed in the restore" "$(grep -E 'failed|dangerous' "$dir/restore.log" || true)" ""
is "sites, repositories and apps are known as before" "$(records)" "$before"
is "WordPress works with its database" "$(until_has 10 200 code appone /hello-world/)" 200
has "the app runs, with its packages" "$(until_has 25 '"uid"' visit shop.appone /)" '"uid"'
has "the Python app too" "$(until_has 25 "$one/api/venv" visit shop.appone /api/v1/)" "$one/api/venv"
is "none has the old address inside the server" "$(comm -12 <(echo "$names") <(sockets))" "$others"
whm removeacct username=appone >/dev/null
is "a removed account leaves no process" "$(ps -u "$(stat -c %u $one 2>/dev/null || echo 4294967294)" -o pid= 2>/dev/null | wc -l) $(ls $one 2>/dev/null)" "0 "
is "no socket and no configuration" "$(ls "$PANELKEEL_APPS_SITES") $(ls /etc/apache2/panelkeel-sites/appone.conf 2>/dev/null)" " "
is "no database" "$(q 'SHOW DATABASES' | grep -c appone || true)" 0
is "the other account still works" "$(code apptwo /hello-world/)" 200
is "the web server's configuration is good" "$(apache2ctl configtest 2>&1 | grep -c 'Syntax OK')" 1
lacks "secrets of apps are in no log" "$(cat "$dir"/log*/* "$dir/broker.log" "$dir/apps.log")" s3cret
[ $failed = 0 ] && echo "all checks passed" || exit 1
