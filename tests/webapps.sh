#!/bin/bash
# Takes web applications from an archive and from Git, builds them, runs them behind a real Apache, breaks them,
# and attacks them from another account.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/webapps.sh [target/debug]
# Needs a running Apache with proxy_http, PHP-FPM, mariadb-server, git, zip and Node.js: sh deploy/node.sh add lts
# Build first: cargo build --workspace
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}"); cd "$(dirname "$0")/.."
[ -x "$bin/panelkeel-apps" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
for u in webone webtwo; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d); chmod 755 "$dir"
# Backups must lie where only root can change every folder on the way, so not in /tmp.
store=$(mktemp -d /srv/panelkeel-webapps.XXXXXX)
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
export PANELKEEL_DB_SOCKET=$dir/run/db.sock PANELKEEL_APPS_SOCKET=$dir/apps/runner.sock PANELKEEL_APPS_SITES=$dir/apps/sites PANELKEEL_WEBAPP_SECONDS=2
export PANELKEEL_LOG_DIR=$dir/log NO_PROXY=127.0.0.1,localhost,.example no_proxy=127.0.0.1,localhost,.example
# This machine's own certificates, where a customer can read them.
if [ -n "${PIP_CERT:-}" ]; then cp "$PIP_CERT" "$dir/ca.crt"; chmod 644 "$dir/ca.crt"; for v in PIP_CERT REQUESTS_CA_BUNDLE SSL_CERT_FILE CURL_CA_BUNDLE GIT_SSL_CAINFO NODE_EXTRA_CA_CERTS; do export $v="$dir/ca.crt"; done; fi
broker=; server=; service=; made_user=; look=; hosts=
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
    [ $status = 0 ] || { echo "--- the web server's log"; grep -hv ":notice\]" /var/log/apache2/error.log | tail -8; tail -n 12 /var/log/apache2/domlogs/*web{one,two}.example*error* 2>/dev/null || true; } 
    for u in webone webtwo; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    [ -z "$hosts" ] || { cat "$hosts" > /etc/hosts; rm "$hosts"; }
    stop "$look"; stop "$broker"; stop "$service"; stop "$server"; stop_gate
    # If the panel could not remove an account: a PHP pool of a missing user would stop PHP for the whole machine.
    for u in webone webtwo; do
        rm -rf /etc/php/*/fpm/pool.d/panelkeel-$u.conf /etc/apache2/panelkeel-sites/$u.conf /var/lib/panelkeel/ssl/accounts/$u
        ! getent passwd $u >/dev/null || userdel -r $u 2>/dev/null || true
    done
    [ -z "$made_user" ] || userdel panelkeel-apps
    rm -rf "$dir" "$store" /var/log/apache2/domlogs/*web{one,two}.example*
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
whm createacct username=webone domain=webone.example >/dev/null
whm createacct username=webtwo domain=webtwo.example >/dev/null
one=/home/webone two=/home/webtwo

web() { local u=$1 f=$2; shift 2; api "$u" WebApp "$f" "$@"; }
state() { web "$1" list | python3 -c 'import json,sys; a=[a for a in json.load(sys.stdin) if a["name"]==sys.argv[1]][0]; l=a["last_deploy"] or {}; print(a["status"], l.get("error_reason") or "", l.get("error_detail") or "")' "$2"; }
# deployed ACCOUNT NAME [redeploy]: waits for the end, and prints how it went.
deployed() {
    local out= end=$((SECONDS + 90))
    web "$1" "${3:-deploy}" name="$2" >/dev/null
    while [ $SECONDS -lt $end ]; do out=$(state "$1" "$2"); [[ "$out" == deploying* ]] || break; sleep 0.3; done; echo "$out"
}
healthy() { web "$1" list | python3 -c 'import json,sys; h=[a for a in json.load(sys.stdin) if a["name"]==sys.argv[1]][0]["health"] or {}; print(h.get("state"), h.get("cause"))' "$2"; }
for v in $(whm WebApp/get_runtime_versions >/dev/null; "$bin/whmapi1" --output=json WebApp/get_runtime_versions | json data nodejs tags | python3 -c 'import json,sys; print(*json.load(sys.stdin))'); do newest=$v; done
[ -n "${newest:-}" ] || { echo "no Node.js: sh deploy/node.sh add lts" >&2; exit 1; }

# The checks ask the websites by their names.
hosts=$(mktemp); cp /etc/hosts "$hosts"; echo "127.0.0.1 shop.webone.example site.webone.example two.webtwo.example" >> /etc/hosts
# A look at every program's arguments the whole time, but not at those of this script itself.
(while :; do ps -eo args | grep -v -e uapi -e 'grep -' -e curl; sleep 0.1; done > "$dir/ps" 2>/dev/null 9>&-) & look=$!

echo "== from an archive"
as webone mkdir -p $one/work/shop
as webone tee $one/work/shop/server.js >/dev/null <<'J'
const http = require('http'), ms = require('ms'), fs = require('fs');
const db = Object.keys(process.env).filter((k) => k.startsWith('DB_')).sort();
http.createServer((q, r) => {
  if (q.url === '/die') process.exit(7);
  if (q.url === '/hang') while (true);
  if (q.url === '/ill') fs.writeFileSync('ill', '');
  if (fs.existsSync('ill')) r.statusCode = 500;
  let body = ''; q.on('data', (d) => (body += d)); q.on('end', () => r.end(JSON.stringify({ url: q.url, body, day: ms('1d'), key: process.env.KEY, mode: process.env.NODE_ENV, port: process.env.PORT, node: process.version, uid: process.getuid(), pid: process.pid, built: fs.readFileSync('built', 'utf8'), headers: q.headers, db })));
}).listen(process.env.PORT, () => console.log('ready on', process.env.PORT));
J
echo '{"name":"shop","scripts":{"build":"node -p process.version > built","start":"node server.js"},"dependencies":{"ms":"2.1.3"}}' | as webone tee $one/work/shop/package.json >/dev/null
(cd $one/work && as webone zip -qr ../shop.zip shop)
out=$(web webone stage name=shop source=shop.zip source_type=zip)
is "the archive is understood" "$(json category <<<"$out") $(json appdir <<<"$out" 2>/dev/null || true)$(json defaults startup_command <<<"$out") $(json defaults build_command <<<"$out")" "server npm run start npm run build"
is "nothing runs yet" "$(json status <<<"$out") $(code shop.webone /)" "created 404"
web webone configure name=shop env='{"KEY":"s3cret-value"}' >/dev/null
is "it is built and runs" "$(deployed webone shop)" "running  "
answer=$(visit shop.webone '/a%2Fb?x=1' -H 'X-Forwarded-For: 6.6.6.6' -d some=body)
is "it gets address, body and variables" "$(json url <<<"$answer") $(json body <<<"$answer") $(json key <<<"$answer") $(json mode <<<"$answer")" "/a%2Fb?x=1 some=body s3cret-value production"
is "as the customer, with its package" "$(json uid <<<"$answer") $(json day <<<"$answer")" "$(id -u webone) 86400000"
is "built with the version that runs it" "$(json built <<<"$answer")" "$(json node <<<"$answer")"
lacks "a visitor cannot lie about the address" "$answer" 6.6.6.6
has "with a log" "$(web webone fetch_logs name=shop log_type=app)" "ready on 3000"
has "and one of the build" "$(web webone fetch_logs name=shop log_type=build)" "Installing the packages"
is "the administrator sees it" "$("$bin/whmapi1" --output=json WebApp/list user=webone | json data accounts 0 apps 0 name)" shop

echo "== variables, mode and versions"
printf 'KEY=other\nTWO="a b"\n' > "$dir/env"
web webone configure name=shop env_text="$(cat "$dir/env")" >/dev/null
is "new variables count at once" "$(until_has 20 '"other"' visit shop.webone / | json key)" other
is "the file is closed" "$(stat -c '%a %U' $one/.webapps/shop/source/shop/.env)" "600 webone"
web webone set_mode name=shop mode=development >/dev/null
is "the other mode" "$(until_has 20 development visit shop.webone / | json mode)" development
oldest=$("$bin/whmapi1" --output=json WebApp/get_runtime_versions | json data nodejs tags | python3 -c 'import json,sys; print(list(json.load(sys.stdin))[0])')
for v in "$oldest" "$newest"; do
    web webone configure name=shop runtime_tag="$v" >/dev/null
    is "Node.js $v" "$(deployed webone shop) $(visit shop.webone / | json node | cut -d. -f1)" "running   v$v"
done
bad "a version that is not there" web webone configure name=shop runtime_tag=11
for m in yarn pnpm; do
    web webone configure name=shop package_manager=$m >/dev/null
    is "with $m" "$(deployed webone shop) $(visit shop.webone / | json day)" "running   86400000"
done
web webone configure name=shop package_manager=npm >/dev/null
as webone sed -i 's/"2.1.3"/"0.0.99"/' $one/.webapps/shop/source/shop/package.json
has "packages that are not there" "$(deployed webone shop)" "errored nonzero_exit npm could not install"
web webone restart name=shop >/dev/null
is "the application still starts with the old ones" "$(visit shop.webone / | json day)" 86400000
as webone sed -i 's/"0.0.99"/"2.1.3"/' $one/.webapps/shop/source/shop/package.json

echo "== a database"
web webone configure name=shop db=create db_engine=mysql >/dev/null
has "its access is in the variables" "$(until_has 20 DB_PASSWORD visit shop.webone /)" DB_PASSWORD
out=$(web webone list); db=$(json 0 db name <<<"$out")
lacks "but not in an answer" "$out" '"DB_PASSWORD":'
pid=$(visit shop.webone / | json pid)
password=$(tr '\0' '\n' <"/proc/$pid/environ" | sed -n 's/^DB_PASSWORD=//p'); user=$(tr '\0' '\n' <"/proc/$pid/environ" | sed -n 's/^DB_USER\(NAME\)\?=//p' | head -1)
is "it opens the database" "$(MYSQL_PWD=$password mariadb --no-defaults --socket="$PANELKEEL_DB_SOCKET" --user="$user" "$db" -BNe 'SELECT 1')" 1

echo "== from Git"
as webone bash -c 'cd; git config --global user.email a@example.com; git config --global user.name One; git init -q -b main site; cd site
mkdir -p web; cat > web/build.js <<J
const fs = require("fs"); fs.mkdirSync("dist", { recursive: true }); fs.writeFileSync("dist/index.html", fs.readFileSync("page.html")); fs.writeFileSync("dist/secret.txt", process.env.TOKEN || "none");
J
echo "{\"scripts\":{\"build\":\"node build.js\"}}" > web/package.json; echo first > web/page.html; git add .; git commit -qm first'
as webone git clone -q --bare $one/site $one/public_html/hub.git
# Git itself leads the address to the folder. A plain web server does not know how to give only the last commit.
as webone git config --global "url.file://$one/public_html/.insteadOf" https://git.example/
publish() { as webone bash -c 'cd ~/site; git commit -qam "$1"; git push -q ~/public_html/hub.git main' - "$1"; }
out=$(web webone stage name=site source=https://git.example/hub.git source_type=git appdir=web) || { no "a repository is taken" "$out"; exit 1; }
is "a repository is taken" "$(json category <<<"$out") $(json source branch <<<"$out")" "static main"
has "variables are refused where Git would publish them" "$(web webone configure name=site env_text=TOKEN=x || true)" "gitignore"
is "its files are published" "$(deployed webone site) $(visit site.webone /)" "running   first"
echo second | as webone tee $one/site/web/page.html >/dev/null; publish second
is "a deploy without fetching keeps the commit" "$(deployed webone site) $(visit site.webone /)" "running   first"
is "with fetching it takes the new one" "$(deployed webone site redeploy) $(visit site.webone /)" "running   second"
echo 'process.exit(3)' | as webone tee $one/site/web/build.js >/dev/null; publish broken
has "a broken build says why" "$(deployed webone site redeploy)" "errored nonzero_exit The build command ended with code 3"
is "and the website stays" "$(visit site.webone /)" second
for path in /../source/web/package.json /.git/config /%2e%2e/source/web/page.html; do lacks "the source is not public at $path" "$(code site.webone "$path")" 200; done

echo "== health"
sleep 3
is "a good one" "$(until_has 15 healthy healthy webone shop)" "healthy healthy"
visit shop.webone /die >/dev/null || true
[ "$(until_has 20 '"pid"' visit shop.webone / | json pid)" != "$pid" ] && ok "one that ends is started again" || no "one that ends is started again"
visit shop.webone /ill >/dev/null
has "one that answers with errors is noticed" "$(until_has 20 app_error healthy webone shop)" app_error
has "and is on the administrator's list" "$("$bin/whmapi1" --output=json WebApp/flapping_apps | json data apps)" '"shop"'
is "the owner can look" "$(web webone diagnose name=shop | json evidence three_way)" app
as webone rm $one/.webapps/shop/source/shop/ill
has "and it is good again" "$(until_has 20 'healthy healthy' healthy webone shop)" "healthy healthy"
whm WebApp/set_health_settings auto_recovery=1 cooldown=60 >/dev/null
visit shop.webone /hang --max-time 1 >/dev/null || true
[ "$(until_has 60 '"pid"' visit shop.webone / --max-time 2 | json pid)" -gt 0 ] && ok "one that hangs is started again" || no "one that hangs is started again" "$(healthy webone shop)"
is "stopping" "$(web webone stop name=shop | json status) $(code shop.webone /)" "stopped 503"
sleep 5; is "it stays stopped" "$(code shop.webone /) $(healthy webone shop)" "503 stopped stopped_by_user"
is "starting" "$(web webone start name=shop | json status) $(code shop.webone /)" "running 200"

echo "== attacks from another account"
bad "nobody else can stop it" web webtwo stop name=shop
bad "nor read its log" web webtwo fetch_logs name=shop log_type=app
bad "a domain of another account" web webtwo stage name=x source=x.zip source_type=zip parent=webone.example
as webtwo cp /etc/hostname $two/x.html; (cd $two && as webtwo zip -q x.zip x.html)
for source in ../webone/shop.zip /home/webone/shop.zip /etc/passwd; do bad "a source outside of the home directory: $source" web webtwo stage name=x source=$source source_type=zip; done
for url in "ext::sh -c id" "file:///home/webone/site" "/home/webone/site" "--upload-pack=id" "https://me:s3cret@git.example/x.git" $'https://x\n/'; do bad "an address such as ${url@Q}" web webtwo stage name=x source="$url" source_type=git; done
bad "a branch that is an option" web webtwo stage name=x source=https://git.example/x.git source_type=git branch=--upload-pack=id
for n in ../x .. a/b 'a b' '$(id)' 'x;id' ''; do bad "a name such as “$n”" web webtwo stage name="$n" source=x.zip source_type=zip; done
echo '{"scripts":{"start":"node a.js"}}' | as webtwo tee $two/package.json >/dev/null
echo 'require("http").createServer((q, r) => r.end("two " + process.env.PORT)).listen(process.env.PORT)' | as webtwo tee $two/a.js >/dev/null
(cd $two && as webtwo zip -q two.zip package.json a.js)
web webtwo stage name=two source=two.zip source_type=zip >/dev/null
bad "a folder outside of the source" web webtwo configure name=two appdir=../../../../webone
bad "an output outside of the source" web webtwo configure name=two output_dir=../../..
bad "somebody else's domain" web webtwo configure name=two domain=shop.webone.example use_existing_domain=1
bad "somebody else's database" web webtwo configure name=two db=link db_name="$db"
is "two applications with the same port" "$(deployed webtwo two) $(visit two.webtwo /) $(code shop.webone /)" "running   two 3000 200"
# The socket that the application opens itself lies in the home directory. The web server must not follow it.
front=$(ls "$PANELKEEL_APPS_SITES")
mine=$(find $two/.webapps $two/.panelkeel -type s | head -1); theirs=$(find $one/.webapps $one/.panelkeel -type s | head -1)
[ -n "$mine" ] && [ -n "$theirs" ] || no "the sockets are found" "$mine $theirs"
as webtwo rm -f "$mine"; as webtwo ln -s "$theirs" "$mine"
is "a link to somebody else's socket leads nowhere" "$(code two.webtwo /)" 503
as webtwo rm -f "$mine"; as webtwo ln -s "$PANELKEEL_DB_SOCKET" "$mine"
is "one to a service only as the customer" "$(ps -o user= -p "$(pgrep -u webtwo -f panelkeel-apps | head -1)")" webtwo
as webtwo rm -f "$mine"
bad "others cannot open the application's socket" as webtwo curl -s --max-time 3 --unix-socket "$theirs" http://x/
for s in $front; do bad "nor the one of the web server" as webtwo curl -s --max-time 3 --unix-socket "$PANELKEEL_APPS_SITES/$s" http://x/; done
bad "nor its variables" as webtwo cat $one/.webapps/shop/source/shop/.env
bad "nor its source" as webtwo ls $one/.webapps/shop/source
pid=$(visit shop.webone / | json pid)
bad "nor the program's variables" as webtwo cat "/proc/$pid/environ"
lacks "the service's rights are gone" "$(grep -E '^Cap(Inh|Prm|Eff|Amb)' "/proc/$pid/status" | grep -v 0000000000000000 || true)" Cap
# What a customer puts in place of the panel's files.
as webtwo bash -c 'cd ~/.webapps/two; rm -rf source/.env; ln -s /etc/shadow source/.env'
lacks "a link instead of the variables shows nothing" "$(web webtwo list; web webtwo configure name=two env_text=A=1 || true)" 'root:'
is "and does not change what it leads to" "$(stat -c '%U %a' /etc/shadow; grep -c '^A=1' /etc/shadow || true)" "root 640
0"
as webtwo bash -c 'cd ~/.webapps/two/source; rm -f .env package.json; mkdir -p out; ln -s /home/webone/.webapps/shop/source/shop/.env out/a; echo fine > out/index.html'
web webtwo configure name=two output_dir=out >/dev/null
is "a link to somebody else's file is not published" "$(deployed webtwo two) $(code two.webtwo /a)" "running   404"
is "files instead of a program" "$(visit two.webtwo /)" fine
as webtwo ln -s $one/.webapps/shop/source/shop/.env $two/.webapps/two/site/a; as webtwo ln -s /etc/shadow $two/.webapps/two/site/b; as webtwo ln -s /etc/passwd $two/.webapps/two/site/c
is "the web server follows no link to files of others" "$(for f in a b c; do code two.webtwo /$f; done)" 403403403
mv $two/.webapps $two/.webapps.old; as webtwo ln -s $one/.webapps $two/.webapps
web webtwo deploy name=two >/dev/null 2>&1 || true; sleep 3; web webtwo delete name=two verify=1 >/dev/null 2>&1 || true
is "a link instead of the folder harms nobody" "$(code shop.webone /) $(ls $one/.webapps | tr '\n' ' ')" "200 shop site "
rm $two/.webapps; mv $two/.webapps.old $two/.webapps
lacks "no secret in the logs" "$(cat "$dir"/log*/* "$dir/broker.log" "$dir/apps.log" $one/.panelkeel/logs/*)" s3cret
lacks "nor the database's password" "$(cat "$dir"/log*/* "$dir/broker.log" "$dir/apps.log" $one/.panelkeel/logs/*)" "$password"
is "nor in an argument" "$(grep -cF -e "$password" -e s3cret -e KEY=other "$dir/ps" || true)" 0

echo "== restarts, suspension, backup, removal"
kill -9 $service; wait $service 2>/dev/null || true; pkill -9 -u webone || true; start_service
has "applications come back after a restart of the service" "$(until_has 30 '"uid"' visit shop.webone /)" '"uid"'
whm suspendacct user=webone reason=test >/dev/null; sleep 2
is "a suspended account runs nothing" "$(ps -u webone -o stat=,args= | grep -v '^Z' || true)" ""
whm unsuspendacct user=webone >/dev/null
has "after that it runs again" "$(until_has 30 '"uid"' visit shop.webone /)" '"uid"'
"$dir/pkgacct" webone "$store" >"$dir/pack.log" 2>&1 || no "an archive" "$(tail -3 "$dir/pack.log")"
whm removeacct username=webone >/dev/null
is "a removed account leaves no socket" "$(ls "$PANELKEEL_APPS_SITES")" ""
"$dir/restorepkg" "$store/cpmove-webone.tar.gz" >"$dir/restore.log" 2>&1 || true
is "nothing failed in the restore" "$(grep -E 'failed|dangerous' "$dir/restore.log" || true)" ""
has "the application runs, with its database" "$(until_has 30 DB_PASSWORD visit shop.webone /)" DB_PASSWORD
is "the other shows its files" "$(visit site.webone /)" second
bad "the database is not forgotten" web webone delete name=shop verify=1
web webone delete name=shop verify=1 delete_database=1 >/dev/null
is "deleting takes program and database, and keeps the files" "$(ls -A $one/.webapps | tr '\n' ' ')$(mariadb --no-defaults --socket="$PANELKEEL_DB_SOCKET" -BNe 'SHOW DATABASES' | grep -c "^$db$" || true)" "shop.bak site 0"
is "the web server's configuration is good" "$(apache2ctl configtest 2>&1 | grep -c 'Syntax OK')" 1
[ $failed = 0 ] && echo "all checks passed" || exit 1
