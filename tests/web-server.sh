#!/bin/bash
# Changes the settings of a REAL web server for all websites, with changes that it must not survive,
# on a real systemd, and attacks them from an account. Works in a copy of this machine (tests/with-systemd.sh).
#   PANELKEEL_E2E=1 tests/web-server.sh [target/debug]
# Build first: cargo build --workspace. The packages of deploy/setup/10-web.sh and logrotate must be installed.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
cd "$(dirname "$0")/.."
bin=$(realpath "${1:-target/debug}")
[ -x "$bin/panelkeel-broker" ] || { echo "build first: cargo build --workspace" >&2; exit 1; }
command -v logrotate >/dev/null || { echo "install logrotate" >&2; exit 1; }
if [ "${2:-}" != inside ]; then
    # Only one test at a time may change this machine.
    exec 9>/run/lock/panelkeel-system-tests; flock 9
    status=0; tests/with-systemd.sh "$PWD/tests/web-server.sh" "$bin" inside 9>&- || status=$?
    exit $status
fi

failed=0
ok() { echo "ok   $1${PANELKEEL_TEST_TIME:+ ($SECONDS)}"; }
no() { local why=${2:-}; echo "FAIL $1: ${why:0:900}"; failed=1; }
is() { if [[ "$2" == "$3" ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3]"; fi; }
has() { if [[ "$2" == *"$3"* ]]; then ok "$1"; else no "$1" "got [$2], wanted [$3] in it"; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then ok "$1"; else no "$1" "found [$3] in [$2]"; fi; }
good() { local n=$1 out; shift; if out=$("$@" 2>&1); then ok "$n"; else no "$n" "$out"; fi; }
bad() { local n=$1 out; shift; if out=$("$@" 2>&1); then no "$n" "was accepted: $out"; else ok "$n"; fi; }
whm() { "$bin/whmapi1" --output=json "$@" 2>/dev/null | python3 -I -c 'import json,sys; a=json.load(sys.stdin); m=a["metadata"]; print(json.dumps(a["data"]) if m["result"] and a.get("data") else m["reason"]); sys.exit(1-m["result"])'; }
until_() { local end=$((SECONDS + $1)); shift; until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 0.2; done; }
get() { curl -s --noproxy '*' --max-time 10 -H "Host: alice.example" "${@:2}" "http://127.0.0.1$1"; }
as() { setpriv --reuid alice --regid alice --clear-groups "$@"; }
main() { systemctl show -p MainPID --value apache2; }
settings() { cat /etc/apache2/conf-enabled/zy-panelkeel-settings.conf 2>/dev/null || true; }
text() { whm panelkeel_set_web_server_text place="$1" text="$2"; }

sh -eu deploy/setup/10-web.sh >/tmp/setup.log 2>&1 || { cat /tmp/setup.log; exit 1; }
sh -eu deploy/setup/30-ssl.sh >/tmp/setup.log 2>&1 || { cat /tmp/setup.log; exit 1; }
useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-web
install -d /usr/libexec/panelkeel /etc/panelkeel
install -m 0755 "$bin"/panelkeel-{broker,gate,function} /usr/libexec/panelkeel/
printf 'PANELKEEL_WEB_UID=%s\nPANELKEEL_SHARED_IP=198.51.100.10\n' "$(id -u panelkeel-web)" > /etc/panelkeel/panelkeel.env
install -m 0644 deploy/panelkeel-{broker,gate}.service deploy/panelkeel-gate.socket /etc/systemd/system/
systemctl daemon-reload; systemctl start panelkeel-gate.socket panelkeel-broker
until_ 10 test -S /run/panelkeel/broker.sock
good "an account" whm createacct username=alice domain=alice.example password=correct-horse-9
as rm -f /home/alice/public_html/index.html
echo html | as tee /home/alice/public_html/index.html >/dev/null; echo home | as tee /home/alice/public_html/home.htm >/dev/null
is "its page" "$(get /)" html

# --- Typed settings.
has "the web server tells its name before" "$(get / -I)" "Server: Apache/2"
good "less about itself, and no connections that stay open" whm panelkeel_set_web_server ServerTokens=ProductOnly KeepAlive=Off
is "visitors see it" "$(get / -I | tr -d '\r' | grep -i '^server\|^connection' | sort | tr '\n' ' ')" "Connection: close Server: Apache "
good "only the newest encryption" whm panelkeel_set_web_server SSLProtocol=TLSv1.3
hello() { openssl s_client -connect 127.0.0.1:443 -servername alice.example "$1" </dev/null 2>/dev/null | grep -c 'BEGIN CERTIFICATE' || true; }
is "the older one is closed" "$(hello -tls1_2) $(hello -tls1_3)" "0 1"
good "back again" whm panelkeel_set_web_server SSLProtocol= SSLUseStapling=On SSLCipherSuite=ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384
has "with other ciphers" "$(openssl s_client -connect 127.0.0.1:443 -tls1_2 </dev/null 2>/dev/null | grep 'Cipher  *:\|Cipher is')" "AES256-GCM-SHA384"
before=$(settings) pid=$(main)
bad "a cipher that does not exist is refused" whm panelkeel_set_web_server SSLCipherSuite=NO-SUCH-CIPHER
is "and nothing changed" "$(settings)" "$before"
is "without a new start so far" "$(main)" "$pid"
good "more visitors at the same time" whm panelkeel_set_web_server MaxRequestWorkers=1000 KeepAlive=On
bad "needs one" test "$(main)" = "$pid"
is "the page is there" "$(get /)" html
hasnt "the web server does not complain about the numbers" "$(tail -n 20 /var/log/apache2/error.log)" "exceeds ServerLimit"

# --- Index pages and logs.
good "another order of index pages" whm panelkeel_set_index_names name-1=home.htm name-2=index.html
is "counts for the account's website" "$(get /)" home
good "a new account" whm createacct username=bob domain=bob.example password=correct-horse-9
has "has it too" "$(cat /etc/apache2/panelkeel-sites/bob.conf)" "DirectoryIndex home.htm index.html"
good "the usual order" whm panelkeel_set_index_names name-1=index.php name-2=index.html name-3=index.htm
is "is back" "$(get /)" html
good "logs every day" whm panelkeel_set_log_rotation every=day keep=2 megabytes=100
for i in 1 2 3 4; do get / >/dev/null; sleep 1; logrotate -f /etc/logrotate.d/panelkeel-websites; done
is "only as many old ones stay" "$(ls /var/log/apache2/domlogs/old | grep -c '^alice.example\.[0-9]')" 2
# Apache opens it when it takes over the new settings, which happens a moment later.
good "the log goes on" timeout 9 sh -c 'until test -e /var/log/apache2/domlogs/alice.example; do sleep 0.2; done'

# --- Texts of the administrator.
good "a text of the administrator" text post_virtualhost 'Header always set X-Own yes'
has "counts" "$(get / -I)" "X-Own: yes"
is "only root can read it" "$(stat -c '%a %U' /etc/apache2/conf-enabled/zz-panelkeel-text.conf)" "600 root"
has "a mistake is explained" "$(text post_virtualhost 'NoSuchDirective secret-word' 2>&1 || true)" "NoSuchDirective"
has "and the old text stays" "$(get / -I)" "X-Own: yes"
hasnt "the text is in no log" "$(cat /var/log/panelkeel/* ; journalctl --no-pager)" "secret-word"
bad "an open section" text pre_virtualhost '<Directory /tmp>'
# The test of the settings does not notice this one, and the web server would end.
python3 -I -c 'import socket,time; s=socket.socket(); s.bind(("0.0.0.0", 8765)); s.listen(); time.sleep(600)' & busy=$!; sleep 0.3
has "a port that is in use" "$(text pre_main 'Listen 8765' 2>&1 || true)" "nothing was changed"
kill $busy
is "the web server goes on" "$(systemctl is-active apache2) $(get /)" "active html"
good "take the text away" text post_virtualhost ''
hasnt "it is gone" "$(get / -I)" "X-Own"

# --- Files that somebody changed come back with the next start of the panel.
want=$(settings); echo '# other' > /etc/apache2/conf-enabled/zy-panelkeel-settings.conf
systemctl restart panelkeel-broker; until_ 10 whm version; until_ 10 grep -q MaxRequestWorkers /etc/apache2/conf-enabled/zy-panelkeel-settings.conf || true
is "the settings survive a restart" "$(settings)" "$want"

# --- Attacks from the account.
install -m 0755 "$bin/whmapi1" "$bin/uapi" /usr/local/bin/
has "an account cannot change them" "$(as whmapi1 --output=json panelkeel_set_web_server KeepAlive=Off 2>/dev/null)" '"result":0'
has "nor read the texts" "$(as whmapi1 --output=json panelkeel_web_server_texts 2>/dev/null)" '"result":0'
is "nor write the files" "$(as find /etc/apache2 /etc/logrotate.d -writable ! -type l 2>/dev/null || true)" ""
printf 'DirectoryIndex /etc/passwd\n' | as tee /home/alice/public_html/.htaccess >/dev/null
hasnt "nor open other files as an index" "$(get /)" "root:x"
as rm /home/alice/public_html/.htaccess

sh -eu deploy/remove/10-web.sh >/tmp/remove.log 2>&1 || no "removal" "$(cat /tmp/remove.log)"
is "removal leaves nothing" "$(ls /etc/apache2/conf-enabled | grep panelkeel || true)" ""
[ $failed = 0 ] && echo "all checks passed" || { echo "some checks failed"; exit 1; }
