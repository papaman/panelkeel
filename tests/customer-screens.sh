#!/bin/bash
# Uses the customers' screens for tools that need programs of their own, in a real browser and with REAL accounts: the terminal and others.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/customer-screens.sh [target/debug]
# Needs Chrome, Node, bubblewrap, vim, pure-ftpd, git, cpanminus, make, php-pear and curl. PUPPETEER and SHOTS are as in screens.sh. PART=terminal runs only that part.
set -euo pipefail
export PUPPETEER=${PUPPETEER:-/tmp/panelkeel-test-tools}
[ -d "$PUPPETEER/node_modules/axe-core" ] || (mkdir -p "$PUPPETEER"; cd "$PUPPETEER"; npm init -y >/dev/null; npm install --silent puppeteer-core axe-core)
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
here=$(realpath "$(dirname "$0")") bin=$(realpath "${1:-target/debug}") users="csone cstwo"
[ ! -e /usr/libexec/panelkeel/jailshell ] || { echo "/usr/libexec/panelkeel/jailshell already exists" >&2; exit 1; }
[ ! -e /run/panelkeel-watch.sock ] || { echo "the helper for lookups is running already" >&2; exit 1; }
! pgrep -x pure-ftpd >/dev/null || { echo "an FTP server is running already" >&2; exit 1; }
# shellcheck source=tests/panel-with-web.sh
. "$here/panel-with-web.sh"
made_user=; had_shells=$(cat /etc/shells)
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the logs"; tail -n 20 "$dir"/*.log; }
    panel_stop
    [ -z "${watch_dir:-}" ] || stop_watch
    [ -z "$made_user" ] || userdel panelkeel-apps
    printf '%s\n' "$had_shells" >/etc/shells
    rm -rf "$dir" /usr/libexec/panelkeel/jailshell; rmdir --ignore-fail-on-non-empty /usr/libexec/panelkeel
}
trap finish EXIT
# This machine's own certificates, where a customer can read them.
if [ -n "${CURL_CA_BUNDLE:-}" ]; then cp "$CURL_CA_BUNDLE" "$dir/ca.crt"; chmod 644 "$dir/ca.crt"; export CURL_CA_BUNDLE=$dir/ca.crt SSL_CERT_FILE=$dir/ca.crt; fi
# shellcheck source=tests/apps-service.sh
. "$here/apps-service.sh"
apps_start
# shellcheck source=tests/watch.sh
. "$here/watch.sh"
export PANELKEEL_COUNT_SECONDS=1 PANELKEEL_FTP_PORT=20021 PANELKEEL_FTP_PID=$dir/ftp.pid
panel_start
# shellcheck source=tests/ftp-service.sh
. "$here/ftp-service.sh"
ftp_start
export PASSWORD=Correct-Horse-7
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=$PASSWORD hasshell=1 maxpark=1; done
as csone bash -c 'cd; git init -q -b main code; cd code; mkdir deep; git config user.name One; git config user.email one@example.com
echo "<img src=x onerror=window.pwned=1>" >deep/page.html; git add .; git commit -qm "First change"; echo two >>deep/page.html; git commit -qam "Second change"'
good "a repository" uapi csone VersionControl/create name=Code type=git repository_root=/home/csone/code
good "a reseller" whm setupreseller user=csone
good "the shell is allowed" whm set_tweaksetting key=api_shell value=1
BIN=$bin DIR=$dir SHOTS=${SHOTS:-} USER=csone timeout 300 node "$here/customer-screens.mjs" 9>&- || failed=1
exit $failed
