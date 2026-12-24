#!/bin/bash
# Changes the version and the settings of PHP for REAL sites, and attacks one from the other.
# With one installed version it starts a second service of the same version as a stand-in.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/php.sh [target/debug]
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
bin=$(realpath "${1:-target/debug}")
. "$(dirname "$0")/gate.sh"
for u in victim1 attacker; do ! getent passwd $u >/dev/null || { echo "user $u already exists" >&2; exit 1; }; done
dir=$(mktemp -d)
export PANELKEEL_SOCKET=$dir/broker.sock PANELKEEL_STATE=$dir/state/state.json PANELKEEL_SHARED_IP=127.0.0.1
broker=; standin=
api() { "$bin/whmapi1" --output=json "$@"; }
whm() { api "$@" | python3 -c 'import json,sys; m=json.load(sys.stdin)["metadata"]; print(m["reason"]); sys.exit(1-m["result"])'; }
# The answer of a customer's function: its data, or "refused".
uapi() { local u=$1; shift; "$bin/uapi" --user="$u" --output=json "$@" | python3 -c 'import json,sys
r=json.load(sys.stdin)["result"]; print(json.dumps(r["data"]) if r["status"] else "refused")'; }
finish() {
    for u in victim1 attacker; do whm removeacct username=$u >/dev/null 2>&1 || true; done
    [ -z "$broker" ] || kill "$broker" 2>/dev/null || true
    [ -z "$standin" ] || { kill "$(cat /run/php/php$standin-fpm.pid)" 2>/dev/null || true; rm -rf "/etc/php/$standin" "/usr/sbin/php-fpm$standin"; }
    stop_gate
    rm -rf "$dir"
}
trap finish EXIT

versions=($(ls /etc/php | sort -V))
old=${versions[0]}
if [ ${#versions[@]} = 1 ]; then
    standin=9.9
    mkdir -p /etc/php/$standin; cp -r "/etc/php/$old/fpm" /etc/php/$standin/
    sed -i "s|/etc/php/$old/|/etc/php/$standin/|; s|php$old-fpm|php$standin-fpm|; s|unused-$old|unused-$standin|" /etc/php/$standin/fpm/php-fpm.conf /etc/php/$standin/fpm/pool.d/*
    printf '#!/bin/sh\nPHP_INI_SCAN_DIR=/etc/php/%s/fpm/conf.d exec /usr/sbin/php-fpm%s -y /etc/php/%s/fpm/php-fpm.conf -c /etc/php/%s/fpm/php.ini "$@"\n' $standin "$old" $standin $standin > /usr/sbin/php-fpm$standin
    chmod 755 /usr/sbin/php-fpm$standin
    /usr/sbin/php-fpm$standin -D 9>&-
    new=$standin
else
    new=${versions[-1]}
fi
echo "with PHP $old and $new${standin:+ (a stand-in)}"
"$bin/panelkeel-broker" 2>"$dir/broker.log" 9>&- & broker=$!
for _ in $(seq 50); do [ -S "$PANELKEEL_SOCKET" ] && break; sleep 0.1; done
p() { echo "ea-php${1/./}"; }
failed=0
get() { curl -s --noproxy '*' --max-time 10 -H "Host: $1.example" "${@:3}" "http://127.0.0.1$2"; }
code() { get "$1" "$2" -o /dev/null -w '%{http_code}' "${@:3}"; }
is() { if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2], wanted [$3]"; failed=1; fi; }
has() { if [[ "$2" == *"$3"* ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2], wanted [...$3...]"; failed=1; fi; }
lacks() { if [[ "$2" != *SECRET* && "$2" != *root:x* ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2]"; failed=1; fi; }
as() { local u=$1; shift; setpriv --reuid "$(id -u "$u")" --regid "$(id -g "$u")" --clear-groups "$@"; }
# Moves a file of the account out of the way.
aside() { as "$1" mv -T "/home/$1/$2" "/home/$1/aside-$((n += 1))"; }
n=0
write() { as "$1" tee "/home/$1/$2" >/dev/null; }

whm createacct username=victim1 domain=victim1.example >/dev/null
whm createacct username=attacker domain=attacker.example >/dev/null
# This test has a website outside of public_html, which a new server does not allow.
whm set_tweaksetting key=publichtmlsubsonly value=0 >/dev/null
whm create_subdomain domain=shop.victim1.example document_root=shop >/dev/null
for d in public_html shop; do
    echo '<?php echo basename(dirname(php_ini_loaded_file(), 2)), " ", get_current_user(), " ", ini_get($_GET["s"] ?? "x");' | write victim1 $d/v.php
done
echo '<?php echo ini_get($_GET["s"]); ' | write attacker public_html/v.php
echo 'SECRET' | write victim1 public_html/secret.txt; as victim1 chmod 640 /home/victim1/public_html/secret.txt

# ---- versions ----
whm php_set_system_default_version version=$(p "$old") >/dev/null
is "the default version" "$(get victim1 /v.php)" "$old victim1 "
script() { "$bin/panelkeel-scripts" "$@" 2>&1; }
script rebuild_phpconf --default="$(p "$new")" >/dev/null
is "a script changes the default" "$(get victim1 /v.php)" "$new victim1 "
script rebuild_phpconf --default="$(p "$old")" --dryrun >/dev/null
is "a dry run does not" "$(get victim1 /v.php)" "$new victim1 "
script rebuild_phpconf --default="$(p "$old")" >/dev/null
site=/etc/apache2/panelkeel-sites/victim1.conf
echo "# by hand" >> $site; echo "# by hand" >> /etc/apache2/panelkeel-sites/attacker.conf
script php_fpm_config --rebuild --domain=victim1.example >/dev/null
is "files are written again for one account" "$(grep -lx '# by hand' /etc/apache2/panelkeel-sites/*.conf)" /etc/apache2/panelkeel-sites/attacker.conf
rm "$site"; script rebuildhttpdconf >/dev/null
is "and for all, with a missing one" "$(grep -lx '# by hand' /etc/apache2/panelkeel-sites/*.conf) $(ls "$site")" " $site"
is "the website goes on" "$(get victim1 /v.php)" "$old victim1 "
( for _ in $(seq 80); do code shop.victim1 /v.php; echo; sleep 0.02; done ) > "$dir/codes" & load=$!
is "another version for one website" "$(uapi victim1 LangPHP php_set_vhost_versions version=$(p "$new") vhost=shop.victim1.example)" '{"vhosts": ["shop.victim1.example"]}'
is "it has it" "$(get shop.victim1 /v.php)" "$new victim1 "
is "the main website keeps its own" "$(get victim1 /v.php)" "$old victim1 "
is "a script moves all that chose it" "$(script mass_change_php_setting $(p "$new") inherit --verbose | head -1)" "shop.victim1.example: $(p "$new") -> inherit"
is "back to the default" "$(get shop.victim1 /v.php)" "$old victim1 "
wait $load
is "no visitor saw an error meanwhile" "$(sort -u "$dir/codes")" 200
echo '<?php sleep(2); echo "finished";' | write attacker public_html/slow.php
get attacker /slow.php > "$dir/slow" & load=$!
sleep 0.5; uapi victim1 LangPHP php_set_vhost_versions version=$(p "$new") vhost=shop.victim1.example >/dev/null
uapi victim1 LangPHP php_set_vhost_versions version=inherit vhost=shop.victim1.example >/dev/null
wait $load; is "a request that runs may finish while another customer changes something" "$(cat "$dir/slow")" finished
is "unused pools are gone" "$(ls /etc/php/$new/fpm/pool.d/ | grep -c panelkeel || true)" 0
is "a version for another account" "$(uapi attacker LangPHP php_set_vhost_versions version=$(p "$new") vhost=victim1.example)" refused

# Another website of the same account is no secret for its owner, but a rule in .htaccess does not reach its PHP either.
uapi victim1 LangPHP php_set_vhost_versions version=$(p "$new") vhost=shop.victim1.example >/dev/null
own="unix:/run/php/panelkeel-victim1-$new.sock|fcgi://localhost"
for rule in "[H=proxy:$own]" "[H=proxy:unix:/run/panelkeel-gate.sock|fcgi://localhost,E=PANELKEEL_POOL:victim1-$new]" "[E=PANELKEEL_POOL:victim1-$new]"; do
    printf 'RewriteEngine On\nRewriteRule ^v.php$ - %s\n' "$rule" | write victim1 public_html/.htaccess
    found=$(get victim1 /v.php)
    is "no way to the PHP of the account's other website" "$([[ "$found" == "$new "* ]] && echo reached || echo no)" no
done
rm /home/victim1/public_html/.htaccess
uapi victim1 LangPHP php_set_vhost_versions version=inherit vhost=shop.victim1.example >/dev/null

# A service that cannot start with the new files keeps the old ones.
# PHP-FPM reads its files again a moment after the change above, and would end if it found this one then.
sleep 1
echo '[broken]' > /etc/php/$new/fpm/pool.d/zz-broken.conf
before=$(cat /etc/apache2/panelkeel-sites/victim1.conf /etc/php/$old/fpm/pool.d/panelkeel-victim1.conf | sha256sum)
is "a change that fails the check" "$(uapi victim1 LangPHP php_set_vhost_versions version=$(p "$new") vhost=victim1.example)" refused
rm /etc/php/$new/fpm/pool.d/zz-broken.conf
is "leaves every file as it was" "$(cat /etc/apache2/panelkeel-sites/victim1.conf /etc/php/$old/fpm/pool.d/panelkeel-victim1.conf | sha256sum)$(ls /etc/php/$new/fpm/pool.d | grep panelkeel || true)" "$before"
is "and the website works" "$(get victim1 /v.php)" "$old victim1 "

# ---- settings ----
set() { uapi "$1" LangPHP php_ini_set_user_basic_directives "${@:2}"; }
is "a setting for the account" "$(set victim1 type=home directive=memory_limit:77M)" null
sleep 1
is "counts for its websites" "$(get victim1 '/v.php?s=memory_limit') $(get shop.victim1 '/v.php?s=memory_limit')" "$old victim1 77M $old victim1 77M"
is "a setting for one website" "$(set victim1 type=vhost vhost=shop.victim1.example directive-1=memory_limit:88M directive-2=date.timezone:Europe/Athens)" null
sleep 11
is "counts more" "$(get shop.victim1 '/v.php?s=memory_limit') $(get shop.victim1 '/v.php?s=date.timezone')" "$old victim1 88M $old victim1 Europe/Athens"
is "not for the other" "$(get victim1 '/v.php?s=memory_limit')" "$old victim1 77M"
is "visitors cannot read it" "$(code shop.victim1 /.user.ini)" 403
config='[{"base_flag_name":"error_reporting","trinary_admin_value":2,"value":"E_ALL & ~E_NOTICE"},{"base_flag_name":"memory_limit","trinary_admin_value":1,"value":"66M"},{"base_flag_name":"pm_max_children","trinary_admin_value":0,"value":"2"}]'
whm php_fpm_config_set domain=shop.victim1.example config="$config" >/dev/null; sleep 1
is "the administrator's fixed value wins" "$(get shop.victim1 '/v.php?s=memory_limit')" "$old victim1 66M"
is "error levels are understood" "$(get shop.victim1 '/v.php?s=error_reporting')" "$old victim1 32759"
is "its own processes" "$(grep -c '^\[' /etc/php/$old/fpm/pool.d/panelkeel-victim1.conf)" 2
is "other websites are not limited" "$(get victim1 '/v.php?s=memory_limit')" "$old victim1 77M"
echo '<?php error_log("noted"); echo "x";' | write victim1 public_html/e.php; get victim1 /e.php >/dev/null
has "errors are in the customer's log" "$(uapi victim1 LogManager view_error_log domain=victim1.example file_id=php_fpm_error_log)" noted
cp /etc/php/$new/fpm/php.ini "$dir/php.ini"
is "a setting for a version" "$(whm php_ini_set_directives version=$(p "$new") directive=memory_limit:99M)" OK
has "php.ini has the value" "$(cat /etc/php/$new/fpm/php.ini)" "memory_limit = 99M"
is "one line changed" "$(diff "$dir/php.ini" /etc/php/$new/fpm/php.ini | grep -c '^>')" 1
[ -n "$standin" ] || cp "$dir/php.ini" /etc/php/$new/fpm/php.ini

# ---- attacks with settings ----
printf 'open_basedir=/\ndisable_functions=\nauto_prepend_file=/home/victim1/public_html/secret.txt\nsendmail_path=/bin/false\nextension=/tmp/x.so\n' > "$dir/evil"
is "a website may have any text" "$(uapi attacker LangPHP php_ini_set_user_content type=vhost vhost=attacker.example content="$(cat "$dir/evil")")" null
sleep 11
is "but it does not reach another account" "$(get attacker '/v.php?s=open_basedir')" ""
uapi attacker LangPHP php_ini_set_user_content type=vhost vhost=attacker.example content="$(grep -v prepend "$dir/evil")" >/dev/null
sleep 11
is "the pool's walls stay" "$(get attacker '/v.php?s=open_basedir')" "/home/attacker/:/usr/share/php/"
is "the account's text is a list of settings" "$(uapi attacker LangPHP php_ini_set_user_content type=home content="$(cat "$dir/evil")")" refused
is "no lines of the pool in a value" "$(set attacker type=home "directive=date.timezone:x
user = root")" refused
aside attacker public_html/.user.ini
as attacker ln -s /home/victim1/public_html/secret.txt /home/attacker/public_html/.user.ini
is "a link instead of the file is not read" "$(uapi attacker LangPHP php_ini_get_user_content type=vhost vhost=attacker.example)" refused
as attacker ln -sfT /etc/passwd /home/attacker/public_html/.user.ini
is "a link to a system file is not read" "$(uapi attacker LangPHP php_ini_get_user_content type=vhost vhost=attacker.example)" refused
uapi attacker LangPHP php_ini_set_user_content type=vhost vhost=attacker.example content=x=1 >/dev/null
is "a link is replaced, not followed" "$(stat -c '%F %U' /home/attacker/public_html/.user.ini) $(grep -c '^x=1' /etc/passwd || true)" "regular file attacker 0"
aside attacker public_html/.user.ini; as attacker mkfifo /home/attacker/public_html/.user.ini
begin=$SECONDS; uapi attacker LangPHP php_ini_get_user_content type=vhost vhost=attacker.example >/dev/null
is "a pipe does not stop the panel" "$((SECONDS - begin < 4))" 1
aside attacker public_html/.user.ini
as attacker mv /home/attacker/public_html /home/attacker/kept; as attacker ln -s /home/victim1/public_html /home/attacker/public_html
is "a document root that is a link" "$(uapi attacker LangPHP php_ini_set_user_content type=vhost vhost=attacker.example content=x=1) $(ls -a /home/victim1/public_html | grep -c user.ini || true)" "refused 0"
aside attacker public_html; as attacker mv /home/attacker/kept /home/attacker/public_html
as attacker ln -s /etc/shadow /home/attacker/error_log
is "an error log that is a link" "$(uapi attacker LogManager view_error_log domain=attacker.example file_id=homedir_error_log)" refused

# ---- hotlinks ----
echo picture | write victim1 public_html/a.jpg; echo no | write victim1 public_html/no.jpg
is "hotlink protection" "$(uapi victim1 Mime add_hotlink urls=http://victim1.example extensions=jpg redirect_url=http://victim1.example/no.jpg allow_null=1)" "{}"
sleep 1
from() { code victim1 "${2:-/a.jpg}" -H "Referer: $1"; }
is "own pages may show it" "$(from https://victim1.example/x) $(code victim1 /a.jpg)" "200 200"
is "others may not" "$(from https://other.example/) $(from https://victim1.example.other.example/) $(from 'https://other.example/?https://victim1.example/')" "302 302 302"
is "the picture for others is no loop" "$(from https://other.example/ /no.jpg)" 200
uapi victim1 Mime delete_hotlink >/dev/null; sleep 1
is "without protection" "$(from https://other.example/)" 200

# ---- error pages ----
printf 'gone: <!--#echo var="REQUEST_URI" --> <!--#exec cmd="echo SECRET" --><!--#include file="/etc/passwd" --><!--#include virtual="/link.txt" -->' | write attacker public_html/404.shtml
as attacker ln -s /home/victim1/public_html/secret.txt /home/attacker/public_html/link.txt
page=$(get attacker '/none<b>')
has "an own error page" "$page" "gone: /none"
lacks "it runs nothing and reads nothing of others" "$page"
is "it shows no foreign HTML" "$([[ $page == *'<b>'* ]] && echo shown || echo safe)" safe
is "the status stays" "$(code attacker /none)" 404

whm removeacct username=victim1 >/dev/null; sleep 1
is "nothing is left" "$(ls -d /etc/php/*/fpm/pool.d/panelkeel-victim1* /run/php/panelkeel-victim1* 2>/dev/null || true)" ""
[ $failed = 0 ] && echo "all checks passed" || { tail -20 "$dir/broker.log"; exit 1; }
