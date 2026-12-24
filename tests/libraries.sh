#!/bin/bash
# Reads the history of a REAL repository, installs a REAL module from CPAN and packages from a stand-in for PEAR, and attacks both from another account.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/libraries.sh [target/debug]
# Needs git, cpanminus, make, php-pear, bubblewrap, curl and python3, and reaches www.cpan.org.
set -euo pipefail
# Only one test at a time may change this machine.
exec 9>/run/lock/panelkeel-system-tests; flock 9
here=$(realpath "$(dirname "$0")") bin=$(realpath "${1:-target/debug}") users="lbone lbtwo"
[ ! -e /usr/libexec/panelkeel/jailshell ] || { echo "/usr/libexec/panelkeel/jailshell already exists" >&2; exit 1; }
# shellcheck source=tests/panel-with-web.sh
. "$here/panel-with-web.sh"
made_user=; had_shells=$(cat /etc/shells)
finish() {
    local status=$?
    [ $status = 0 ] || { echo "--- the logs"; tail -n 20 "$dir"/*.log; }
    panel_stop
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
panel_start
for u in $users; do good "account $u" whm createacct username=$u domain=$u.example password=Correct-Horse-7; done
one=/home/lbone two=/home/lbtwo
app() { uapi "$1" "PanelKeelApps/$2" "${@:3}"; }
# The end of the newest work, and the last lines of its log if it failed.
ended() {
    local j=
    for _ in $(seq 400); do j=$(app "$1" list_jobs | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)[0]))'); [[ "$j" == *'"ended": null'* ]] || break; sleep 0.3; done
    [[ "$j" == *'"state": "succeeded"'* ]] && echo well || { echo "$j"; tail -n 15 "$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["log"])' "$j")"; }
}

echo "== Repositories"
as lbone bash -c 'cd; git config --global user.email a@example.com; git config --global user.name "One <b>"; git init -q -b main src; cd src
mkdir -p deep/er; echo "<script>alert(1)</script>" >deep/er/page.html; printf "\0\1" >raw; ln -s /etc/passwd out; git add .; git commit -qm "First"
echo two >>deep/er/page.html; git commit -qam "Second *"; git branch side; git tag v1'
bad "a repository that the panel does not know" app lbone list_commits repository_root=$one/src
known() { good "$1 adds a repository" uapi "$1" VersionControl/create name=Code type=git repository_root="$2"; }
known lbone $one/src
log=$(app lbone list_commits repository_root=$one/src)
has "commits" "$log" '"message": "Second *"'
id=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["commits"][0]["identifier"])' "$log")
has "one commit" "$(app lbone get_commit repository_root=$one/src at="$id")" '+two'
has "names" "$(app lbone get_repository_names repository_root=$one/src)" '"tags": ["v1"]'
has "a folder" "$(app lbone list_repository_folder repository_root=$one/src at=side path=deep/er)" '"name": "page.html"'
has "a file" "$(app lbone get_repository_file repository_root=$one/src at=v1 path=deep/er/page.html)" 'alert(1)'
has "a link is not followed" "$(app lbone get_repository_file repository_root=$one/src path=out)" '"text": "/etc/passwd"'
bad "a file outside" app lbone get_repository_file repository_root=$one/src path=../../lbtwo/x
bad "an option as a name" app lbone list_commits repository_root=$one/src at=--output=$one/written
is "nothing was written" "$(ls $one/written 2>&1 | grep -c "No such")" 1
bad "a repository of another account" app lbtwo list_commits repository_root=$one/src
as lbtwo ln -s $one/src $two/theirs
bad "through a link" app lbtwo list_commits repository_root=$two/theirs
# Settings of a repository can name programs. They may run only as its owner.
as lbtwo bash -c "cd; git init -q -b main mine; cd mine; git -c user.name=x -c user.email=x@x commit -q --allow-empty -m x
git config core.fsmonitor 'id -un >>$two/ran'; git config core.pager 'id -un >>$two/ran'; git config diff.external 'sh -c \"id -un >>$two/ran\"'"
known lbtwo $two/mine
is "the settings do not matter" "$(app lbtwo list_commits repository_root=$two/mine | grep -c identifier)" 1
app lbtwo list_commits repository_root=$two/mine >/dev/null; app lbtwo get_commit repository_root=$two/mine at=HEAD >/dev/null
is "programs of a repository run as nobody else" "$(sort -u $two/ran 2>/dev/null | grep -vx lbtwo || true)" ""

echo "== Perl"
is "nothing yet" "$(app lbone list_libraries language=perl)" "[]"
has "search" "$(app lbone find_libraries language=perl text=text::csv)" '"name": "Text::CSV"'
good "install" app lbone install_library language=perl name=Text::CSV
is "it ended" "$(ended lbone)" well
has "it is listed" "$(app lbone list_libraries language=perl)" '"name": "Text::CSV"'
has "a program uses it" "$(as lbone perl -e "use lib '$one/perl5/lib/perl5'; use Text::CSV; print \$INC{'Text/CSV.pm'}" 2>&1)" "$one/perl5/"
is "everything belongs to the customer" "$(find $one/perl5 ! -user lbone | wc -l)" 0
is "and nothing went to the system" "$(find /usr/local/share/perl /usr/local/lib -newer "$dir/apps.log" -name 'CSV*' 2>/dev/null | wc -l)" 0
is "the other account has none" "$(app lbtwo list_libraries language=perl)" "[]"
for n in "-v" "http://127.0.0.1/x.tar.gz" "./x" "/tmp/x" "A B" "A;id" "git@x:y.git" ""; do bad "the name [$n]" app lbone install_library language=perl name="$n"; done
good "a name that nobody has" app lbone install_library language=perl name=No::Such::Module::Here
has "fails" "$(ended lbone)" '"state": "failed"'
good "remove" app lbone remove_library language=perl name=Text::CSV
is "it ended" "$(ended lbone)" well
is "it is gone" "$(app lbone list_libraries language=perl)" "[]"

echo "== PEAR"
python3 "$here/pear-server.py" "$dir/pear" >"$dir/pear.log" 2>&1 9>&- & pids+=($!)
for _ in $(seq 50); do [ ! -s "$dir/pear/port" ] || break; sleep 0.1; done
is "nothing yet" "$(app lbone list_libraries language=php)" "[]"
as lbone sh -c "cd; pear config-create $one $one/.pearrc >/dev/null && pear config-set http_proxy http://127.0.0.1:$(cat "$dir/pear/port") >/dev/null"
has "search" "$(app lbone find_libraries language=php text=Keel)" '"name": "Keel_Two"'
good "install" app lbone install_library language=php name=Keel_Two
is "it ended" "$(ended lbone)" well
has "it is listed" "$(app lbone list_libraries language=php)" '"name": "Keel_Two"'
has "and what it needs" "$(app lbone list_libraries language=php)" '"name": "Keel_One"'
is "a program uses it" "$(as lbone php -r "set_include_path('$one/pear/php'.PATH_SEPARATOR.get_include_path()); require 'Keel/Two.php'; echo Keel_Two;")" "one two"
is "everything belongs to the customer" "$(find $one/pear ! -user lbone | wc -l)" 0
good "again" app lbone install_library language=php name=Keel_Two
is "it ended" "$(ended lbone)" well
good "remove what is not there" app lbone remove_library language=php name=Keel_Nine
has "fails" "$(ended lbone)" "is not installed"
good "remove what is still needed" app lbone remove_library language=php name=Keel_One
has "fails" "$(ended lbone)" '"state": "failed"'
good "remove" app lbone remove_library language=php name=Keel_Two
is "it ended" "$(ended lbone)" well
is "it is gone" "$(app lbone list_libraries language=php | grep -c Keel_Two || true)" 0
for n in "-f" "http://127.0.0.1/x.tgz" "pecl.php.net/x" "x/y" "../x" "A B"; do bad "the name [$n]" app lbone install_library language=php name="$n"; done
bad "a language that is not there" app lbone list_libraries language=ruby
exit $failed
