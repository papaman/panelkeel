#!/bin/sh
# Moves MariaDB on this server to a newer version, or only looks whether that would work.
# The broker writes the request and starts panelkeel-database-upgrade.service, which runs this as root.
#
# Before the first change it has all packages, old and new, and nobody but root can reach the database server
# until the end. So the copy of the data stays complete, and going back loses nothing. If the server stops in
# the middle, the service goes back at the next start.
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
umask 077
top=${PANELKEEL_DB_UPGRADE:-/var/lib/panelkeel/database-upgrade}
address=${PANELKEEL_MARIADB_REPOSITORY:-https://deb.mariadb.org}
key=${PANELKEEL_MARIADB_KEY:-/usr/share/panelkeel/deploy/mariadb/release-key.gpg}
data=/var/lib/mysql
socket=/run/mysqld/mysqld.sock
source=/etc/apt/sources.list.d/panelkeel-mariadb.sources
keyring=/etc/apt/keyrings/panelkeel-mariadb.gpg
closed=/etc/systemd/system/mariadb.service.d/panelkeel-upgrade.conf
# Where apt's own user can write.
archives=/var/cache/apt/panelkeel-mariadb
unit=panelkeel-database-upgrade.service
# The packages, data and source of before.
old=$top/before
work=$top/work
# There from the first change to the last.
changing=$top/changing
# The broker leaves the database server alone while this is there.
busy=/run/panelkeel-database-upgrade
cd /

say() { printf '%s\n' "$*"; }
# The reasons are kept apart from what programs say.
fail() { say "FAILED: $*."; printf '%s.\n' "$*" >&3; return 1; }
sql() { mariadb --no-defaults --socket=$socket --user=root --batch --skip-column-names -e "$1"; }
answers() { for _ in $(seq 120); do sql 'SELECT 1' >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
# Names and versions of what belongs to the database server.
ours() { dpkg-query -W -f '${db:Status-Status} ${binary:Package} ${Version}\n' 'mariadb-*' 'libmariadb*' mysql-common 'galera-*' 2>/dev/null | sed -n 's/^installed //p'; }
# What must be the same afterwards.
inventory() {
    sql "SELECT 'table', TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES
           WHERE TABLE_SCHEMA NOT IN ('mysql', 'sys', 'information_schema', 'performance_schema')
         UNION ALL SELECT 'user', User, Host, JSON_VALUE(Priv, '$.authentication_string') FROM mysql.global_priv
           WHERE User <> 'mariadb.sys' ORDER BY 1, 2, 3"
}

write_source() { # VERSION
    # shellcheck source=/dev/null
    . /etc/os-release
    install -d -m 0755 "${keyring%/*}"; install -m 0644 "$key" $keyring || return 1
    { echo "# Written by PanelKeel for MariaDB $1. Its updates come with the system's."
      printf 'Types: deb\nURIs: %s/%s/%s\nSuites: %s\nComponents: main\nSigned-By: %s\n' "$address" "$1" "$ID" "$VERSION_CODENAME" $keyring
    } >$source.new
    chmod 0644 $source.new; mv $source.new $source
}
old_source() { if [ -e "$old/source" ]; then cp -p "$old/source" $source; else rm -f $source $keyring; fi; }
new_archives() { rm -rf $archives; install -d -m 0755 $archives; install -d -m 0700 -o _apt "$archives/partial" "$archives/old"; }

# Only root and the server itself can open the folder of the socket.
close_server() {
    [ -e "${closed%/*}" ] || : >"$old/no-changes"
    install -d -m 0755 "${closed%/*}"
    printf '[Service]\n# Only while PanelKeel changes the version.\nEnvironment=MYSQLD_OPTS=--skip-networking\nExecStartPre=+/bin/chmod 0700 /run/mysqld\n' >$closed
    chmod 0644 $closed; systemctl daemon-reload
}
open_server() {
    rm -f $closed; rmdir "${closed%/*}" 2>/dev/null
    systemctl daemon-reload; chmod 0755 /run/mysqld; systemctl restart mariadb && answers
}

# The scripts of the packages must not start the server: where it does not start, they would fail too.
# A mask of this kind ends with a restart of the system.
hold() { systemctl stop mariadb; systemctl mask -q --runtime mariadb.service; }
release() { systemctl unmask -q --runtime mariadb.service; systemctl daemon-reload; systemctl reset-failed mariadb 2>/dev/null; systemctl restart mariadb && answers; }

go_back() {
    say "Going back to the version from before."
    hold
    if [ -e "$old/data/complete" ]; then
        rm -rf $data.failed; [ ! -e $data ] || mv $data $data.failed || return 1
        # A copy, so that this can be repeated if it is interrupted too.
        cp -a --reflink=auto "$old/data/mysql" $data || return 1
    fi
    old_source
    # By file: exactly the packages of before. What only the other version has goes.
    new=$(ours | cut -d ' ' -f 1 | while read -r p; do grep -q "^$p " "$old/packages" || printf '%s- ' "$p"; done)
    dpkg --configure -a --force-confold || say "Some packages are half installed. The ones of before replace them."
    # shellcheck disable=SC2086
    apt-get install -y -qq --no-install-recommends --allow-downgrades -o Dpkg::Options::=--force-confold "$old"/debs/*.deb $new || true
    # apt passes over a package that was interrupted while its files were replaced, and says nothing.
    # shellcheck disable=SC2086
    [ "$(ours)" = "$(cat "$old/packages")" ] ||
        { dpkg --install --force-confold --force-downgrade "$old"/debs/*.deb && { [ -z "$new" ] || apt-get install -y -qq --no-install-recommends $new; }; } || return 1
    [ "$(ours)" = "$(cat "$old/packages")" ] || return 1
    # The other version may have added changes to the service, which this one did not have.
    [ ! -e "$old/no-changes" ] || find "${closed%/*}" -type f ! -path "$closed" -delete
    release || return 1
    [ "$(inventory)" = "$(cat "$old/inventory")" ] && open_server || return 1
    end; rm -rf $data.failed
    say "The version from before runs again, with the data from before."
}

# Everything that can be known without a change.
look() {
    [ -d $data ] && [ ! -L $data ] || { fail "$data is not a folder. An unusual place for the data is not supported"; return 1; }
    answers || { fail "The database server does not run"; return 1; }
    say "Installed: MariaDB $(sql 'SELECT VERSION()')"
    [ "$(sql "SELECT @@datadir = '$data/' AND COALESCE(@@innodb_data_home_dir, '') IN ('', '$data', '$data/') AND @@innodb_log_group_home_dir IN ('./', '$data', '$data/')")" = 1 ] &&
        [ -z "$(find $data \( -type l -o -name '*.isl' \) -print -quit)" ] || { fail "Some data is outside $data, so a copy would not be complete"; return 1; }
    [ -z "$(sql 'SHOW ALL SLAVES STATUS')" ] && [ "$(sql 'SELECT COALESCE(@@wsrep_on, 0)')" = 0 ] ||
        { fail "This server belongs to a group of database servers, whose order of upgrades only its administrator can know"; return 1; }
    say "Looking for damaged tables."
    bad=$(mariadb-check --no-defaults --socket=$socket --user=root --all-databases --check --silent 2>&1 | head -n 40)
    [ -z "$bad" ] || { say "$bad"; fail "Some tables are damaged or cannot be checked. Repair them first"; return 1; }
    size=$(du -sk $data | cut -f 1); free=$(df -Pk "$top" | awk 'NR == 2 {print $4}')
    say "The data has $((size / 1024)) MB, and $((free / 1024)) MB are free for copies."
    # One copy to go back to, one more while going back, and the packages.
    [ "$free" -gt $((size * 2 + 1500000)) ] || { fail "There is not enough free space for copies of the data"; return 1; }
    [ -z "$(dpkg --audit)" ] || { fail "The system has packages that are half installed. Run “dpkg --configure -a”"; return 1; }
    ours >"$old/packages"
    say "Fetching the packages of the installed version, for the way back."
    apt-get update -qq || say "Not every source of packages answered."
    (cd $archives/old && while read -r name version; do apt-get download -qq "$name=$version" || exit 1; done) <"$old/packages" && mv $archives/old "$old/debs" ||
        { fail "The packages of the installed version cannot be fetched any more. Install the system's updates first, then try again"; return 1; }
    if [ "$want" = installed ]; then
        cp "$old"/debs/*.deb $archives/; return 0
    fi
    say "Looking for MariaDB $want at $address."
    [ ! -e $source ] || cp -p $source "$old/source"
    write_source "$want" || return 1
    apt-get update -qq -o Dir::Etc::sourcelist=$source -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 -o APT::Update::Error-Mode=any ||
        { fail "The packages of MariaDB $want cannot be fetched, or their signature is wrong"; return 1; }
    while read -r name _; do
        ! apt-cache madison "${name%:*}" | grep -qF "$address/$want/" || printf '%s\n' "$name"
    done <"$old/packages" >"$work/names"
    grep -qx 'mariadb-server' "$work/names" || { fail "There is no MariaDB $want for this system"; return 1; }
    # shellcheck disable=SC2046
    plan=$(apt-get -s -q --no-install-recommends install $(cat "$work/names") 2>&1) || { say "$plan" | tail -n 30; fail "The packages of MariaDB $want do not fit to this system"; return 1; }
    gone=$(printf '%s\n' "$plan" | sed -n 's/^Remv \([^ ]*\).*/\1/p' | tr '\n' ' ')
    [ -z "$gone" ] || { fail "The new version would remove these packages: ${gone% }"; return 1; }
    say "Fetching the packages of MariaDB $want."
    # shellcheck disable=SC2046
    apt-get install -y -qq --no-install-recommends --download-only -o Dir::Cache::archives=$archives $(cat "$work/names") || { fail "The new packages could not be fetched"; return 1; }
    # The new program reads the settings before anything is changed.
    mkdir "$work/try"
    for deb in $archives/*.deb; do dpkg-deb -x "$deb" "$work/try" || { fail "The new packages could not be opened"; return 1; }; done
    texts=$(find "$work/try/usr/share" -path '*/english/errmsg.sys' | head -n 1)
    # Its own plugins: those that are installed belong to the other version.
    plugins=$(find "$work/try/usr/lib" -type d -path '*mysql/plugin' | head -n 1)
    answer=$(LD_LIBRARY_PATH=$(printf %s: "$work"/try/usr/lib/*-linux-gnu) "$work/try/usr/sbin/mariadbd" --lc-messages-dir="${texts%/english/*}" --plugin-dir="$plugins" --user=mysql --verbose --help 2>&1 >"$work/settings") ||
        { say "$answer" | tail -n 20; fail "MariaDB $want does not accept this server's settings"; return 1; }
    say "$(head -n 1 "$work/settings")"
    say "MariaDB $want accepts this server's settings."
}

change() {
    : >$busy
    # The broker can be in the middle of something.
    for _ in $(seq 90); do [ "$(sql "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER = 'root' AND ID <> CONNECTION_ID()")" = 0 ] && break; sleep 1; done
    touch "$changing" && systemctl enable -q $unit
    say "Closing the database server. Websites have no databases until this ends."
    close_server; systemctl restart mariadb && answers && inventory >"$old/inventory" || { fail "The database server does not start again"; return 1; }
    say "Copying the data."
    hold
    ! systemctl -q is-active mariadb || { fail "The database server does not stop"; return 1; }
    mkdir "$old/data"
    cp -a --reflink=auto $data "$old/data/mysql" && sync -f "$old/data" && touch "$old/data/complete" || { fail "The data could not be copied"; return 1; }
    say "Installing."
    # Installing the same version again needs its files by name.
    if [ "$want" = installed ]; then set -- --reinstall $archives/*.deb; else set -- $(cat "$work/names"); fi
    apt-get install -y -qq --no-install-recommends --no-download -o Dir::Cache::archives=$archives -o Dpkg::Options::=--force-confold "$@" || { fail "The packages could not be installed"; return 1; }
    release || { fail "The new version does not start"; return 1; }
    say "Bringing the system tables up to date."
    mariadb-upgrade --no-defaults --socket=$socket --user=root --silent || { fail "The system tables could not be brought up to date"; return 1; }
    systemctl restart mariadb && answers || { fail "The new version does not start again"; return 1; }
    is=$(sql 'SELECT VERSION()'); say "Running: MariaDB $is"
    [ "$want" = installed ] || case $is in "$want".*) ;; *) fail "The version that runs is not $want"; return 1 ;; esac
    inventory >"$work/inventory"
    diff "$old/inventory" "$work/inventory" >"$work/differences" || { cut -f 1-3 "$work/differences" | head -n 20; fail "Tables or users are not as before"; return 1; }
    # What keeps the accounts apart.
    [ "$(sql 'SELECT @@have_symlink')" != YES ] || { fail "The panel's settings are not in use"; return 1; }
    open_server || { fail "The new version does not start with the network"; return 1; }
}

# The point where nothing leads back any more.
end() { rm -f "$changing"; systemctl disable -q $unit; rm -rf "$old"; }
lost() { fail "Going back did not work either. The database server is closed. Its data of before is in $old/data. Do not delete that folder"; }
finish() { rm -rf $busy "$work" $archives; }

interrupted=
if [ -e "$changing" ]; then
    interrupted=yes id=$(cat "$top/current")
else
    [ -e "$top/request" ] || exit 0
    { read -r id; read -r task; read -r want; } <"$top/request"; rm -f "$top/request"
    case $id in *[!a-z0-9._-]* | '' | .*) exit 1 ;; esac
    case $want in installed) ;; *[!0-9.]* | '') exit 1 ;; esac
    printf '%s\n' "$id" >"$top/current"
fi
own=$top/$id; mkdir -p "$own"
exec 3>>"$own/errors" >>"$own/log" 2>&1
echo $$ >"$own/pid"
trap finish EXIT
state=failed
if [ -n "$interrupted" ]; then
    : >$busy
    fail "The work was interrupted, for example by a restart of the server"
    go_back || lost
else
    rm -rf "$work" "$old"; mkdir "$work" "$old"; new_archives
    if ! look; then
        [ "$want" = installed ] || old_source; rm -rf "$old"
    elif [ "$task" = check ]; then
        [ "$want" = installed ] || old_source; rm -rf "$old"
        state=success; say "The upgrade can be done. Nothing was changed."
    elif change; then
        end; state=success; say "Done. The copy of the data was deleted."
    else
        go_back || lost
    fi
fi
echo $state >"$own/state"
