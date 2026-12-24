#!/bin/sh
# Installs, updates and removes the panel. The same script is the head of the
# installer, which carries the package behind its last line, and the command
# "panelkeel" of an installed server. See docs/parts/install.md.
set -eu
umask 022
export LC_ALL=C DEBIAN_FRONTEND=noninteractive PATH=/usr/sbin:/usr/bin:/sbin:/bin

# deploy/package.sh fills these in.
VERSION='@VERSION@'
ARCH='@ARCH@'
# deb or rpm.
KIND='@KIND@'
PAYLOAD_SHA256='@PAYLOAD_SHA256@'

# Only systems on which tests/install.sh has passed.
SYSTEMS='ubuntu:24.04 debian:12 debian:13 almalinux:9 almalinux:10 rocky:9 rocky:10'
# @SYSTEM@
SHARE=/usr/share/panelkeel
DATA=/var/lib/panelkeel
CONFIG=/etc/panelkeel
LOG=/var/log/panelkeel-install.log
KEY=$SHARE/release-key.pem
PACKAGE=$DATA/package/panelkeel.$KIND
# From the first lines of each script in deploy/setup, so that a part brings its own.
# The panel sets these services up for itself, and must not take over a server that already uses one.
CONFLICTS='@CONFLICTS@'
PORTS='@PORTS@'
NEEDED='@NEEDED@'

say() { printf '%s\n' "$*"; }
die() { printf 'panelkeel: %s\n' "$*" >&2; exit 1; }
root() { [ "$(id -u)" = 0 ] || die "run this as root, for example with sudo"; }
stopped=0
good() { say "  ok    $*"; }
warn() { say "  note  $*"; }
stop() { say "  STOP  $*"; stopped=1; }

usage() {
    cat <<'TEXT'
Usage: panelkeel COMMAND

  check                 looks whether the server is ready, and changes nothing
  install [OPTIONS]     installs the panel (only from the installer file)
  link                  prints a new one-time address for signing in as root
  update FILE           installs a newer version from an installer file
  rollback              goes back to the version before the last update
  repair                puts the panel's files and settings back as this version brought them
  remove                removes the panel; accounts, websites, mail and databases stay
  version               prints the installed version

Options of install:
  --yes                 does not ask before it begins
  --address ADDRESS     the public IPv4 address, if the server does not have it itself
  --answers FILE        settings for an installation without a person, see docs/parts/install.md

Options of update:
  --unsigned            accepts a file without a signature, only where the panel was built without a key

Options of rollback:
  --yes                 does not ask
  --lose-accounts       also if accounts were created or removed since the update

Options of remove:
  --yes                 does not ask
  --delete-accounts A,B also deletes these accounts with everything in them. It must name all of them
TEXT
}

# ---- Settings for an installation without a person ----

mode='' hostname='' address='' nameserver1='' nameserver2='' nameserver3='' nameserver4=''
certificates='' certificate_terms='' admin_password=''

# Reads KEY=VALUE lines. Never runs them.
read_answers() {
    [ -f "$1" ] || die "$1 does not exist"
    while IFS= read -r line || [ -n "$line" ]; do
        case $line in '' | '#'*) continue ;; *=*) ;; *) die "$1: a line is not KEY=VALUE" ;; esac
        key=${line%%=*} value=${line#*=}
        case $key in
            mode) mode=$value ;;
            hostname) hostname=$value ;;
            address) address=$value ;;
            nameserver1) nameserver1=$value ;;
            nameserver2) nameserver2=$value ;;
            nameserver3) nameserver3=$value ;;
            nameserver4) nameserver4=$value ;;
            certificates) certificates=$value ;;
            certificate_terms) certificate_terms=$value ;;
            admin_password) admin_password=$value ;;
            # The key only: the value may be a password.
            *) die "$1: unknown setting \"$key\"" ;;
        esac
    done < "$1"
    # The place for a second kind of server, such as one person's own sites.
    case $mode in '' | hosting) ;; *) die "$1: the only mode is hosting" ;; esac
    case $certificates in '' | none) ;;
        letsencrypt) [ "$certificate_terms" = accepted ] ||
            die "$1: read the terms at https://letsencrypt.org/repository/ and add certificate_terms=accepted" ;;
        *) die "$1: certificates must be letsencrypt or none" ;;
    esac
    [ -z "$nameserver2$nameserver3$nameserver4" ] || [ -n "$nameserver1" ] || die "$1: nameserver1 is missing"
    if [ -n "$admin_password" ]; then
        [ "$(stat -c '%u %a' "$1")" = '0 600' ] || die "$1 holds a password, so it must belong to root with mode 600"
        [ ${#admin_password} -ge 12 ] || die "$1: admin_password needs at least 12 characters"
    fi
}

# ---- Checks. None of them changes anything but the list of packages. ----

ipv4() {
    printf '%s\n' "$1" | awk -F. 'NF != 4 { exit 1 } { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i > 255) exit 1 }'
}
private_address() {
    case $1 in 10.* | 127.* | 192.168.* | 169.254.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].* | 100.6[4-9].* | 100.[7-9][0-9].* | 100.1[01][0-9].* | 100.12[0-7].*) return 0 ;; esac
    return 1
}
# The address that this server uses towards the internet. Nothing is sent.
own_address() { ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1; }
has_address() { ip -4 -o addr show 2>/dev/null | grep -qF " inet $1/"; }
machine() { if [ $KIND = rpm ]; then uname -m; else dpkg --print-architecture; fi 2>/dev/null; }

update_lists() {
    for wait in 0 5 20; do
        sleep "$wait"
        if [ $KIND = rpm ]; then dnf makecache -q; else apt-get -o DPkg::Lock::Timeout=600 update -qq; fi >/dev/null 2>&1 && return 0
    done
    return 1
}

# Prints those of the packages that no source offers.
not_offered() {
    [ $KIND = deb ] || offered=" $(dnf repoquery -q --qf '%{name} ' "$@" 2>/dev/null | tr '\n' ' ') "
    for p in "$@"; do
        # The second question is slower: some names are only a second name of a package.
        if [ $KIND = rpm ]; then
            case $offered in *" $p "*) continue ;; esac
            [ -n "$(dnf repoquery -q --whatprovides "$p" 2>/dev/null)" ] || printf ' %s' "$p"
        else apt-cache policy "$p" 2>/dev/null | grep -q 'Candidate: [0-9]' || printf ' %s' "$p"; fi
    done
}

# AlmaLinux and Rocky Linux offer the name and mail servers only in two more sources: EPEL, which the
# Fedora project makes for them, and CRB, which is their own and is off at first.
has_sources() { [ $KIND = deb ] || { installed epel-release && dnf repolist -q --enabled 2>/dev/null | grep -q '^crb '; }; }
add_sources() { get_packages epel-release dnf-plugins-core && dnf config-manager --set-enabled crb && update_lists; }

check() {
    say "Checking this server"
    # shellcheck disable=SC1091
    system=$( (. /etc/os-release && printf '%s:%s' "$ID" "$VERSION_ID") 2>/dev/null) || system=unknown
    # These bring new parts of a version, such as 9.8, without changing how it works.
    known=$system
    [ "$FAMILY" != redhat ] || known=${system%%.*}
    if case "$FAMILY:$KIND" in debian:deb | redhat:rpm | :*) false ;; esac; then
        stop "this file is for $(if [ $KIND = deb ]; then echo Debian and Ubuntu; else echo AlmaLinux and Rocky Linux; fi). There is another one for system $system"
        say "Nothing was changed."
        return 1
    fi
    case " $SYSTEMS " in
        *" $known "*) good "system $system" ;;
        *)
            # The other checks use this system's own tools, and would say "ok" where those are missing.
            stop "system $system: this version installs only on $SYSTEMS"
            say "Nothing was changed."
            return 1 ;;
    esac
    machine=$(machine) || machine=unknown
    [ "$machine" = "$ARCH" ] && good "processor $machine" || stop "processor $machine: this installer is for $ARCH"
    [ -d /run/systemd/system ] && good "systemd is running" || stop "systemd is not running, and it has to start the services"
    if [ "$(getenforce 2>/dev/null)" = Enforcing ]; then
        stop "SELinux is enforcing, and the panel has no rules for it yet. To install without its protection, set SELINUX=permissive in /etc/selinux/config and restart the server"
    fi

    # A second run after an interruption, or data that a removed panel left.
    ours=no
    [ ! -e $DATA/installing ] && [ ! -e $DATA/state.json ] || ours=yes
    if [ "$ours" = yes ]; then
        if [ -e $DATA/installing ]; then good "continuing an installation that was interrupted"
        else good "data of an earlier installation is here and will be used"; fi
    else
        found=''
        for p in $CONFLICTS; do ! installed "$p" || found="$found $p"; done
        [ -z "$found" ] && good "no web, mail, DNS or database server is installed" ||
            stop "already installed:$found. The panel needs a clean server, because it configures these itself"
        busy=''
        for p in $PORTS; do
            # The system's own resolver listens on 127.0.0.53 and 127.0.0.54, which nobody else needs.
            ! ss -Hltn "sport = :$p" 2>/dev/null | awk '{ print $4 }' | grep -qvE '^127\.0\.0\.5[34](%lo)?:' || busy="$busy $p"
        done
        [ -z "$busy" ] && good "the ports it needs are free" || stop "in use by another program: ports$busy"
    fi

    memory=$(awk '/^MemTotal/ { print int($2 / 1024) }' /proc/meminfo)
    if [ "$memory" -lt 900 ]; then stop "$memory MB of memory: it needs 1 GB, better 2 GB"
    elif [ "$memory" -lt 1800 ]; then warn "$memory MB of memory: 2 GB are better, because the spam filter and the database need much of it"
    else good "$memory MB of memory"; fi
    for place in /usr /var /home; do
        free=$(df -Pm "$place" | awk 'NR == 2 { print $4 }')
        [ "$free" -ge 3000 ] || stop "$free MB free in $place: it needs 3 GB"
    done
    [ "$free" -lt 3000 ] || good "enough disk space"

    own=$(own_address)
    [ -n "$address" ] || address=$own
    if [ -z "$address" ]; then stop "no IPv4 address found. Name it with --address"
    elif ! ipv4 "$address"; then stop "\"$address\" is not an IPv4 address"
    elif ! has_address "$address" && [ -z "$own" ]; then stop "this server has no route to the internet"
    else
        good "address $address"
        ! private_address "$address" || warn "$address is a private address. If the internet reaches the server under another one, name that in the setup guide or with --address"
        has_address "$address" || warn "the server itself has $own, so a router must pass $address on to it"
    fi
    case $(uname -n) in
        *.*.*) good "host name $(uname -n)" ;;
        *) [ -n "$hostname" ] || warn "the host name \"$(uname -n)\" is not complete. The setup guide asks for one, such as host.example.com" ;;
    esac
    ! systemd-detect-virt -q -c 2>/dev/null || warn "this is a container: disk limits of accounts may not work"
    case ,$(findmnt -no OPTIONS -T /home 2>/dev/null), in
        *,usrquota* | *,uquota* | *,quota,* | *,usrjquota*) good "the disk of /home counts per user" ;;
        *) warn "disk limits of accounts will not be enforced until quotas are on, see docs/parts/domains.md. The installer does not change how disks are mounted" ;;
    esac
    if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
        warn "the firewall ufw is active: open the ports $PORTS except 579, 3306 and 5432. Port 53 is needed for UDP as well, and 49152 to 65534 for FTP"
    fi
    if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
        warn "the firewall firewalld is active: open the ports $PORTS except 579, 3306 and 5432, with firewall-cmd --permanent --add-port=NUMBER/tcp and firewall-cmd --reload. Port 53 is needed for UDP as well, and 49152 to 65534 for FTP"
    fi

    # Last, because it takes longest.
    if [ "$stopped" = 0 ]; then
        if update_lists; then
            if has_sources; then
                # shellcheck disable=SC2086
                missing=$(not_offered $NEEDED)
            else
                missing=$(not_offered epel-release)
                warn "some programs come from the sources EPEL and CRB, which are not in use. The installation adds them"
            fi
            [ -z "$missing" ] && good "the distribution offers all packages" ||
                stop "the distribution does not offer:$missing. On Ubuntu, \"universe\" must be on: add-apt-repository universe"
        else
            stop "the list of packages cannot be updated. Try \"$([ $KIND = rpm ] && echo dnf makecache || echo apt-get update)\" to see why"
        fi
    fi
    if [ "$stopped" != 0 ]; then
        say "Nothing was changed. Solve the points marked STOP first."
        return 1
    fi
}

# ---- Installing ----

# Runs a step. What it prints goes to the log, and its end is shown if it fails.
# The shell ignores "set -e" in here, so a function has to return its own errors.
step() {
    text=$1; shift
    printf '%s... ' "$text"
    if "$@" >> $LOG 2>&1 < /dev/null; then say done; return 0; fi
    say FAILED
    tail -n 15 $LOG >&2
    return 1
}

start_log() {
    [ -e $LOG ] || install -m 0600 /dev/null $LOG
    chmod 0600 $LOG
    printf '\n== %s %s, version %s\n' "$(date '+%F %T %z')" "$1" "$VERSION" >> $LOG
}

confirm() {
    [ "$yes" = no ] || return 0
    [ -t 0 ] || die "nobody can answer here: add --yes"
    printf '%s [y/N] ' "$1"
    read -r reply
    case $reply in y | Y | yes) ;; *) die "stopped, nothing was changed" ;; esac
}

# Writes the package behind this script's last line to a file.
unpack() {
    first=$(awk '/^__PACKAGE__$/ { print NR + 1; exit }' "$0")
    [ -n "$first" ] && [ -n "$PAYLOAD_SHA256" ] || return 1
    tail -n +"$first" "$0" > "$1"
    [ "$(sha256sum < "$1" | cut -d ' ' -f 1)" = "$PAYLOAD_SHA256" ]
}

install_package() {
    # Again too if it is there: an interrupted installation may continue with a corrected file.
    if [ $KIND = deb ]; then apt-get -o DPkg::Lock::Timeout=600 install -y -qq --reinstall --allow-downgrades "$1"; return; fi
    # dnf has another command for each of a new, an older and the same version.
    # shellcheck disable=SC2046
    get_packages $(rpm -qp --requires "$1" 2>/dev/null | sed -n 's/^\([a-z][a-z-]*\)\( .*\)\{0,1\}$/\1/p') &&
        rpm -U --oldpackage --replacepkgs "$1"
}

remove_package() {
    if [ $KIND = rpm ]; then rpm -e panelkeel; else apt-get -o DPkg::Lock::Timeout=600 "$1" -y -qq panelkeel; fi
}

newer() {
    if [ $KIND = deb ]; then dpkg --compare-versions "$1" gt "$2"; return; fi
    [ "$1" != "$2" ] && [ "$(printf '%s\n' "$1" "$2" | sort -V | tail -n 1)" = "$1" ]
}

self_signed() {
    install -d -o root -g panelkeel-web -m 0750 $CONFIG/tls || return 1
    file=$CONFIG/tls/panel.pem
    [ ! -s $file ] || return 0
    new=$(mktemp $CONFIG/tls/.new.XXXXXX) || return 1
    if [ -s $CONFIG/tls/cert.pem ] && [ -s $CONFIG/tls/key.pem ]; then
        # From before both were in one file.
        cat $CONFIG/tls/cert.pem $CONFIG/tls/key.pem > "$new" || return 1
    else
        name=$(uname -n)
        [ ${#name} -le 64 ] || name=panel
        openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$name" \
            -addext "subjectAltName=DNS:$name,IP:$address" -keyout "$new" -out "$new.crt" 2>/dev/null || return 1
        cat "$new.crt" >> "$new" && rm -f "$new.crt" || return 1
    fi
    chgrp panelkeel-web "$new" && chmod 0640 "$new" && mv "$new" $file || return 1
    rm -f $CONFIG/tls/cert.pem $CONFIG/tls/key.pem
}

settings() {
    # Only for the first start. Later the panel's own record counts. Behind a router this is the router's
    # address, and the panel finds out by itself which one of the server belongs to it.
    echo "PANELKEEL_SHARED_IP=$address" > $CONFIG/panelkeel.env
    # The parts' own users, which their scripts made: panelkeel-autossl becomes PANELKEEL_AUTOSSL_UID.
    for user in $(own_users); do
        name=$(printf %s "$user" | tr 'a-z-' 'A-Z_')
        echo "${name}_UID=$(id -u "$user")" >> $CONFIG/panelkeel.env || return 1
    done
}

part() { (cd $SHARE && address=$address sh -eu "$1"); }

users() {
    # The two that the panel needs without any part.
    for user in panelkeel-web panelkeel-function; do
        id $user >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin $user || return 1
    done
    install -d $CONFIG
}

own_users() { getent passwd | cut -d : -f 1 | grep '^panelkeel-'; }

UNITS=/usr/lib/systemd/system
# The units of the package: sockets and timers, the services behind sockets, those that the panel
# starts when it needs them, or the services that run by themselves.
units() {
    for unit in $UNITS/panelkeel-*; do
        name=$(basename "$unit") beside=${unit%.*}
        case $1:$name in
            *@.*) ;;
            waiting:*.socket | waiting:*.timer) echo "$name" ;;
            behind:*.service) [ ! -e "$beside.socket" ] || echo "$name" ;;
            asked:*.service) ! grep -qx 'X-StartedByThePanel=yes' "$unit" || echo "$name" ;;
            alone:*.service) [ -e "$beside.socket" ] || [ -e "$beside.timer" ] || grep -qx 'X-StartedByThePanel=yes' "$unit" || echo "$name" ;;
        esac
    done
}

start() {
    # Left by installations from before there was a package.
    for unit in /etc/systemd/system/panelkeel-*.*; do
        [ ! -f "$unit" ] || { systemctl disable -q "$(basename "$unit")"; rm -f "$unit"; } || return 1
    done
    for command in whmapi1 uapi cpapi2 panelkeel-log panelkeel-backup pkgacct restorepkg; do rm -f "/usr/local/bin/$command"; done
    # Sockets first, because the broker sends the websites there. They are not restarted:
    # requests that arrive while the service behind one restarts only wait.
    waiting=$(units waiting) behind=$(units behind)
    # shellcheck disable=SC2046,SC2086
    systemctl daemon-reload && systemctl enable -q $waiting $(units alone) || return 1
    # shellcheck disable=SC2086
    [ -z "$waiting" ] || systemctl start $waiting || return 1
    # shellcheck disable=SC2086
    [ -z "$behind" ] || systemctl restart $behind || return 1
    # shellcheck disable=SC2046
    systemctl restart $(units alone) || return 1
    # Not one that runs once: a restart would interrupt its work.
    asked=$(for name in $(units asked); do grep -qx 'Type=oneshot' "$UNITS/$name" || echo "$name"; done)
    # shellcheck disable=SC2086
    [ -z "$asked" ] || systemctl try-restart $asked
}

# Sets up the services and starts the panel. Safe to repeat: updates use it too.
configure() {
    [ -n "$address" ] || address=$(sed -n 's/^PANELKEEL_SHARED_IP=//p' $CONFIG/panelkeel.env 2>/dev/null) || :
    [ -n "$address" ] || die "the server's address is missing"
    step "Preparing users and folders" users || return 1
    for file in "$SHARE"/deploy/setup/*.sh; do
        name=$(basename "$file" .sh)
        step "Setting up ${name#*-}" part "$file" || return 1
    done
    step "Preparing the panel" self_signed || return 1
    step "Writing the settings" settings || return 1
    step "Starting the panel" start || return 1
    step "Waiting for an answer" healthy || return 1
}

# Runs an API function. Parameters come as JSON on standard input, so that no password is an argument.
api() { whmapi1 --output=json --input=json "$1"; }
worked() { grep -q '"result":1[,}]'; }
text() { printf '"%s"' "$(printf %s "$1" | sed 's/[\\"]/\\&/g')"; }
reason() { sed -n 's/.*"reason":"\(\([^"\\]\|\\.\)*\)".*/\1/p'; }

all_active() { for unit in "$@"; do systemctl is-active -q "$unit" || return 1; done; }

healthy() {
    for _ in $(seq 60); do
        # shellcheck disable=SC2046
        if all_active panelkeel-broker panelkeel-web $(units waiting) $(units behind) && echo '{}' | api version 2>/dev/null | worked &&
            fingerprint >/dev/null; then return 0; fi
        sleep 0.5
    done
    systemctl --no-pager status 'panelkeel-*' || :
    return 1
}

# Of the certificate that the panel shows right now.
fingerprint() {
    openssl s_client -connect 127.0.0.1:2087 < /dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null |
        sed -n 's/^[^=]*=//p' | grep .
}

# Documented as the default for a new server.
new_server() { echo '{"default":65}' | api setminimumpasswordstrengths | worked; }

answer() {
    what=$1; shift
    result=$(api "$@") || result=''
    if printf %s "$result" | worked; then say "$what: $(printf %s "$result" | reason)"
    else say "$what FAILED: $(printf %s "$result" | reason)" >&2; failed=1; fi
}

# The answers of an unattended installation go through the same functions as the setup guide.
apply_answers() {
    failed=0
    [ -z "$hostname" ] || answer "Host name" sethostname <<JSON
{"hostname":$(text "$hostname")}
JSON
    if [ -n "$nameserver1" ]; then
        list="\"nameserver\":$(text "$nameserver1")"
        [ -z "$nameserver2" ] || list="$list,\"nameserver2\":$(text "$nameserver2")"
        [ -z "$nameserver3" ] || list="$list,\"nameserver3\":$(text "$nameserver3")"
        [ -z "$nameserver4" ] || list="$list,\"nameserver4\":$(text "$nameserver4")"
        answer "Name servers" update_nameservers_config <<JSON
{$list}
JSON
    fi
    [ -z "$admin_password" ] || answer "Password" passwd <<JSON
{"user":"root","password":$(text "$admin_password")}
JSON
    [ "$certificates" != letsencrypt ] || answer "Certificates" set_autossl_provider <<JSON
{"provider":"LetsEncrypt","x_terms_of_service_accepted":"1"}
JSON
    return $failed
}

# A single-use address, valid for 15 minutes. It is printed and stored nowhere.
link() {
    [ -n "$address" ] || address=$(echo '{}' | api get_shared_ip | sed -n 's/.*"ip":"\([0-9.]*\)".*/\1/p')
    public=$(printf '{"ip":"%s"}' "$address" | api get_public_ip | sed -n 's/.*"public_ip":"\([0-9.]*\)".*/\1/p')
    place=${public:-$address}
    # With a certificate from an authority, only the name fits.
    if [ "$(openssl x509 -in $CONFIG/tls/panel.pem -noout -subject | sed 's/^[^=]*=//')" != \
        "$(openssl x509 -in $CONFIG/tls/panel.pem -noout -issuer | sed 's/^[^=]*=//')" ]; then place=$(uname -n); fi
    made=$(printf '{"user":"root","service":"whostmgrd","preferred_domain":"%s"}' "$place" | api create_user_session)
    url=$(printf %s "$made" | sed -n 's/.*"url":"\([^"]*\)".*/\1/p')
    [ -n "$url" ] || die "the panel gave no address: $(printf %s "$made" | reason)"
    say ""
    say "Open this address within 15 minutes. It works once and signs you in as root:"
    say ""
    say "  $url&goto_uri=/setup"
    say ""
    if [ "$place" != "$(uname -n)" ]; then
        say "Your browser will warn, because the server signed its own certificate. It is the right"
        say "one if its SHA-256 fingerprint is:"
        say "  $(fingerprint)"
    fi
    say "For a new address, run: panelkeel link"
}

list_packages() {
    if [ $KIND = rpm ]; then rpm -qa --qf '%{NAME}\n' | grep -v '^gpg-pubkey$'
    else dpkg-query -W -f '${binary:Package} ${db:Status-Status}\n' | sed -n 's/ installed$//p'; fi | sort -u
}

cmd_install() {
    yes=no answers=''
    while [ $# -gt 0 ]; do
        case $1 in
            --yes) yes=yes ;;
            --address) [ $# -ge 2 ] || die "--address needs a value"; given=$2; shift ;;
            --answers) [ $# -ge 2 ] || die "--answers needs a file"; answers=$2; yes=yes; shift ;;
            *) die "unknown option $1" ;;
        esac
        shift
    done
    root
    [ -n "$PAYLOAD_SHA256" ] || die "the package is not in this file. Use the installer panelkeel-VERSION-$ARCH.sh"
    ! installed panelkeel || [ -e $DATA/installing ] || die "the panel is already installed. Use: panelkeel update $0"
    [ -z "$answers" ] || read_answers "$answers"
    [ -z "${given:-}" ] || address=$given
    check || exit 1
    say ""
    say "The panel will install and configure these programs, with what they need:"
    say "  $NEEDED"
    confirm "Install PanelKeel $VERSION on this server?"

    install -d -m 0700 $DATA
    # First, so that this command can continue after an interruption.
    [ -e $DATA/installing ] || date > $DATA/installing
    start_log install
    [ -e $DATA/packages-before ] || list_packages > $DATA/packages-before
    # Set after the first start. The data of an earlier installation keeps its own rules.
    [ -e $DATA/state.json ] || : > $DATA/new
    if ! has_sources; then
        step "Adding the sources EPEL and CRB" add_sources || die "Details: $LOG"
        # shellcheck disable=SC2086
        missing=$(not_offered $NEEDED)
        [ -z "$missing" ] || die "the sources do not offer:$missing"
    fi
    install -d -m 0700 $DATA/package
    unpack $PACKAGE || die "this file is damaged. Download it again"
    again="Nothing is lost: solve the problem, then run this command again. Details: $LOG"
    step "Installing the package" install_package $PACKAGE || die "$again"
    configure || die "$again"
    if [ -e $DATA/new ]; then
        step "Setting the rules for passwords" new_server || die "$again"
        rm -f $DATA/new
    fi
    list_packages | comm -13 $DATA/packages-before - > $DATA/packages-added
    rm -f $DATA/packages-before $DATA/installing
    status=0
    apply_answers || status=1
    say ""
    say "PanelKeel $VERSION is installed."
    [ $status = 0 ] || say "Some of your settings were refused, see above. Change them in the setup guide."
    # An address that nobody will open is only a risk.
    [ -n "$answers" ] || link
    exit $status
}

# ---- Updating ----

verify() {
    if [ -e $KEY ]; then
        [ -e "$1.sig" ] || die "there is no signature beside the file ($2.sig)"
        openssl pkeyutl -verify -pubin -inkey $KEY -rawin -in "$1" -sigfile "$1.sig" >/dev/null 2>&1 ||
            die "the signature does not fit. The file is damaged or not from us"
        say "The signature is right."
    elif [ "$unsigned" = no ]; then
        die "this panel was built without a key, so it cannot check who made the file. If you built it yourself, add --unsigned"
    fi
}

cmd_update() {
    unsigned=no file=''
    for arg in "$@"; do
        case $arg in --unsigned) unsigned=yes ;; -*) die "unknown option $arg" ;; *) file=$arg ;; esac
    done
    root
    [ -f "$file" ] || die "name the installer file of the new version"
    installed panelkeel && [ -e $DATA/state.json ] || die "the panel is not completely installed here"
    # A copy that only root can change, so that what runs is what was checked.
    work=$(mktemp -d $DATA/update.XXXXXX)
    trap 'rm -rf "$work"' EXIT
    cp "$file" "$work/new.sh"
    [ ! -e "$file.sig" ] || cp "$file.sig" "$work/new.sh.sig"
    verify "$work/new.sh" "$file"
    sh "$work/new.sh" continue-update "$VERSION"
}

records() {
    # Names of the accounts in a state file, which the broker writes with fixed indentation.
    awk '/^  "accounts": \{$/ { on = 1; next } on && /^  \}/ { exit } on && /^    "[^"]*": \{/ { split($0, p, "\""); print p[2] }' "$1" | sort
}

keep_previous() {
    rm -rf $DATA/previous.new && install -d -m 0700 $DATA/previous.new &&
        cp -p $PACKAGE $DATA/state.json $DATA/previous.new/ &&
        say "$old" > $DATA/previous.new/version &&
        rm -rf $DATA/previous && mv $DATA/previous.new $DATA/previous
}

# Programs that the administrator registered for updates. No hook can stop one, so a problem is only in the log.
update_hooks() {
    /usr/local/cpanel/scripts/hook --category=System --event=upcp --stage="$1" >> $LOG 2>&1 || :
}

# Runs from the new file, after the old version has checked it.
continue_update() {
    root
    old=$1
    newer "$VERSION" "$old" || die "version $VERSION is not newer than $old. To go back, use: panelkeel rollback"
    [ "$(machine)" = "$ARCH" ] || die "this file is for $ARCH"
    start_log "update from $old"
    new=$(dirname "$0")/panelkeel.$KIND
    unpack "$new" || die "this file is damaged. Download it again"
    update_hooks pre
    # What sockets start goes on, because websites need it.
    # shellcheck disable=SC2046
    systemctl stop $(units alone)
    # Together with the state that belongs to it, so that both can come back.
    if ! keep_previous; then
        # shellcheck disable=SC2046
        systemctl start $(units alone) || :
        die "the old version could not be saved, for example because the disk is full. Nothing was changed"
    fi
    if step "Installing version $VERSION" install_package "$new" && configure; then
        mv "$new" $PACKAGE
        update_hooks post
        say "PanelKeel $VERSION is installed. \"panelkeel rollback\" would bring back $old."
        return 0
    fi
    say "The new version does not work here, so $old comes back." >&2
    restore || die "and that failed too. Details: $LOG"
    die "the update was undone. Details: $LOG"
}

restore() {
    # shellcheck disable=SC2046
    systemctl stop $(units alone) || :
    cp -p $DATA/previous/state.json $DATA/state.json.restore && mv $DATA/state.json.restore $DATA/state.json &&
        step "Installing version $(cat $DATA/previous/version)" install_package $DATA/previous/panelkeel.$KIND &&
        cp -p $DATA/previous/panelkeel.$KIND $PACKAGE &&
        # That version's own way to set things up.
        step "Setting it up" panelkeel configure
}

cmd_rollback() {
    yes=no lose=no
    for arg in "$@"; do
        case $arg in --yes) yes=yes ;; --lose-accounts) lose=yes ;; *) die "unknown option $arg" ;; esac
    done
    root
    [ -e $DATA/previous/version ] || die "there is no earlier version to go back to"
    records $DATA/state.json > $DATA/previous/now; records $DATA/previous/state.json > $DATA/previous/then
    changed=$(comm -3 $DATA/previous/now $DATA/previous/then | tr -d '\t' | tr '\n' ' ')
    if [ -n "$changed" ] && [ "$lose" = no ]; then
        die "accounts were created or removed since the update: $changed
The older version would not know this. Users, files and databases of new accounts would stay on the server without the
panel. Remove or save them first, or add --lose-accounts."
    fi
    say "This brings back version $(cat $DATA/previous/version) and the panel's records from $(date -r $DATA/previous/state.json '+%F %T')."
    say "Settings, packages, tokens and domains that were changed in the panel since then are forgotten."
    say "Files, databases and mail of accounts are not touched."
    confirm "Go back?"
    start_log rollback
    restore || die "the earlier version does not start. Details: $LOG"
    say "PanelKeel $(cat $DATA/previous/version) is back."
    rm -rf $DATA/previous
}

# For files that were changed or deleted by accident. Accounts and the panel's records are not touched.
cmd_repair() {
    root
    [ $# = 0 ] || die "unknown option $1"
    installed panelkeel && [ -e $DATA/state.json ] || die "the panel is not completely installed here"
    [ -e $PACKAGE ] || die "the package of this version is missing in $DATA/package"
    start_log repair
    step "Installing version $VERSION again" install_package $PACKAGE && configure ||
        die "the repair did not end. Details: $LOG"
    say "PanelKeel $VERSION is in order."
}

# ---- Removing ----

# Units with this line, and their programs, stay while there are accounts.
set_aside() {
    rm -rf $DATA/kept && install -d -m 0700 $DATA/kept/units $DATA/kept/programs || return 1
    # The restricted shell, for example, or people could not sign in any more.
    for program in $(sed -n 's/^# StaysWithAccounts: //p' "$SHARE"/deploy/setup/*.sh); do
        cp -p "/usr/libexec/panelkeel/$program" $DATA/kept/programs/ || return 1
    done
    for unit in $(grep -lx 'X-StaysWithAccounts=yes' $UNITS/panelkeel-*); do
        # What the panel had not started, nobody needs.
        ! grep -qx 'X-StartedByThePanel=yes' "$unit" || systemctl is-active -q "$(basename "$unit")" || continue
        cp -p "$unit" $DATA/kept/units/ || return 1
        for program in $(sed -n 's|^ExecStart=\(/usr/libexec/panelkeel/[^ ]*\).*|\1|p' "$unit"); do
            cp -p "$program" $DATA/kept/programs/ || return 1
        done
    done
}

bring_back() {
    install -d /usr/libexec/panelkeel || return 1
    for file in $DATA/kept/programs/*; do [ ! -e "$file" ] || cp -p "$file" /usr/libexec/panelkeel/ || return 1; done
    for file in $DATA/kept/units/*; do [ ! -e "$file" ] || cp -p "$file" /etc/systemd/system/ || return 1; done
    systemctl daemon-reload || return 1
    for file in $DATA/kept/units/*; do
        # Without this section, a socket starts it.
        [ ! -e "$file" ] || ! grep -qx '\[Install\]' "$file" || systemctl enable -q --now "$(basename "$file")" || return 1
    done
    rm -rf $DATA/kept
}

cmd_remove() {
    yes=no delete=''
    while [ $# -gt 0 ]; do
        case $1 in
            --yes) yes=yes ;;
            --delete-accounts) [ $# -ge 2 ] || die "--delete-accounts needs the names"; delete=$2; shift ;;
            *) die "unknown option $1" ;;
        esac
        shift
    done
    root
    accounts=''
    [ ! -e $DATA/state.json ] || accounts=$(records $DATA/state.json | tr '\n' ',' | sed 's/,$//')
    # Zones that belong to no account count as well: other people may depend on them.
    zones=$(ls /var/named/*.db 2>/dev/null | sed 's|.*/||; s/\.db$//' | tr '\n' ' ') || :
    if [ -n "$delete" ]; then
        [ "$(printf %s "$delete" | tr ',' '\n' | sort | tr '\n' ',' | sed 's/,$//')" = "$accounts" ] ||
            die "--delete-accounts must name every account, so that nobody is forgotten: $accounts"
        say "This removes the panel and DELETES these accounts for good, with their files, databases, mail and DNS zones:"
        say "  $accounts"
        [ "$yes" = yes ] || { printf 'Type the word delete to go on: '; read -r reply; [ "$reply" = delete ] || die "stopped, nothing was changed"; }
    elif [ -n "$accounts" ]; then
        say "This removes the panel. These accounts stay, and so do their websites, mail, databases and DNS zones:"
        say "  $accounts"
        ends=$(sed -n 's/^X-StopsWithThePanel=//p' $UNITS/panelkeel-*)
        [ -z "$ends" ] || say "This stops, because only the panel runs it: $ends"
        say "Nothing manages them afterwards, and automatic certificates end within 90 days. Installing the panel"
        say "again brings everything back, because its data stays in $DATA."
        confirm "Remove the panel?"
    elif [ -n "$zones" ]; then
        say "This removes the panel. There are no accounts, but the name server goes on answering for these zones:"
        say "  $zones"
        say "To remove everything, delete them in the panel first."
        confirm "Remove the panel?"
    else
        say "There are no accounts. This removes the panel with its packages, tokens and settings, and gives"
        say "the web, database, name and mail servers the settings of the distribution back."
        confirm "Remove the panel?"
    fi
    start_log remove
    if [ -n "$delete" ]; then
        for user in $(printf %s "$delete" | tr ',' ' '); do
            result=$(printf '{"username":"%s"}' "$user" | api removeacct) || result=''
            printf %s "$result" | worked || die "the account $user could not be deleted, so the panel stays: $(printf %s "$result" | reason)"
            say "Deleted the account $user."
        done
        accounts=''
        zones=$(ls /var/named/*.db 2>/dev/null | sed 's|.*/||; s/\.db$//' | tr '\n' ' ') || :
    fi
    # shellcheck disable=SC2046
    systemctl disable -q --now $(units alone) || :
    if [ -n "$accounts$zones" ]; then
        # First aside, because the package takes its files away.
        step "Saving what websites need" set_aside || die "Details: $LOG"
        step "Removing the package" remove_package remove || die "Details: $LOG"
        step "Starting what websites need" bring_back || die "Websites with PHP do not work now. Details: $LOG"
        say "The panel is removed. Kept and still running: $accounts $zones"
        say "These programs stay as well, because websites and accounts need them: $(ls /usr/libexec/panelkeel | tr '\n' ' ')"
        return 0
    fi
    # shellcheck disable=SC2046
    systemctl disable -q --now $(units waiting) $(units behind) $(units asked) || :
    status=0
    # The last part goes first, because it may need the ones before it.
    for name in $(ls "$SHARE/deploy/setup" | sed -n 's/\.sh$//p' | sort -r); do
        if [ ! -e "$SHARE/deploy/remove/$name.sh" ]; then
            say "Setting back ${name#*-}: this version cannot do that. Its settings stay."; status=1
        else step "Setting back ${name#*-}" part "$SHARE/deploy/remove/$name.sh" || status=1; fi
    done
    added=$(tr '\n' ' ' < $DATA/packages-added 2>/dev/null | sed 's/\(^\| \)panelkeel /\1/') || added=''
    export PANELKEEL_REMOVES=1
    step "Removing the package" remove_package purge || die "Details: $LOG"
    if [ $status = 0 ]; then
        for u in $(own_users); do userdel "$u" 2>/dev/null || :; done
        ! getent group panelkeel-accounts >/dev/null || groupdel panelkeel-accounts || :
        # A part removes its own data, so that nothing worth keeping, such as backups, goes unnoticed.
        rm -rf $DATA $CONFIG /var/log/panelkeel /var/log/panelkeel-*/
        say "The panel is removed."
        [ ! -e /etc/powerdns ] && [ ! -e /etc/pdns ] || say "The name server is switched off, because there are no zones left."
    else
        say "The panel is removed, except for the points above. Its data stays in $DATA."
    fi
    # phpMyAdmin cannot be removed after these, and apt would not ask them to wait.
    last=$(printf '%s' "$added" | tr ' ' '\n' | grep '^dbconfig-' | tr '\n' ' ') || :
    [ -z "$last" ] || added="$(printf '%s' "$added" | tr ' ' '\n' | grep -v '^dbconfig-' | tr '\n' ' ')
  apt-get purge $last"
    [ -z "$added" ] || say "The programs it had installed stay. To remove them as well, if nothing else uses them:
  $([ $KIND = rpm ] && echo dnf remove || echo apt-get purge) $added"
    return $status
}

main() {
    command=${1:-}
    [ $# = 0 ] || shift
    # Someone who starts the installer without a word wants to install.
    [ -n "$command" ] || [ -z "$PAYLOAD_SHA256" ] || command=install
    case $command in
        -*) [ -z "$PAYLOAD_SHA256" ] || [ "$command" = --help ] || { set -- "$command" "$@"; command=install; } ;;
    esac
    case $command in
        check) root; [ $# = 0 ] || [ "$1" != --address ] || address=${2:-}; check && say "This server is ready." ;;
        install) cmd_install "$@" ;;
        configure) root; start_log configure; configure ;;
        link) root; link ;;
        update) cmd_update "$@" ;;
        continue-update) continue_update "$@" ;;
        rollback) cmd_rollback "$@" ;;
        repair) cmd_repair "$@" ;;
        remove) cmd_remove "$@" ;;
        version) say "$VERSION" ;;
        '' | help | --help) usage ;;
        *) usage >&2; exit 2 ;;
    esac
}

# In one line with the end, so that a file that was cut off does nothing, and nothing after it is read as a script.
main "$@"; exit
