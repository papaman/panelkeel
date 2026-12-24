# What differs between Linux distributions, for the scripts in deploy. Names and places are in
# systems/*.conf, which the programs read too (crates/places). A script begins with
#   . "$(dirname "$0")/../system.sh"; [ -n "$FAMILY" ] || exit 0
# The installer carries a copy of the first part, because it runs before these files are there.

# The same rule is in crates/places. Empty where neither of the two package managers is.
# deploy/package.sh sets PANELKEEL_FAMILY, because it can build for another system.
FAMILY=${PANELKEEL_FAMILY:-}
# shellcheck disable=SC1091
[ -n "$FAMILY" ] || case " $( (. /etc/os-release && echo "$ID ${ID_LIKE:-}") 2>/dev/null) " in
    *' rhel '* | *' fedora '*) ! command -v dnf >/dev/null || FAMILY=redhat ;;
    *) ! command -v apt-get >/dev/null || FAMILY=debian ;;
esac

# Whether all these packages are installed.
installed() {
    for package in "$@"; do
        case $FAMILY in
            debian) [ "$(dpkg-query -W -f '${db:Status-Status}' "$package" 2>/dev/null)" = installed ] || return 1 ;;
            redhat) rpm -q --quiet "$package" || return 1 ;;
        esac
    done
}

# Installs packages. Nobody is asked, and another run of the package manager is waited for.
get_packages() {
    case $FAMILY in
        debian) DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=600 "$@" ;;
        # A package that is there would be updated otherwise.
        redhat)
            missing=''
            for package in "$@"; do installed "$package" || missing="$missing $package"; done
            # shellcheck disable=SC2086
            [ -z "$missing" ] || dnf install -y -q --setopt=install_weak_deps=False $missing ;;
    esac >/dev/null
}
# ---- The installer's copy ends here ----

SYSTEMS_FOLDER=${SYSTEMS_FOLDER:-$(dirname "$0")/../systems}
[ -z "$FAMILY" ] || . "$SYSTEMS_FOLDER/$FAMILY.conf"

# Installs what the first lines of the running script name: "# Packages:" on Debian and its
# relatives, "# Packages(redhat):" on the others. Options are for apt only.
needs() {
    case $FAMILY in debian) list=Packages ;; *) list="Packages($FAMILY)"; set -- ;; esac
    # shellcheck disable=SC2046
    get_packages "$@" $(sed -n "s/^# $list: //p" "$0")
}

# The file $1 with this system's names and places instead of Debian's, in which all files are written.
translated() {
    [ "$FAMILY" != debian ] || { cat "$1"; return; }
    script=''
    for key in APACHE_LOGS APACHE_USER CLAMD_SOCKET EXIM_LOGS EXIM_USER; do
        old=$(sed -n "s/^$key=//p" "$SYSTEMS_FOLDER/debian.conf")
        eval "new=\$$key"
        script="$script;s|$old|$new|g"
    done
    sed "${script#;}" "$1"
}

# Switches modules of Apache on that the panel needs.
apache_modules() {
    if [ "$FAMILY" = debian ]; then a2enmod -q "$@"; return; fi
    # They are all there and on, see 10-web.sh. An error here is better than one in a website's settings.
    loaded=$(httpd -M 2>&1) || { echo "$loaded" >&2; return 1; }
    for module in "$@"; do
        case $loaded in *" ${module}_module "*) ;; *) echo "Apache has no module $module" >&2; return 1 ;; esac
    done
}

# Keeps the distribution's file $1 beside it, once.
keep_original() { [ ! -e "$1" ] || [ -e "$1.before-panel" ] || cp -p "$1" "$1.before-panel"; }
# And brings it back.
original() { [ ! -e "$1.before-panel" ] || mv "$1.before-panel" "$1"; }
