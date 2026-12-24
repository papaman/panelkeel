#!/bin/bash
# The tests are written with Debian's names. This makes a copy of them with the names of this system,
# and runs one from there: PANELKEEL_E2E=1 tests/translated.sh security.sh target/release
# On Debian and its relatives it runs the test as it is.
set -euo pipefail
top=$(realpath "$(dirname "$0")/..") test=$1; shift
family=$(sh -c '. "$1/deploy/system.sh"; echo $FAMILY' "$top/deploy/setup/x" "$top")
[ "$family" = redhat ] || exec "$top/tests/$test" "$@"
[ $# = 0 ] || set -- "$(realpath "$1")" "${@:2}"
copy=$(mktemp -d /srv/panelkeel-tests.XXXXXX); trap 'rm -rf "$copy"' EXIT
chmod 755 "$copy"; cp -r "$top/tests" "$copy/tests"
for f in "$top"/*; do [ "$(basename "$f")" = tests ] || ln -s "$f" "$copy/"; done
rm "$copy/deploy"; cp -r "$top/deploy" "$copy/deploy"
python3 -I - "$top/deploy/systems" "$copy/tests" <<'P'
import pathlib, re, sys
def read(name):
    lines = pathlib.Path(sys.argv[1], name + ".conf").read_text().splitlines()
    return dict(l.split("=", 1) for l in lines if l and l[0] != "#")
old, new = read("debian"), read("redhat")
# The first two are the names of commands too, so only `systemctl` gets the new ones. The third is no name.
words = {old[k]: new[k] for k in old if old[k] != new[k] and k not in ("SSH_SERVICE", "SPAMD_SERVICE", "FTP_FOLDERS")}
words.update({
    "/etc/apache2/mods-available/security2.conf": "/etc/httpd/conf.d/mod_security.conf",
    "/etc/php/*/fpm/pool.d": "/etc/php-fpm.d", "/etc/php/*/fpm/conf.d": "/etc/php.d",
    "/usr/sbin/apache2": "/usr/sbin/httpd", "OPTIONS;": "SPAMDOPTIONS;", "$OPTIONS)": "$SPAMDOPTIONS)",
    "php8.3-fpm": "php-fpm", "php-fpm8.3": "php-fpm", "/etc/powerdns": "/etc/pdns",
    "/etc/clamav/clamd.conf": "/etc/clamd.d/scan.conf", "/run/clamav": "/run/clamd.scan", "-o clamav -g clamav": "-o clamscan -g virusgroup",
})
# The longest first, and only whole words.
pattern = re.compile(r"(?<![\w.-])(" + "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True)) + r")(?![\w-])(?!\.sh)")
for file in pathlib.Path(sys.argv[2]).iterdir():
    if file.suffix in (".sh", ".mjs", ".py"):
        lines = pattern.sub(lambda m: words[m[1]], file.read_text()).split("\n")
        for i, line in enumerate(lines):
            if "systemctl" in line:
                for k in ("SSH_SERVICE", "SPAMD_SERVICE"):
                    line = re.sub(rf"(?<=[ ]){old[k]}(?=[ );]|$)", new[k], line)
                lines[i] = line
        file.write_text("\n".join(lines))
P
# The units too, as the package has them.
sh -c '. "$1/deploy/system.sh"; for f in "$2"/deploy/*.service "$2"/deploy/*.socket; do
    t=$(translated "$f"); printf "%s\n" "$t" > "$f"; done' "$top/deploy/setup/x" "$top" "$copy"
finish() {
    [ ! -e $exim.distribution ] || mv $exim.distribution $exim
    [ ! -e "$copy/apachectl" ] || umount /usr/sbin/apachectl
    rm -rf "$copy"
}
trap finish EXIT
# Debian's package brings no such file, so the tests take one for somebody's settings.
exim=/etc/exim/exim.conf
if [[ $(rpm -V exim 2>/dev/null) == *$exim* ]]; then echo "$exim was changed" >&2; exit 1; fi
if [ -e $exim ] && [ ! -e $exim.before-panel ]; then mv $exim $exim.distribution; fi
# Many tests start the services themselves. Here this program would only ask systemd.
if [ ! -d /run/systemd/system ]; then
    printf '%s\n' '#!/bin/sh' '[ "$1" != -k ] || shift' 'case $1 in configtest | -t) exec httpd -t ;; -*) exec httpd "$@" ;; *) exec httpd -k "$1" ;; esac' > "$copy/apachectl"
    chmod 755 "$copy/apachectl"; mount --bind "$copy/apachectl" /usr/sbin/apachectl
    install -d /run/php-fpm
fi
"$copy/tests/$test" "$@"
