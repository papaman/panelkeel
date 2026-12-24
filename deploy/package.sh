#!/bin/sh
# Builds the package and the installer file from a release build. Nothing is uploaded.
#   PANELKEEL_VERSION=0.1.0 cargo build --release && PANELKEEL_VERSION=0.1.0 deploy/package.sh
# PANELKEEL_SIGNING_KEY names a file with an Ed25519 key, made once with
#   openssl genpkey -algorithm ed25519 -out release.key
# Keep it off the build machine's disk and out of the repository. Servers then
# accept only updates that this key signed. Without it, the build is unsigned.
# PANELKEEL_RELEASES is the https address where new versions will be announced, see deploy/releases.sh.
# Without it, servers are updated only with the command "panelkeel update FILE".
# PANELKEEL_FAMILY=redhat makes them for AlmaLinux and Rocky Linux. That needs rpmbuild, which other systems have too.
# Build the programs on AlmaLinux 9: they then run on every supported system, because its C library is the oldest.
set -eu
umask 022
cd "$(dirname "$0")/.."
version=${PANELKEEL_VERSION:-$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)}
built=${1:-target/release}
PANELKEEL_FAMILY=${PANELKEEL_FAMILY:-debian} SYSTEMS_FOLDER=deploy/systems
. deploy/system.sh
kind=deb arch=$(uname -m)
[ $FAMILY = redhat ] && kind=rpm || case $arch in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
out=target/package
# All programs of the workspace. Those called panelkeel-NAME are for the panel itself,
# except the commands for the log and for backups. The others are commands, except the
# restricted shell, which belongs to nobody's path.
all=$(cargo metadata --no-deps --offline --format-version 1 | python3 -I -c '
import json, sys
print(*sorted({t["name"] for p in json.load(sys.stdin)["packages"] for t in p["targets"] if "bin" in t["kind"]}))')
# "# Ports: 80 443" and so on, from the first lines of the parts' scripts.
# A line for another family says so: "# Packages(redhat): httpd".
collect() { cat deploy/setup/*.sh | sed -n "s/^# $1: //p" | tr ' ' '\n' | sort -un | tr '\n' ' ' | sed 's/ $//'; }
collect_names() { cat deploy/setup/*.sh | sed -n "s/^# $1$([ $FAMILY = debian ] || echo "($FAMILY)"): //p" | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//'; }
# The broker writes its version into the state file, and an update compares both.
grep -qF "$version" "$built/panelkeel-broker" || { echo "build with PANELKEEL_VERSION=$version first" >&2; exit 1; }
rm -rf $out; mkdir -p $out
root=$out/root
install -d $root/usr/libexec/panelkeel $root/usr/bin $root/usr/sbin $root/usr/share/panelkeel/deploy \
    $root/usr/lib/systemd/system $root/usr/share/doc/panelkeel
for p in $all; do
    case $p in panelkeel-log | panelkeel-backup) to=$root/usr/bin ;; panelkeel-* | jailshell) to=$root/usr/libexec/panelkeel ;; *) to=$root/usr/bin ;; esac
    install -m 0755 "$built/$p" $to/
done
# Files that a program reads while it runs.
for folder in crates/*/files; do
    to=$root/usr/libexec/panelkeel/$(basename "$(dirname "$folder")")
    install -d "$to"; install -m 0644 "$folder"/* "$to/"
done
for unit in deploy/panelkeel-*.service deploy/panelkeel-*.timer deploy/panelkeel-*.socket; do
    [ ! -e "$unit" ] || translated "$unit" > $root/usr/lib/systemd/system/$(basename "$unit")
done
chmod 0644 $root/usr/lib/systemd/system/*
install -m 0644 LICENSE $root/usr/share/doc/panelkeel/copyright
# Everything else in deploy, because the parts' scripts read their files there.
cp -r deploy/. $root/usr/share/panelkeel/deploy/
rm -f $root/usr/share/panelkeel/deploy/*.service $root/usr/share/panelkeel/deploy/*.timer $root/usr/share/panelkeel/deploy/*.socket \
    $root/usr/share/panelkeel/deploy/install.sh $root/usr/share/panelkeel/deploy/package.sh $root/usr/share/panelkeel/deploy/releases.sh $root/usr/share/panelkeel/deploy/panelkeel.sh
install -m 0755 deploy/security/panelkeel-rescue $root/usr/sbin/
install -d $root/usr/share/panelkeel/integrations
cp -r integrations/php $root/usr/share/panelkeel/integrations/
find $root/usr/share/panelkeel -type d -exec chmod 0755 {} + -o -type f -exec chmod 0644 {} +
if [ -n "${PANELKEEL_SIGNING_KEY:-}" ]; then
    openssl pkey -in "$PANELKEEL_SIGNING_KEY" -pubout -out $root/usr/share/panelkeel/release-key.pem
fi
if [ -n "${PANELKEEL_RELEASES:-}" ]; then
    case $PANELKEEL_RELEASES in https://*) ;; *) echo "PANELKEEL_RELEASES must begin with https://" >&2; exit 1 ;; esac
    [ -n "${PANELKEEL_SIGNING_KEY:-}" ] || { echo "updates from an address need a key: PANELKEEL_SIGNING_KEY" >&2; exit 1; }
    echo "$PANELKEEL_RELEASES" > $root/usr/share/panelkeel/release-address
fi
sed '/^# ---- The installer.s copy ends here/,$d' deploy/system.sh > $out/system.sh
script() { sed -e "/^# @SYSTEM@\$/{r $out/system.sh" -e 'd;}' deploy/panelkeel.sh | sed "s/@VERSION@/$version/; s/@ARCH@/$arch/; s/@KIND@/$kind/; s/@PAYLOAD_SHA256@/$1/
    s/@PORTS@/$(collect Ports)/; s/@CONFLICTS@/$(collect_names Conflicts)/; s/@NEEDED@/$(collect_names Packages)/"; }
script '' > $root/usr/sbin/panelkeel; chmod 0755 $root/usr/sbin/panelkeel

if [ $kind = deb ]; then
install -d $root/DEBIAN
install -d $out/debian; printf 'Source: panelkeel\n\nPackage: panelkeel\nArchitecture: any\n' > $out/debian/control
libraries=$(cd $out && find root/usr/libexec root/usr/bin -type f -exec printf ' -e%s' {} + | xargs dpkg-shlibdeps -O 2>/dev/null | sed -n 's/^shlibs:Depends=//p')
cat > $root/DEBIAN/control <<CONTROL
Package: panelkeel
Version: $version
Architecture: $arch
Maintainer: PanelKeel <noreply@panelkeel.invalid>
Installed-Size: $(du -sk $root/usr | cut -f 1)
Depends: $libraries, openssl, ca-certificates, iproute2, systemd
Section: admin
Priority: optional
Description: open source hosting panel
 Accounts, websites, mail, DNS and databases, with the APIs that billing
 systems already use. Set up with the command "panelkeel".
CONTROL
# The package only brings files. "panelkeel" configures the services, because dpkg's lock is not held then.
cat > $root/DEBIAN/prerm <<'PRERM'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
    for unit in /usr/lib/systemd/system/panelkeel-*; do
        case $unit in *@.*) ;; *) systemctl disable -q --now "$(basename "$unit")" || true ;; esac
    done
fi
PRERM
cat > $root/DEBIAN/postrm <<'POSTRM'
#!/bin/sh
set -e
[ ! -d /run/systemd/system ] || systemctl daemon-reload || true
# Also after "purge": Apache reads its certificates there, and the accounts are still on the server.
# "panelkeel remove" says itself what it keeps.
if [ "$1" = purge ] && [ -e /var/lib/panelkeel/state.json ] && [ -z "${PANELKEEL_REMOVES:-}" ]; then
    echo "The panel's records and certificates stay in /var/lib/panelkeel."
fi
POSTRM
cat > $root/DEBIAN/postinst <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = configure ] && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    # Not a running job: it may be the one that installs this package.
    for unit in $(systemctl list-units --plain --no-legend --state=active 'panelkeel-*.service' | cut -d ' ' -f 1); do
        case $unit in panelkeel-software@*) ;; *) systemctl try-restart "$unit" || true ;; esac
    done
fi
POSTINST
chmod 0755 $root/DEBIAN/prerm $root/DEBIAN/postrm $root/DEBIAN/postinst
package=$out/panelkeel_${version}_$arch.deb
dpkg-deb --root-owner-group -Zxz -z"${PANELKEEL_COMPRESSION:-6}" --build $root "$package" >/dev/null
else
# The newest version of the C library that a program asks for.
library=$(find $root/usr/libexec $root/usr/bin -type f -exec objdump -T {} + 2>/dev/null | grep -o 'GLIBC_[0-9.]*' | sed 's/^GLIBC_//' | sort -uV | tail -n 1)
[ -n "$library" ] || { echo "objdump says nothing about the programs" >&2; exit 1; }
{
    cat <<SPEC
%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}
%global _binary_payload w${PANELKEEL_COMPRESSION:-6}.xzdio
Name: panelkeel
Version: $version
Release: 1
Summary: open source hosting panel
License: $(sed -n 's/^license = "\(.*\)"/\1/p' Cargo.toml)
AutoReqProv: no
Requires: glibc >= $library
Requires: libgcc
Requires: openssl
Requires: ca-certificates
Requires: iproute
Requires: systemd
%description
Accounts, websites, mail, DNS and databases, with the APIs that billing
systems already use. Set up with the command "panelkeel".
%install
cp -a $PWD/$root/. %{buildroot}/
SPEC
    # The same as for Debian, where the reasons are written. The number is that of the versions left afterwards.
    cat <<'SPEC'
%post
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
    for unit in $(systemctl list-units --plain --no-legend --state=active 'panelkeel-*.service' | cut -d ' ' -f 1); do
        case $unit in panelkeel-software@*) ;; *) systemctl try-restart "$unit" || : ;; esac
    done
fi
%preun
if [ "$1" = 0 ] && [ -d /run/systemd/system ]; then
    for unit in /usr/lib/systemd/system/panelkeel-*; do
        case $unit in *@.*) ;; *) systemctl disable -q --now "$(basename "$unit")" || : ;; esac
    done
fi
%postun
[ ! -d /run/systemd/system ] || systemctl daemon-reload || :
if [ "$1" = 0 ] && [ -e /var/lib/panelkeel/state.json ] && [ -z "${PANELKEEL_REMOVES:-}" ]; then
    echo "The panel's records and certificates stay in /var/lib/panelkeel."
fi
%files
%defattr(-,root,root,-)
SPEC
    (cd $root && find usr/libexec/panelkeel usr/share/panelkeel usr/share/doc/panelkeel -type d -printf '%%dir "/%p"\n' && find . -type f -printf '"/%P"\n')
} > $out/panelkeel.spec
rpmbuild -bb --quiet --target "$arch" --define "_topdir $PWD/$out/rpm" $out/panelkeel.spec
package=$out/panelkeel-$version-1.$arch.rpm
mv $out/rpm/RPMS/"$arch"/*.rpm "$package"
fi
installer=$out/panelkeel-$version-$arch.sh
{ script "$(sha256sum < "$package" | cut -d ' ' -f 1)"; echo __PACKAGE__; cat "$package"; } > "$installer"
rm -rf $root $out/debian $out/rpm $out/panelkeel.spec $out/system.sh
if [ -n "${PANELKEEL_SIGNING_KEY:-}" ]; then
    openssl pkeyutl -sign -inkey "$PANELKEEL_SIGNING_KEY" -rawin -in "$installer" -out "$installer.sig"
else
    echo "unsigned: for tests only" >&2
fi
(cd $out && sha256sum panelkeel*) | tee $out/SHA256SUMS
