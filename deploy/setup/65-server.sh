# What the server's own part needs: the view of the network for the broker, and additional addresses.
# Packages: iproute2
# Packages(redhat): iproute cronie logrotate quota acl hostname
. "$(dirname "$0")/../system.sh"
# The program itself is installed with the others.
install -d -m 0755 /etc/panelkeel
[ -e /etc/panelkeel/addresses.batch ] || install -m 0644 /dev/null /etc/panelkeel/addresses.batch
[ "$FAMILY" != redhat ] || { needs; systemctl enable -q --now crond; }
command -v ip >/dev/null || needs --no-install-recommends
