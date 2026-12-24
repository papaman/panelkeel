# PowerDNS without the panel's settings. Zone files that are still there stay.
. "$(dirname "$0")/../system.sh"
rm -f $NAMESERVER_CONF/panelkeel.conf /var/named/panelkeel-zones.conf
[ "$FAMILY" != redhat ] || { original /etc/pdns/pdns.conf; rmdir $NAMESERVER_CONF 2>/dev/null || :; }
rmdir /var/named 2>/dev/null || :
# With the distribution's settings it cannot start beside systemd-resolved, which is not our fault.
systemctl disable -q --now pdns
