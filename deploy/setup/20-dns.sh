# PowerDNS, answering for the zones that the broker writes to /var/named.
# Ports: 53
# Conflicts: pdns-server bind9 dnsmasq
# Conflicts(redhat): pdns bind dnsmasq unbound
# Packages: pdns-server pdns-backend-bind
# Packages(redhat): pdns pdns-tools
# Set "port" only for tests.
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
# The package starts the server before it has our settings. On Ubuntu that start
# fails, because systemd-resolved holds port 53 on 127.0.0.53. The restart below counts.
command -v pdns_server >/dev/null && [ -d $NAMESERVER_CONF ] || needs
if [ "$FAMILY" = redhat ]; then
    # Its settings are in one file, which names no folder for more.
    install -d -o root -g pdns -m 0750 $NAMESERVER_CONF
    if ! grep -q '^include-dir=' /etc/pdns/pdns.conf; then
        keep_original /etc/pdns/pdns.conf
        echo "include-dir=$NAMESERVER_CONF" >> /etc/pdns/pdns.conf
    fi
fi
# A server behind address translation does not have its public address itself.
listen=$address
if ! ip -o addr show | grep -qF "inet $address/"; then
    listen=$(ip route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
fi
install -d -o root -g pdns -m 0750 /var/named
[ -e /var/named/panelkeel-zones.conf ] || : > /var/named/panelkeel-zones.conf
umask 022
cat > $NAMESERVER_CONF/panelkeel.conf <<CONF
# Written by the panel's setup.
# Only this address: systemd-resolved may hold port 53 on 127.0.0.53.
local-address=$listen
local-port=${port:-53}
bind-config=/var/named/panelkeel-zones.conf
# Nobody may copy whole zones, not even the accounts on this server. A partner
# server needs a key, which the panel writes into the key database.
allow-axfr-ips=
version-string=anonymous
# Zones that come and go are known at once.
zone-cache-refresh-interval=0
CONF
[ -d /run/systemd/system ] || exit 0
systemctl enable -q pdns
systemctl restart pdns
