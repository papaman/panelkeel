# The name server without signing keys and partner servers. No zone is left that needs them.
. "$(dirname "$0")/../system.sh"
rm -f $NAMESERVER_CONF/panelkeel-keys.conf
rm -rf /var/lib/panelkeel-dns
