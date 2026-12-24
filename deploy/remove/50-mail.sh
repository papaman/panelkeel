# Exim, Dovecot and SpamAssassin with the settings they had before.
. "$(dirname "$0")/../system.sh"
[ ! -e /etc/dovecot/dovecot.conf.before-panel ] || mv /etc/dovecot/dovecot.conf.before-panel /etc/dovecot/dovecot.conf
original $SPAMD_OPTIONS
# Without this file, Exim reads the one that the distribution generates.
rm -f $EXIM_CONF $SPAMD_ROOT/90-panel.cf /etc/systemd/system/exim.service.d/panelkeel.conf
if [ "$FAMILY" = redhat ]; then original $EXIM_CONF; else original /etc/default/exim4; fi
# The distribution's own settings expect IPv6, and without it in the kernel both programs would not start.
if [ ! -e /proc/net/if_inet6 ]; then
    grep -q '^listen *=' /etc/dovecot/dovecot.conf || echo 'listen = *' >> /etc/dovecot/dovecot.conf
    [ ! -e /etc/exim4/update-exim4.conf.conf ] || sed -i "s/^dc_local_interfaces='127.0.0.1 ; ::1'$/dc_local_interfaces='127.0.0.1'/" /etc/exim4/update-exim4.conf.conf
fi
# Without the panel, programs of accounts may send to other servers again.
! command -v nft >/dev/null || nft delete table inet panelkeel_smtp 2>/dev/null || :
rm -rf /etc/panelkeel-mail /etc/vfilters /etc/valiases /etc/vdomainaliases /var/spool/panelkeel-mail
rm -f /etc/userdomains /etc/localdomains /etc/secondarymx /run/panelkeel-mailroute.sock
doveconf -n >/dev/null
systemctl daemon-reload
systemctl restart $EXIM_SERVICE dovecot $SPAMD_SERVICE
