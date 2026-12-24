# Exim, Dovecot and SpamAssassin, with the settings that deploy/mail holds.
# Ports: 25 110 143 465 587 993 995
# Conflicts: exim4-base postfix sendmail-bin dovecot-core
# Packages: exim4-daemon-heavy dovecot-imapd dovecot-pop3d dovecot-lmtpd dovecot-sieve spamassassin spamd geoip-database
# Conflicts(redhat): exim postfix sendmail dovecot
# Packages(redhat): exim dovecot dovecot-pigeonhole spamassassin openssl
# StaysWithAccounts: panelkeel-verify
# For tests only: mail_listen, smtp_ports, imap_ports, mail_relay, mail_verify, mail_dns=no.
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
[ -x $EXIM ] && command -v doveadm >/dev/null && command -v spamd >/dev/null && [ -e /usr/lib/dovecot/sievec -o -e /usr/bin/sievec ] ||
    needs --no-install-recommends
if [ "$FAMILY" = redhat ]; then
    # Debian's package of the spam filter brings a user for it.
    id $SPAMD_USER >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /var/lib/spamassassin --shell /usr/sbin/nologin $SPAMD_USER
else
    # Which addresses belong to a country, for the countries that an administrator blocks.
    [ -e /usr/share/GeoIP/GeoIPv6.dat ] || get_packages --no-install-recommends geoip-database ||
        echo "geoip-database is not available: mail cannot be blocked by country"
fi
dir=/etc/panelkeel-mail
# The programs may look files up, other accounts may not list them.
install -d -o root -g $EXIM_USER -m 0751 $dir $dir/filters $dir/replies /etc/vfilters /var/spool/panelkeel-mail
install -d -o root -g $EXIM_USER -m 0750 $dir/dkim $dir/blocked-networks /etc/valiases /etc/vdomainaliases
install -d -o root -g $SPAMD_USER -m 0750 $dir/spam
install -d -m 0755 $dir/sieve
umask 027
uname -n > $dir/hostname
{
    echo "# Written by the panel's setup."
    echo "primary_hostname = $(uname -n)"
    [ -z "${mail_listen:-}" ] || echo "local_interfaces = $mail_listen"
    # Some servers have IPv6 switched off in the kernel.
    [ -e /proc/net/if_inet6 ] || echo "disable_ipv6 = true"
    # shellcheck disable=SC2086
    set -- ${smtp_ports:-25 465 587}
    echo "daemon_smtp_ports = $1 : $2 : $3"
    echo "P_PORT = $1"
    echo "tls_on_connect_ports = $2"
    # The public address may be on a router in front. Mail servers with it are this one too.
    echo "P_IP = ${address:-127.0.0.1}"
    [ -z "${address:-}" ] || echo "extra_local_interfaces = $address"
    # Everything for other servers goes to this one instead.
    [ -z "${mail_relay:-}" ] || echo "P_RELAY = $mail_relay"
    [ -z "${mail_verify:-}" ] || echo "P_VERIFY = $mail_verify"
} > $dir/server.conf
chgrp $EXIM_USER $dir/server.conf
{
    echo "# Written by the panel's setup."
    # Dovecot does not start if it cannot listen on an address, and it expects IPv6.
    [ -e /proc/net/if_inet6 ] || mail_listen=${mail_listen:-*}
    [ -z "${mail_listen:-}" ] || echo "listen = $mail_listen"
    if [ -n "${imap_ports:-}" ]; then
        # shellcheck disable=SC2086
        set -- $imap_ports
        printf 'service imap-login {\n inet_listener imap {\n port = %s\n }\n inet_listener imaps {\n port = %s\n }\n}\n' "$1" "$2"
        printf 'service pop3-login {\n inet_listener pop3 {\n port = %s\n }\n inet_listener pop3s {\n port = %s\n }\n}\n' "$3" "$4"
    fi
} > $dir/dovecot-server.conf
# Until the server has a certificate for its name: mail programs will warn about this one.
if [ ! -e $dir/tls.key ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$(uname -n)" \
        -keyout $dir/tls.key -out $dir/tls.crt 2>/dev/null
    chgrp $EXIM_USER $dir/tls.key $dir/tls.crt
    chmod 0640 $dir/tls.key
fi
# Both servers look into these files for every message, so they must exist from the start.
for f in blocked-hosts trusted-hosts blocked-domains accounts boxes uids system replies.list sni.list lists verify greylist viruses linked linked.pem; do [ -e $dir/$f ] || install -g $EXIM_USER -m 0640 /dev/null $dir/$f; done
for f in logins users webmail lists-login; do [ -e $dir/$f ] || install -g dovecot -m 0640 /dev/null $dir/$f; done
for f in userdomains localdomains secondarymx; do [ -e /etc/$f ] || install -g $EXIM_USER -m 0640 /dev/null /etc/$f; done
umask 022
[ "$FAMILY" != redhat ] || keep_original $EXIM_CONF
translated deploy/mail/exim4.conf > $EXIM_CONF.new
$EXIM -C $EXIM_CONF.new -bV >/dev/null
mv $EXIM_CONF.new $EXIM_CONF
install -m 0644 deploy/mail/spam.sieve $dir/sieve/spam.sieve
[ -e /etc/dovecot/dovecot.conf.before-panel ] || cp -p /etc/dovecot/dovecot.conf /etc/dovecot/dovecot.conf.before-panel
# Version 2.4 has other names for its settings. Later ones read the form of 2.4 as well.
case $(dovecot --version) in 2.[0-3].*) form=dovecot.conf ;; *) form=dovecot-2.4.conf ;; esac
translated deploy/mail/$form > /etc/dovecot/dovecot.conf
chmod 0644 /etc/dovecot/dovecot.conf
doveconf -n >/dev/null
sievec $dir/sieve/spam.sieve
# Each account has its own settings, which the broker writes. What spamd learns
# from one account's mail must not decide about another's, so it does not learn.
cat > $SPAMD_ROOT/90-panel.cf <<CONF
# Written by the panel's setup.
use_bayes 0
allow_user_rules 0
report_safe 0
$([ "${mail_dns:-yes}" = yes ] || echo "dns_available no")
CONF
keep_original $SPAMD_OPTIONS
# The broker writes this file with what the administrator chose.
grep -qs "Written by the panel\\." $SPAMD_OPTIONS || cat > $SPAMD_OPTIONS <<CONF
# Written by the panel's setup.
$SPAMD_VARIABLE="--max-children 5 --nouser-config --virtual-config-dir=$dir/spam/%u --username=$SPAMD_USER --listen=127.0.0.1"
PIDFILE="/run/spamd.pid"
CONF
# Held mail that is released, and mail that the panel itself sends, waits for the queue's next run.
# The first setting is for older packages, the second for those with a systemd service.
if [ "$FAMILY" = redhat ]; then
    # The package's own way is a program that goes to the background, and an hour between the runs.
    install -d /etc/systemd/system/exim.service.d
    printf '[Service]\nExecStart=\nExecStart=%s -bdf -q5m -oP %s\nExecReload=/bin/kill -HUP $MAINPID\n' $EXIM $EXIM_PID > /etc/systemd/system/exim.service.d/panelkeel.conf
    # The one that says which program sends mail.
    alternatives --set mta /usr/sbin/sendmail.exim
else
    keep_original /etc/default/exim4
    touch /etc/default/exim4
    sed -i -e "s/^QUEUEINTERVAL=.*/QUEUEINTERVAL='5m'/" -e '/^EXIMSERVICE=/d' /etc/default/exim4
    echo "EXIMSERVICE='-bdf -q5m'" >> /etc/default/exim4
fi
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload
systemctl enable -q $EXIM_SERVICE dovecot $SPAMD_SERVICE
systemctl restart $SPAMD_SERVICE dovecot $EXIM_SERVICE
