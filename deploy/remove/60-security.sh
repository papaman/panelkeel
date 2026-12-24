# Signing in, the shell and Apache's firewall without the panel.
. "$(dirname "$0")/../system.sh"
if [ -e /etc/pam.d/sshd.before-panel ]; then mv /etc/pam.d/sshd.before-panel /etc/pam.d/sshd; fi
rm -f /etc/ssh/sshd_config.d/00-panelkeel.conf /etc/ssh/sshd_config.d/01-panelkeel-passwords.conf /etc/security/limits.d/90-panelkeel.conf
if command -v sshd >/dev/null; then mkdir -p /run/sshd; sshd -t; fi
sed -i '\|^/usr/libexec/panelkeel/jailshell$|d' /etc/shells
if [ -e /etc/apparmor.d/panelkeel-jailshell ]; then
    [ ! -d /sys/kernel/security/apparmor ] || apparmor_parser -R /etc/apparmor.d/panelkeel-jailshell || :
    rm -f /etc/apparmor.d/panelkeel-jailshell
fi
conf=/etc/apache2/mods-available/security2.conf
[ "$FAMILY" != redhat ] || conf=$APACHE_CONF/mod_security.conf
if [ -e $conf.before-panel ]; then
    [ "$FAMILY" = redhat ] || a2dismod -q security2
    mv $conf.before-panel $conf
fi
rm -rf /etc/panelkeel-waf
rm -f /etc/panelkeel-mail/dovecot-guard.conf
for table in panelkeel_guard panelkeel_access; do ! command -v nft >/dev/null || nft delete table inet $table 2>/dev/null || :; done
# Compilers and traceroute for everybody again.
if command -v dpkg-statoverride >/dev/null; then
    dpkg-statoverride --list | while read -r user group mode file; do
        case "$user $group $mode $file" in
            "root panelkeel-compilers "* | "root root 0700 /usr/"*bin/*trace* | "root root 700 /usr/"*bin/*trace* | "root root "*700" /usr/bin/mtr") ;;
            *) continue ;;
        esac
        dpkg-statoverride --remove "$file" >/dev/null
        [ ! -e "$file" ] || { chown root:root "$file"; chmod 0755 "$file"; }
    done
fi
! getent group panelkeel-compilers >/dev/null || groupdel panelkeel-compilers
$APACHE_CONTROL configtest
systemctl restart $APACHE_SERVICE
! systemctl is-active -q $SSH_SERVICE || systemctl reload $SSH_SERVICE
