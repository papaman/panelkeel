# The places where existing tools look for the commands and the administrator's scripts.
# Every script is the same program, which goes by the name it is called with.
root=/usr/local/cpanel
umask 022
install -d -m 0755 $root $root/bin $root/scripts
link() {
    # A file that is not a link belongs to somebody else.
    if [ -e "$2" ] && [ ! -L "$2" ]; then echo "$2 exists and stays as it is" >&2; return; fi
    ln -sfn "$1" "$2"
}
# "panelkeel-scripts --list" prints these; tests/commands.sh compares them.
for name in scripts/wwwacct scripts/suspendacct scripts/unsuspendacct scripts/removeacct \
    scripts/modify_accounts scripts/modify_packages bin/backup bin/backup_restore_manager \
    scripts/enable_spf_dkim_globally bin/spf_installer scripts/update_existing_mail_quotas_for_account \
    scripts/mass_change_php_setting scripts/show_php_settings scripts/php_fpm_config \
    scripts/rebuildhttpdconf bin/rebuild_phpconf scripts/manage_greylisting scripts/modsec_vendor \
    bin/autossl_check scripts/cleandns bin/swapip scripts/transfer_accounts_as_root \
    scripts/transfer_account_as_user bin/view_transfer; do
    link /usr/libexec/panelkeel/panelkeel-scripts "$root/$name"
done
for name in apache apache_php_fpm clamd cpanel cpgreylistd cpsrvd crond dovecot exim ftpd ftpserver httpd \
    imap ipaliases lmtp mysql mysqld named nscd openssh pdns pop pop3 postgres postgresql powerdns \
    rsyslog rsyslogd spamd sshd; do
    link /usr/libexec/panelkeel/panelkeel-scripts "$root/scripts/restartsrv_$name"
done
for name in whmapi1 uapi cpapi2; do link /usr/bin/$name $root/bin/$name; done
for name in pkgacct restorepkg; do link /usr/bin/$name $root/scripts/$name; done
[ -e /scripts ] || [ -L /scripts ] || ln -s $root/scripts /scripts
