# Mailman 3 from the distribution, for mailing lists. PANELKEEL_MAILING_LISTS=0 leaves it out.
# Conflicts: mailman3 mailman3-full
# Packages: mailman3 dbconfig-no-thanks publicsuffix
# It takes about 400 MB of memory, so the broker starts it with the first list and stops it after the last.
# For tests only: smtp_ports as in 50-mail.sh.
. "$(dirname "$0")/../system.sh"
# AlmaLinux and Rocky Linux 10 have no package of it, and version 9 one that is made in another way.
[ "$FAMILY" = debian ] || exit 0
[ "${PANELKEEL_MAILING_LISTS:-1}" = 1 ] || exit 0
# The package starts a program with settings of its own.
[ ! -d /run/systemd/system ] || systemctl mask -q mailman3
installed mailman3 publicsuffix || needs --no-install-recommends
etc=/etc/mailman3
install -d /usr/share/panelkeel/lists
install -m 0644 deploy/lists/panelkeel_lists.py /usr/share/panelkeel/lists/
umask 077
[ -e $etc/panelkeel-key ] || openssl rand -hex 24 > $etc/panelkeel-key
# Mailman signs in to Exim as other senders do. The name is longer than any account's.
[ -e $etc/panelkeel-smtp ] || openssl rand -hex 24 > $etc/panelkeel-smtp
printf 'panelkeel-lists:{SHA256.HEX}%s::::::allow_nets=127.0.0.0/8,::1/128\n' \
    "$(printf %s "$(cat $etc/panelkeel-smtp)" | sha256sum | cut -d' ' -f1)" > /etc/panelkeel-mail/lists-login
chgrp dovecot /etc/panelkeel-mail/lists-login
chmod 0640 /etc/panelkeel-mail/lists-login
# shellcheck disable=SC2086
set -- ${smtp_ports:-25 465 587}
[ -e $etc/mailman.cfg.before-panel ] || [ ! -e $etc/mailman.cfg ] || cp -p $etc/mailman.cfg $etc/mailman.cfg.before-panel
cat > $etc/mailman.cfg.new <<CONF
# Written by the panel's setup. Changes here are overwritten.
[mailman]
site_owner: postmaster@$(uname -n)
layout: panel
# People who ask to join wait this long for an answer.
pending_request_life: 14d
[paths.panel]
var_dir: /var/lib/mailman3
log_dir: /var/log/mailman3
etc_dir: $etc
bin_dir: /usr/lib/mailman3/bin
pid_file: /run/panelkeel-lists/master.pid
[database]
class: mailman.database.sqlite.SQLiteDatabase
url: sqlite:////var/lib/mailman3/data/mailman.db
# The gunicorn file names the socket. The address here is never used.
[webservice]
hostname: 127.0.0.1
port: 1
workers: 1
show_tracebacks: no
admin_user: panelkeel
admin_pass: $(cat $etc/panelkeel-key)
configuration: $etc/panelkeel-gunicorn.cfg
[mta]
incoming: mailman.mta.null.NullMTA
lmtp_host: /run/panelkeel-lists/lmtp/sock
smtp_host: 127.0.0.1
smtp_port: $3
smtp_user: panelkeel-lists
smtp_pass: $(cat $etc/panelkeel-smtp)
# Exim's certificate may be for any name. Only root can listen on this port.
smtp_secure_mode: starttls
smtp_verify_cert: no
smtp_verify_hostname: no
[dmarc]
org_domain_data_url: file:///usr/share/publicsuffix/public_suffix_list.dat
[runner.lmtp]
class: panelkeel_lists.LMTPRunner
[runner.queues]
class: panelkeel_lists.QueuesRunner
path:
$(for runner in in pipeline out virgin command bounces retry digest task nntp archive; do printf '[runner.%s]\nstart: no\n' $runner; done)
CONF
printf '[gunicorn]\nbind: unix:/run/panelkeel-lists/rest/sock\n' > $etc/panelkeel-gunicorn.cfg
chown root:list $etc/mailman.cfg.new $etc/panelkeel-gunicorn.cfg
chmod 0640 $etc/mailman.cfg.new $etc/panelkeel-gunicorn.cfg
mv $etc/mailman.cfg.new $etc/mailman.cfg
[ -d /run/systemd/system ] || exit 0
# Dovecot knows the sign-in from now on.
systemctl reload dovecot
