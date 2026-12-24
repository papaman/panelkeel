# Protection of sign-ins, the customers' shell, and the web application firewall.
# Ports: 579
# Packages: bubblewrap nftables libapache2-mod-security2 modsecurity-crs
# Packages(redhat): bubblewrap nftables mod_security mod_security_crs
# StaysWithAccounts: jailshell
# For tests only: policy_port.
. "$(dirname "$0")/../system.sh"
dir=deploy/security
getent group panelkeel-accounts >/dev/null || groupadd --system panelkeel-accounts
id panelkeel-guard >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-guard
install -d /etc/panelkeel /usr/libexec/panelkeel
grep -qx /usr/libexec/panelkeel/jailshell /etc/shells || echo /usr/libexec/panelkeel/jailshell >> /etc/shells
[ -z "$FAMILY" ] || needs --no-install-recommends

# Dovecot asks the panel before each sign-in. The key keeps accounts from asking, or from telling lies.
if [ ! -s /etc/panelkeel/policy.key ]; then
    (umask 077; od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > /etc/panelkeel/policy.key)
fi
chgrp panelkeel-guard /etc/panelkeel/policy.key
chmod 0640 /etc/panelkeel/policy.key
if [ -d /etc/panelkeel-mail ]; then
    (
        umask 077
        cat > /etc/panelkeel-mail/dovecot-guard.conf.new <<CONF
# Written by the panel's setup. Only for root, because of the key.
auth_policy_server_url = http://127.0.0.1:${policy_port:-579}/
auth_policy_server_api_header = X-PanelKeel-Key: $(cat /etc/panelkeel/policy.key)
$(case $(dovecot --version) in 2.[0-3].*) echo "auth_policy_server_timeout_msecs = 2000" ;; *) echo "# It waits 2 seconds for an answer without being told." ;; esac)
auth_policy_hash_nonce = $(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
auth_policy_hash_truncate = 32
auth_policy_check_before_auth = yes
auth_policy_check_after_auth = no
auth_policy_report_after_auth = yes
CONF
        mv /etc/panelkeel-mail/dovecot-guard.conf.new /etc/panelkeel-mail/dovecot-guard.conf
    )
    doveconf -n >/dev/null
fi

# SSH. The setup never leaves a server that nobody can sign in to: PAM goes on
# if the new line fails in any way, and sshd tests its file first.
if [ -d /etc/ssh/sshd_config.d ]; then
    file=/etc/ssh/sshd_config.d/00-panelkeel.conf
    install -m 0644 $dir/sshd.conf $file
    mkdir -p /run/sshd
    # Newer versions shut out addresses by themselves for some minutes. The panel does that already, and
    # an administrator who lifts its block must not meet another one. Before the "Match" line.
    ! sshd -T 2>/dev/null | grep -q '^persourcepenalties ' || sed -i '/^UseDNS /a PerSourcePenalties no' $file
    if ! sshd -t; then rm -f $file; echo "sshd does not accept the panel's settings, so they are not used" >&2; exit 1; fi
fi
# Debian's file and that of the others.
if grep -qE '^(@include common-auth|auth +substack +password-auth)' /etc/pam.d/sshd 2>/dev/null && ! grep -q panelkeel-login-guard /etc/pam.d/sshd; then
    cp -p /etc/pam.d/sshd /etc/pam.d/sshd.before-panel
    awk -v guard=/usr/libexec/panelkeel/panelkeel-login-guard '
        /^@include common-auth/ || /^auth +substack +password-auth/ {
            print "# The panel: success means that too many sign-ins failed. Every other result goes on."
            print "auth [success=ignore default=1] pam_exec.so quiet expose_authtok " guard " begin"
            print "auth requisite pam_deny.so"
        }
        { print }
        /^@include common-account/ || /^account +include +password-auth/ { print "account optional pam_exec.so quiet " guard " succeeded" }
    ' /etc/pam.d/sshd.before-panel > /etc/pam.d/sshd.new
    chmod 0644 /etc/pam.d/sshd.new
    mv /etc/pam.d/sshd.new /etc/pam.d/sshd
fi

if [ -d /etc/apparmor.d/abi ] && [ -e /etc/apparmor.d/abi/4.0 ]; then
    install -m 0644 $dir/apparmor-jailshell /etc/apparmor.d/panelkeel-jailshell
    [ ! -d /sys/kernel/security/apparmor ] || apparmor_parser -r /etc/apparmor.d/panelkeel-jailshell
fi

# ModSecurity. What the panel decides is in panel.conf, which the broker writes.
case $FAMILY in
    debian) conf=/etc/apache2/mods-available/security2.conf ;;
    redhat) conf=$APACHE_CONF/mod_security.conf ;;
    *) conf=/nonexistent ;;
esac
if [ -e $conf ]; then
    install -d /etc/panelkeel-waf
    translated deploy/waf/base.conf > /etc/panelkeel-waf/base.conf
    # Some packages do not bring this table. The rules read addresses without it as well.
    [ -e /etc/modsecurity/unicode.mapping ] || sed -i '/^SecUnicodeMapFile /d' /etc/panelkeel-waf/base.conf
    [ -d /var/cache/modsecurity ] || sed -i 's|/var/cache/modsecurity|/var/lib/mod_security|' /etc/panelkeel-waf/base.conf
    keep_original $conf
    install -m 0644 $dir/security2.conf $conf
    apache_modules security2 unique_id
    if ! $APACHE_CONTROL -t 2>/dev/null; then
        $APACHE_CONTROL -t >&2 || true
        cp -p $conf.before-panel $conf
        [ "$FAMILY" != debian ] || a2dismod -q security2
        echo "Apache does not accept ModSecurity's settings, so it stays off" >&2
        exit 1
    fi
fi
[ -d /run/systemd/system ] || exit 0
[ -n "$FAMILY" ] || exit 0
! systemctl is-active -q $SSH_SERVICE || systemctl reload $SSH_SERVICE
! systemctl is-active -q $APACHE_SERVICE || systemctl restart $APACHE_SERVICE
# From now on it asks panelkeel-guard, and lets people in while that does not run.
! systemctl is-active -q dovecot || systemctl reload dovecot
