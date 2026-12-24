# Pure-FTPd, with a service of our own: the package's would let every system user in.
# Ports: 21
# Conflicts: pure-ftpd vsftpd proftpd-core
# Conflicts(redhat): pure-ftpd vsftpd proftpd
# Packages: pure-ftpd
# Packages(redhat): pure-ftpd
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
command -v pure-ftpd >/dev/null || needs --no-install-recommends
install -d /etc/panelkeel
if [ ! -e /etc/panelkeel/ftp.pem ]; then
    # Until the server has a certificate for its name: programs will warn about this one.
    (umask 077 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$(uname -n)" \
        -keyout /etc/panelkeel/ftp.pem -out /etc/panelkeel/ftp.crt 2>/dev/null &&
        cat /etc/panelkeel/ftp.crt >> /etc/panelkeel/ftp.pem && rm /etc/panelkeel/ftp.crt)
fi
# The server keeps the file open, so the log is copied and emptied instead of renamed.
if [ -d /etc/logrotate.d ]; then
    cat > /etc/logrotate.d/panelkeel-ftp <<'END'
/var/log/panelkeel-ftp/transfers.log {
    daily
    rotate 30
    copytruncate
    compress
    missingok
    notifempty
}
END
fi
[ -d /run/systemd/system ] || exit 0
# "disable --now" would leave it running, because it has an old start script instead of a unit.
systemctl -q stop pure-ftpd
systemctl -q disable pure-ftpd 2>/dev/null || :
systemctl -q mask pure-ftpd
