# Pure-FTPd as the distribution brings it, but switched off: it would let every user of the system in.
rm -f /etc/panelkeel/ftp.pem /etc/logrotate.d/panelkeel-ftp
rm -rf /var/log/panelkeel-ftp
systemctl unmask -q pure-ftpd
