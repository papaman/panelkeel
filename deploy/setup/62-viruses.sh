# ClamAV, for customers' files and for mail. Its signatures need about 1.5 GB of memory all the time,
# so a small server gets it only on request: sh /usr/share/panelkeel/deploy/setup/62-viruses.sh force
# Packages: clamav-daemon clamav-freshclam acl
# Packages(redhat): clamd clamav-freshclam acl
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
memory=$(awk '/^MemTotal/ {print int($2 / 1024)}' /proc/meminfo)
if [ "${1:-}" != force ] && [ "$memory" -lt 2800 ] && ! command -v clamd >/dev/null; then
    echo "This server has less than 3 GB of memory, so the virus scanner is not installed." >&2
    exit 0
fi
command -v clamd >/dev/null && command -v freshclam >/dev/null && command -v setfacl >/dev/null ||
    needs --no-install-recommends
if [ "$FAMILY" = redhat ]; then user=clamscan conf=/etc/clamd.d/scan.conf; else user=clamav conf=/etc/clamav/clamd.conf; fi
# Exim names the file, and the scanner opens it. The usual way is to put the scanner into Exim's group,
# but then it could read every message and the keys that sign them. This folder is enough.
if [ -x $EXIM ]; then
    install -d -o $EXIM_USER -g $EXIM_USER -m 0750 $EXIM_SPOOL/scan
    setfacl -m u:$user:x $EXIM_SPOOL
    setfacl -m u:$user:rx -d -m u:$user:rx $EXIM_SPOOL/scan
fi
keep_original $conf
if [ "$FAMILY" = redhat ]; then
    # The package lets only one group into the folder of the socket.
    printf 'd %s 0755 clamscan virusgroup -\n' "$(dirname $CLAMD_SOCKET)" > /etc/tmpfiles.d/clamd.scan.conf
    systemd-tmpfiles --create /etc/tmpfiles.d/clamd.scan.conf
fi
# Every account may ask the scanner about its own files, but not stop it or make it read files by their names.
# The panel sends the contents. A larger file than this is not scanned, and the panel says so.
sed -i -E '/^(LocalSocket|LocalSocketMode|StreamMaxLength|MaxFileSize|TCPSocket|TCPAddr|EnableShutdownCommand|EnableReloadCommand|EnableStatsCommand)[ \t]/d' $conf
cat >> $conf <<CONF
LocalSocket $CLAMD_SOCKET
LocalSocketMode 666
StreamMaxLength 25M
MaxFileSize 25M
CONF
# Older versions do not know these, and have no way to turn the commands off.
known=$(clamconf -g clamd.conf 2>/dev/null) || known=
for name in Shutdown Reload Stats; do
    case $known in *"Enable${name}Command"*) echo "Enable${name}Command no" >> $conf ;; esac
done
# There a customer can stop the scanner, so systemd starts it again.
again=/etc/systemd/system/$CLAMD_SERVICE.service.d/panelkeel.conf
case $known in
    *EnableShutdownCommand*) rm -f "$again" ;;
    *) mkdir -p "$(dirname "$again")"; printf '[Service]\nRestart=always\nRestartSec=5\n' > "$again" ;;
esac
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload
# The daemon does not start without signatures, and the first download takes some minutes.
systemctl enable -q clamav-freshclam $CLAMD_SERVICE
systemctl restart clamav-freshclam
if ls /var/lib/clamav/daily.c[vl]d >/dev/null 2>&1; then
    systemctl restart --no-block $CLAMD_SERVICE
else
    # An update can come while the first installation still waits for them.
    systemctl stop panelkeel-first-signatures 2>/dev/null || true
    systemctl reset-failed panelkeel-first-signatures 2>/dev/null || true
    # In one line: systemd keeps the command in a file and reads it again, and older versions fail there with more.
    wait='n=0; until ls /var/lib/clamav/main.c[vl]d /var/lib/clamav/daily.c[vl]d >/dev/null 2>&1; do n=$((n + 1)); [ $n -lt 360 ] || exit 1; sleep 10; done; systemctl start $service'
    systemd-run -q --no-block --unit=panelkeel-first-signatures --setenv=service=$CLAMD_SERVICE sh -c "$wait"
fi
