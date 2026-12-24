# ClamAV with the settings it had before.
. "$(dirname "$0")/../system.sh"
conf=/etc/clamav/clamd.conf
[ "$FAMILY" != redhat ] || conf=/etc/clamd.d/scan.conf
[ -e $conf.before-panel ] || exit 0
mv $conf.before-panel $conf
systemctl stop panelkeel-first-signatures 2>/dev/null || :
for dir in $EXIM_SPOOL/scan $EXIM_SPOOL; do [ ! -d $dir ] || ! command -v setfacl >/dev/null || setfacl -b $dir; done
rm -f /etc/tmpfiles.d/clamd.scan.conf /etc/systemd/system/$CLAMD_SERVICE.service.d/panelkeel.conf
rmdir /etc/systemd/system/$CLAMD_SERVICE.service.d 2>/dev/null || :
systemctl daemon-reload
systemctl try-restart $CLAMD_SERVICE
