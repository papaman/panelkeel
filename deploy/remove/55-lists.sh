# Mailman with the settings of the distribution. The last list went with the last account, so no messages are lost.
. "$(dirname "$0")/../system.sh"
[ "$FAMILY" = debian ] || exit 0
for file in /etc/mailman3/mailman.cfg.before-panel; do [ ! -e $file ] || mv $file ${file%.before-panel}; done
rm -f /etc/mailman3/panelkeel-key /etc/mailman3/panelkeel-smtp /etc/mailman3/panelkeel-gunicorn.cfg
rm -rf /usr/share/panelkeel/lists
systemctl unmask -q mailman3
