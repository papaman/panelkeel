# The user of the program that carries backups to other servers, and what that program runs.
# Packages: curl openssh-client tar ca-certificates
# Packages(redhat): curl openssh-clients tar ca-certificates
. "$(dirname "$0")/../system.sh"
id panelkeel-transport >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-transport
[ -z "$FAMILY" ] || needs
