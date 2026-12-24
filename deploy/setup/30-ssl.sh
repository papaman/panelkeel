# HTTPS for websites, and the user of the program that requests certificates.
# Packages: openssl ca-certificates
# Packages(redhat): openssl ca-certificates mod_ssl
. "$(dirname "$0")/../system.sh"
id panelkeel-autossl >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-autossl
install -d /etc/panelkeel
# Nothing contacts an authority until its address is given here, by whoever accepted its terms.
if [ -n "${ACME_DIRECTORY:-}" ]; then
    [ "${ACME_TERMS:-}" = accepted ] || { echo "read the authority's terms of service, then set ACME_TERMS=accepted" >&2; exit 1; }
    printf 'PANELKEEL_ACME_DIRECTORY=%s\nPANELKEEL_ACME_TERMS=accepted\nPANELKEEL_ACME_CONTACT=%s\n' \
        "$ACME_DIRECTORY" "${ACME_CONTACT:-}" > /etc/panelkeel/autossl.env
fi
[ -n "$FAMILY" ] || exit 0
needs
apache_modules ssl
systemctl restart $APACHE_SERVICE
