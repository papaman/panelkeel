# PostgreSQL from the distribution. PANELKEEL_POSTGRESQL=0 leaves it out.
# Ports: 5432
# Conflicts: postgresql
# Packages: postgresql
# Conflicts(redhat): postgresql-server
# Packages(redhat): postgresql-server
. "$(dirname "$0")/../system.sh"
[ -n "$FAMILY" ] || exit 0
[ "${PANELKEEL_POSTGRESQL:-1}" = 1 ] || exit 0
needs
if [ "$FAMILY" = redhat ] && [ ! -e /var/lib/pgsql/data/PG_VERSION ]; then
    postgresql-setup --initdb >/dev/null
    # As Debian does it. "ident" asks the client's computer who somebody is, and an account signs in with a password.
    sed -i -E 's/^(host .*)[[:space:]](ident|md5)$/\1 scram-sha-256/' /var/lib/pgsql/data/pg_hba.conf
    echo "password_encryption = scram-sha-256" >> /var/lib/pgsql/data/postgresql.conf
fi
systemctl enable -q postgresql
systemctl start postgresql
# The broker signs in as the system user “postgres” over the socket. That is the distribution's setting.
runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -q -d postgres -c 'REVOKE ALL ON DATABASE postgres, template1 FROM PUBLIC' ||
    { echo "“postgres” cannot sign in to PostgreSQL over its socket" >&2; exit 1; }
