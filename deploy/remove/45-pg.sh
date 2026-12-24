# PostgreSQL with the rights it has after its installation. Databases stay.
runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -q -d postgres -c 'GRANT CONNECT, TEMPORARY ON DATABASE postgres TO PUBLIC' \
    -c 'GRANT CONNECT ON DATABASE template1 TO PUBLIC'
