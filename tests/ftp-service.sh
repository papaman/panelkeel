# Read by ftp.sh and customer-screens.sh: the FTP server with the options and rights of its unit, on 127.0.0.1:20021.
# shellcheck shell=bash
# Needs $dir and $pids, and a broker with PANELKEEL_FTP_PORT=20021 and PANELKEEL_FTP_PID=$dir/ftp.pid.
ftp_start() {
    local unit; unit=$(dirname "${BASH_SOURCE[0]}")/../deploy/panelkeel-ftp.service
    # The options of the real service, with places of our own.
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -keyout "$dir/ftp-key.pem" -out "$dir/ftp-cert.pem" 2>/dev/null
    (umask 077; cat "$dir/ftp-key.pem" "$dir/ftp-cert.pem" > "$dir/ftp.pem")
    local options rights
    options=$(sed -n 's/^ExecStart=//p' "$unit")
    options=${options/\/run\/panelkeel\/ftp.sock/$dir/ftp.sock}
    options=${options/\/etc\/panelkeel\/ftp.pem/$dir/ftp.pem}
    options=${options/\/run\/pure-ftpd\/pure-ftpd.pid/$dir/ftp.pid}
    options=${options/\/var\/log\/panelkeel-ftp/$dir}
    mkdir -p /run/pure-ftpd
    # With the rights of the service and no more.
    rights=$(sed -n 's/^CapabilityBoundingSet=//p' "$unit" | tr 'A-Z ' 'a-z,' | sed 's/cap_/+/g')
    # shellcheck disable=SC2086
    setpriv --no-new-privs --bounding-set "-all,$rights" $options -S 127.0.0.1,20021 >"$dir/ftp.log" 2>&1 9>&- & pids+=($!)
    for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/20021) 2>/dev/null && break; sleep 0.1; done
}
