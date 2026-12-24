# Read by protection.sh and screens.sh: starts the REAL virus scanner and the program for greylisting, and a provider of rules
# for the web application firewall. Needs $dir, $bin, and what mail-servers.sh starts.
# shellcheck shell=bash
protectors=()
protection_is_free() {
    local f
    for f in /run/clamav/clamd.ctl /run/panelkeel-greylist.sock /etc/clamav/clamd.conf.before-panel /etc/panelkeel/greylist.json; do [ ! -e $f ] || { echo "$f already exists" >&2; exit 1; }; done
    [ -z "$(ls /var/lib/clamav)" ] || { echo "ClamAV has signatures already, and this test needs its own" >&2; exit 1; }
}
# After mail_start. The word in $virus is a virus only for this test.
protection_start() {
    virus=PANELKEEL-TEST-VIRUS-$RANDOM$RANDOM
    mkdir -p "$dir/path"; printf '#!/bin/sh\nexit 0\n' > "$dir/path/systemctl"; chmod 755 "$dir/path/systemctl"
    cp -p /etc/clamav/clamd.conf "$dir/clamd.conf"
    local part here; here=$(realpath "$(dirname "${BASH_SOURCE[0]}")/..")
    for part in 61-greylist 62-viruses; do (cd "$here"; PATH="$dir/path:$PATH" sh -eu deploy/setup/$part.sh force) >/dev/null 2>>"$dir/setup.log" || { cat "$dir/setup.log" >&2; exit 1; }; done
    echo "PanelKeel.Test:0:*:$(printf %s "$virus" | od -An -tx1 | tr -d ' \n')" > /var/lib/clamav/panelkeel-test.ndb
    install -d -o clamav -g clamav -m 0755 /run/clamav
    clamd --config-file=/etc/clamav/clamd.conf --foreground=true >"$dir/clamd.log" 2>&1 9>&- & protectors+=($!)
    # As its socket unit has it.
    install -d -o panelkeel-greylist -m 0700 "$dir/grey"
    install -m 755 "$bin/panelkeel-greylist" "$dir/"
    systemd-socket-activate --inetd -l /run/panelkeel-greylist.sock -E PANELKEEL_GREYLIST_MEMORY="$dir/grey/entries.json" -E PANELKEEL_LOG_DIR="$dir/grey" \
        setpriv --reuid panelkeel-greylist --regid panelkeel-greylist --clear-groups "$dir/panelkeel-greylist" 2>"$dir/greylist.log" 9>&- & protectors+=($!)
    for _ in $(seq 100); do [ -S /run/panelkeel-greylist.sock ] && [ -S /run/clamav/clamd.ctl ] && break; sleep 0.1; done
    chown Debian-exim /run/panelkeel-greylist.sock; chmod 600 /run/panelkeel-greylist.sock
    # https://rules.example:20443, which the program that sees the network has to trust.
    mkdir "$dir/site"; echo "rules.example A 127.0.0.1" >> "$dir/dns"
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=rules.example -addext subjectAltName=DNS:rules.example -keyout "$dir/rules-key.pem" -out "$dir/rules-cert.pem" 2>/dev/null
    cat > "$dir/provider.py" <<'P'
import http.server, os, ssl, sys
os.chdir(sys.argv[1])
class H(http.server.SimpleHTTPRequestHandler):
    def do_POST(self): open("report", "wb").write(self.rfile.read(int(self.headers["Content-Length"]))); self.send_response(200); self.send_header("Content-Length", "13"); self.end_headers(); self.wfile.write(b'{"status": 1}')
s = http.server.ThreadingHTTPServer(("127.0.0.1", 20443), H); c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(*sys.argv[2:4])
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()
P
    python3 -I "$dir/provider.py" "$dir/site" "$dir/rules-cert.pem" "$dir/rules-key.pem" 2>"$dir/provider.log" 9>&- & protectors+=($!)
}
protection_stop() {
    local pid
    # Only what this script started.
    for pid in "${protectors[@]}"; do { kill "$pid"; wait "$pid"; } 2>/dev/null || true; done
    [ ! -e "$dir/clamd.conf" ] || cp -p "$dir/clamd.conf" /etc/clamav/clamd.conf
    rm -f /etc/systemd/system/clamav-daemon.service.d/panelkeel.conf /var/lib/clamav/panelkeel-test.ndb /run/panelkeel-greylist.sock /etc/clamav/clamd.conf.before-panel /etc/panelkeel/greylist.json
    [ ${#protectors[@]} = 0 ] || rm -rf /run/clamav/*
    rmdir /etc/panelkeel 2>/dev/null || true
}
# publish NAME VERSION RULES: a set of rules at its provider.
publish() {
    rm -rf "$dir/pack"; mkdir -p "$dir/pack/$1"; printf '%s\n' "$3" > "$dir/pack/$1/rules.conf"; rm -f "$dir/site/$1.zip"
    (cd "$dir/pack" && zip -qr "$dir/site/$1.zip" "$1")
    printf -- '---\nattributes:\n  name: %s rules\n  description: For a test\n  vendor_url: https://rules.example/\n  report_url: https://rules.example:20443/report\n2.9.0:\n  MD5: %s\n  distribution: %s\n  url: https://rules.example:20443/%s.zip\n' \
        "$1" "$(md5sum < "$dir/site/$1.zip" | cut -d' ' -f1)" "$1-$2" "$1" > "$dir/site/meta_$1.yaml"
}
rules_url() { echo "https://rules.example:20443/meta_$1.yaml"; }
