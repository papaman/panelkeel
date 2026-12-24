# For the other scripts: source this after the lock is taken and $bin is set.
# Starts the program between Apache and PHP, unless systemd runs it.
id panelkeel-gate >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-gate
gate=
if ! systemctl -q is-active panelkeel-gate.socket 2>/dev/null; then
    rm -f /run/panelkeel-gate.sock
    "$bin/panelkeel-gate" /run/panelkeel-gate.sock 2>/tmp/panelkeel-gate.log 9>&- & gate=$!
    for _ in $(seq 50); do [ ! -S /run/panelkeel-gate.sock ] || break; sleep 0.1; done
    chown www-data /run/panelkeel-gate.sock; chmod 0600 /run/panelkeel-gate.sock
fi
# Call it at the end.
stop_gate() { [ -z "$gate" ] || { kill "$gate" 2>/dev/null; rm -f /run/panelkeel-gate.sock; } || true; }
