# Read by mail.sh and screens.sh: starts a REAL Exim, Dovecot and SpamAssassin on 127.0.0.1 with high ports, and takes them away.
# shellcheck shell=bash
# Needs $dir, a temporary folder. Mail for other servers goes to port $outside of this machine, never further.
smtp=2525 smtps=2465 submission=2587 imap=2143 imaps=2993 pop3=2110 pop3s=2995 outside=2526
written="/etc/panelkeel-mail /etc/valiases /etc/vfilters /etc/vdomainaliases /etc/userdomains /etc/manualmx /etc/localdomains /etc/secondarymx
    /etc/exim4/exim4.conf /etc/spamassassin/90-panel.cf /var/spool/panelkeel-mail /etc/dovecot/dovecot.conf.before-panel"
servers=()
# The public DNS of these tests: a small server that knows only the lines of $dns, such as "a.example MX 10 mail.a.example".
# The machine's own settings stay: the test starts itself again with a view of /etc/resolv.conf that nobody else has.
dns_address=127.0.0.77
own_dns() {
    [ "${PANELKEEL_OWN_DNS:-}" != $$ ] || return 0
    export PANELKEEL_OWN_DNS=$$
    exec unshare --mount --uts sh -c 'f=$(mktemp); echo "nameserver '$dns_address'" > "$f"; chmod 644 "$f"; mount --bind "$f" "$(realpath /etc/resolv.conf)"; rm "$f"; exec "$@"' sh "$@"
}
systemd() { [ -d /run/systemd/system ]; }
queued() { exim4 -bpr | awk '$3 ~ /-/ {print $3}'; }
# Before anything is changed: stops if this machine has mail of its own.
mail_is_free() {
    local f port
    for f in $written; do [ ! -e "$f" ] || { echo "$f already exists" >&2; exit 1; }; done
    for port in $smtp $smtps $submission $imap $imaps $pop3 $pop3s $outside 783; do
        ! (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null || { echo "port $port is in use" >&2; exit 1; }
    done
    if command -v exim4 >/dev/null && [ -n "$(exim4 -bpr 2>/dev/null)" ]; then echo "there is mail in Exim's queue" >&2; exit 1; fi
}
mail_start() {
    local f port
    dns=$dir/dns; : >> "$dns"; chmod 644 "$dns"
    cat > "$dir/dns.py" <<'P'
# Lines "NAME TYPE VALUE". "NAME FAIL" is a server that does not answer properly. Unknown names do not exist.
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], 53))
wire = lambda name: b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\0"
while True:
    q, peer = s.recvfrom(4096)
    at, name = 12, []
    while q[at]: name.append(q[at + 1:at + 1 + q[at]].decode("latin1").lower()); at += q[at] + 1
    kind = struct.unpack(">H", q[at + 1:at + 3])[0]
    rows = [r.split() for r in open(sys.argv[2]) if r.split()[:1] == [".".join(name)]]
    code = 2 if any(r[1] == "FAIL" for r in rows) else 0 if rows else 3
    out = []
    for r in rows:
        if r[1] == "A" and kind == 1: out.append(socket.inet_aton(r[2]))
        if r[1] == "TXT" and kind == 16: text = " ".join(r[2:]).encode(); out.append(bytes([len(text)]) + text)
        if r[1] == "NS" and kind == 2: out.append(wire(r[2]))
        if r[1] == "MX" and kind == 15: out.append(struct.pack(">H", int(r[2])) + wire(r[3]))
    answers = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 0, len(d)) + d for d in out)
    s.sendto(q[:2] + struct.pack(">HHHHH", 0x8580 | code, 1, len(out), 0, 0) + q[12:at + 5] + answers, peer)
P
    python3 -I "$dir/dns.py" $dns_address "$dns" 2>"$dir/dns.log" 9>&- & servers+=($!)
    if systemd; then
        # The service does not share the view of this script.
        install -d /run/systemd/system/exim4.service.d
        echo "nameserver $dns_address" > "$dir/resolv.conf"
        printf '[Service]\nBindReadOnlyPaths=%s:%s\n' "$dir/resolv.conf" "$(realpath /etc/resolv.conf)" > /run/systemd/system/exim4.service.d/panelkeel-test.conf
        systemctl daemon-reload
    fi
    for f in exim4 spamd; do [ ! -e /etc/default/$f ] || cp /etc/default/$f "$dir/default-$f"; done
    # The public address is on no interface, as behind a router.
    address=198.51.100.7 mail_listen=${mail_on:-127.0.0.1} smtp_ports="$smtp $smtps $submission" imap_ports="$imap $imaps $pop3 $pop3s" \
        mail_relay="127.0.0.1::$outside" mail_verify=${verify:-} mail_dns=no sh -eu "$(dirname "${BASH_SOURCE[0]}")/../deploy/setup/50-mail.sh"
    if ! systemd; then
        install -d -o root -g root -m 0755 /run/dovecot
        dovecot -F >"$dir/dovecot.log" 2>&1 9>&- & servers+=($!)
        # shellcheck disable=SC1091,SC2086
        (. /etc/default/spamd; exec spamd $OPTIONS) >"$dir/spamd.log" 2>&1 9>&- & servers+=($!)
        : > /var/log/exim4/mainlog; : > /var/log/exim4/paniclog; chown Debian-exim /var/log/exim4/mainlog /var/log/exim4/paniclog
        /usr/sbin/exim4 -bdf -q2s >"$dir/exim.log" 2>&1 9>&- & servers+=($!)
    fi
    for port in 783 $smtp $imaps; do for _ in $(seq 150); do (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && break; sleep 0.1; done; done
}
# After the accounts are gone.
mail_stop() {
    local id pid f
    # The queue was empty at the start.
    [ ! -e /etc/exim4/exim4.conf ] || for id in $(queued); do exim4 -Mrm "$id" >/dev/null 2>&1 || true; done
    # Only what this script started.
    for pid in "${servers[@]}"; do { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; } || true; done
    # Exim remembers servers that did not answer, and would not try them for the next test.
    rm -f /var/spool/exim4/db/retry /var/spool/exim4/db/retry.lockfile
    if systemd; then
        systemctl stop exim4 dovecot spamd || true
        rm -f /run/systemd/system/exim4.service.d/panelkeel-test.conf
        systemctl daemon-reload || true
    fi
    nft delete table inet panelkeel_smtp 2>/dev/null || true
    [ ! -e /etc/dovecot/dovecot.conf.before-panel ] || mv /etc/dovecot/dovecot.conf.before-panel /etc/dovecot/dovecot.conf
    rm -f /etc/default/exim4.before-panel /etc/default/spamd.before-panel
    for f in exim4 spamd; do [ ! -e "$dir/default-$f" ] || cp "$dir/default-$f" /etc/default/$f; done
    # shellcheck disable=SC2086
    rm -rf $written
}
lists_are_free() { [ ! -e /etc/mailman3/panelkeel-key ] || { echo "mailing lists are set up already" >&2; exit 1; }; }
# The packages are for the distribution's own version of Python, which need not be the default one here.
lists_python() { ls /usr/bin/python3.[0-9]* | while read -r p; do "$p" -c 'import mailman' 2>/dev/null && { echo "$p"; break; }; done; }
# After mail_start.
lists_start() {
    smtp_ports="$smtp $smtps $submission" sh -eu "$(dirname "${BASH_SOURCE[0]}")/../deploy/setup/55-lists.sh"
    ! systemd || return 0
    local run=/run/panelkeel-lists
    install -d -o list -g list -m 0755 $run
    install -d -o list -g list -m 0700 $run/rest
    install -d -o list -g Debian-exim -m 2750 $run/lmtp
    (umask 0007; exec setpriv --reuid list --regid list --clear-groups env -i PATH=/usr/bin:/bin PYTHONPATH=/usr/share/panelkeel/lists \
        "$(lists_python)" /usr/lib/mailman3/bin/master --force -C /etc/mailman3/mailman.cfg) >"$dir/lists.log" 2>&1 9>&- & lists_pid=$!
    for _ in $(seq 300); do [ -S $run/rest/sock ] && [ -S $run/lmtp/sock ] && break; sleep 0.1; done
}
lists_stop() {
    if systemd; then systemctl disable -q --now panelkeel-lists || true
    elif [ -n "${lists_pid:-}" ]; then { kill "$lists_pid" 2>/dev/null; wait "$lists_pid" 2>/dev/null; } || true; fi
    rm -rf /usr/share/panelkeel/lists /run/panelkeel-lists /etc/mailman3/panelkeel-key /etc/mailman3/panelkeel-smtp /etc/mailman3/panelkeel-gunicorn.cfg
    [ ! -e /etc/mailman3/mailman.cfg.before-panel ] || mv /etc/mailman3/mailman.cfg.before-panel /etc/mailman3/mailman.cfg
    rmdir /usr/share/panelkeel 2>/dev/null || true
    find /var/lib/mailman3 /var/log/mailman3 -mindepth 1 -delete
}
