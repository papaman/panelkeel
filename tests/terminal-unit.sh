#!/bin/bash
# Opens REAL shells through the service of the terminals as its unit starts it, in a copy of the machine with systemd.
# Only for a throwaway machine: PANELKEEL_E2E=1 tests/terminal-unit.sh [target/debug]
# Needs: bubblewrap.
set -euo pipefail
[ "${PANELKEEL_E2E:-}" = 1 ] && [ "$(id -u)" = 0 ] || { echo "set PANELKEEL_E2E=1 and run as root, on a throwaway machine" >&2; exit 1; }
bin=$(realpath "${1:-target/debug}") here=$(realpath "$(dirname "$0")")
if [ "${2:-}" != inside ]; then
    exec 9>/run/lock/panelkeel-system-tests; flock 9
    exec "$here/with-systemd.sh" "$here/terminal-unit.sh" "$bin" inside 9>&-
fi
failed=0
has() { if [[ "$2" == *"$3"* ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2], wanted [$3] in it"; failed=1; fi; }
hasnt() { if [[ "$2" != *"$3"* ]]; then echo "ok   $1"; else echo "FAIL $1: found [$3] in [$2]"; failed=1; fi; }
getent passwd panelkeel-apps >/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin panelkeel-apps
install -d /usr/libexec/panelkeel; install -m 755 "$bin/panelkeel-apps" "$bin/jailshell" /usr/libexec/panelkeel/
echo /usr/libexec/panelkeel/jailshell >>/etc/shells
useradd -m -s /usr/libexec/panelkeel/jailshell uone; useradd -m -s /bin/bash utwo
echo SECRET >/home/uone/file; chmod 644 /home/uone/file; chmod 710 /home/uone /home/utwo
cp "$here/../deploy/panelkeel-terminal.service" /etc/systemd/system/
systemctl daemon-reload; systemctl start panelkeel-terminal
for _ in $(seq 50); do [ -S /run/panelkeel-terminal/terminal.sock ] && break; sleep 0.1; done
# type USER COMMAND: what the shell of this user prints.
type_in() { python3 -I - "$1" "$2" <<'P'
import json, pwd, re, socket, struct, sys
user = pwd.getpwnam(sys.argv[1])
s = socket.socket(socket.AF_UNIX); s.settimeout(15); s.connect("/run/panelkeel-terminal/terminal.sock")
who = {"user": user.pw_name, "uid": user.pw_uid, "gid": user.pw_gid, "home": user.pw_dir}
s.sendall(json.dumps({"who": who, "size": {"columns": 100, "rows": 30}}).encode() + b"\n")
text = (sys.argv[2] + "; exit\n").encode()
s.sendall(struct.pack(">BH", 0, len(text)) + text)
out = b""
try:
    while piece := s.recv(65536):
        out += piece
except OSError as e:
    out += str(e).encode()
print(re.sub(r"\x1b(\[[0-9;?]*[A-Za-z]|\][^\x07]*\x07)", "", out.decode(errors="replace")).replace("\r", ""))
P
}
look='id; grep -E "NoNewPrivs|CapEff|CapBnd" /proc/self/status; cat ~uone/file /home/uone/file; ls /proc | grep -c "^[0-9]"; cat /proc/self/cgroup; touch /usr/x /etc/x; echo DO""NE'
out=$(type_in uone "$look")
has "the restricted shell works in the unit" "$out" "uid=$(id -u uone)(uone)"; has "to the end" "$out" $'\nDONE'
has "it reads its own files" "$out" SECRET; has "it has no rights of root" "$out" $'CapEff:\t0000000000000000'
has "nor a way to any" "$out" $'CapBnd:\t0000000000000000'
out=$(type_in utwo "$look")
has "the full shell works" "$out" "uid=$(id -u utwo)(utwo)"; hasnt "other homes stay closed" "$out" SECRET
has "it cannot get more rights" "$out" $'NoNewPrivs:\t1'; has "nor has it any" "$out" $'CapEff:\t0000000000000000'
if grep -q memory /sys/fs/cgroup/cgroup.controllers; then limits=yes; has "it is in a group with limits of its own" "$out" "panelkeel-terminal.service/$(id -u utwo)"
else limits=; echo "     not tested: this kernel gives no limits for groups"; fi
out=$(setpriv --reuid utwo --regid utwo --clear-groups python3 -Ic 'import socket; socket.socket(socket.AF_UNIX).connect("/run/panelkeel-terminal/terminal.sock")' 2>&1 || true)
has "accounts cannot ask the service" "$out" "Permission denied"
log=$(cat /var/log/panelkeel-terminal/* 2>/dev/null; journalctl -u panelkeel-terminal --no-pager)
has "the log says who had one" "$log" "a terminal of uone is open"
[ -z "$limits" ] || hasnt "and nothing about missing limits" "$log" "not limited"
exit $failed
