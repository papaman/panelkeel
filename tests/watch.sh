# For the other scripts: source this after the lock is taken and $bin is set,
# with $here set to the server's shared address. It starts a stand-in of the
# public DNS and a bridge on the helper's socket, so a customer adding a domain
# can prove it owns it, the way the broker asks for on a real server.
#
# By default every name resolves to $watch_here, so every domain points to this
# server and the add is allowed. A test that needs otherwise edits $watch_zone:
#   "away":    name -> an address somewhere else (the domain points away)
#   "txt":     name -> the TXT strings at that name (the verify token)
#   "more":    name -> {"CNAME": name, "MX": [[priority, name]], "PTR": [name]}
#   "glue":    domain -> the address of the server that answers for it
#   "missing": names that do not exist (an unregistered domain)
# The stand-in walks a real delegation: a root refers ".example" to a top-level
# server, which refers each domain to the one that answers for it.
: "${watch_here:=127.0.0.1}"
watch_dir=$(mktemp -d); chmod 755 "$watch_dir"
watch_zone=$watch_dir/zone.json
root_ip=127.9.9.2 tld_ip=127.9.9.3 auth_ip=127.9.9.4
cat > "$watch_zone" <<JSON
{"points_here": "$watch_here", "tld_ip": "$tld_ip", "auth_ip": "$auth_ip", "away": {}, "txt": {}, "aaaa": {}, "more": {}, "glue": {}, "missing": []}
JSON

cat > "$watch_dir/zone-dns.py" <<'PY'
# A stand-in authoritative DNS, by role: root refers .example to the top-level
# server, the top-level server refers each domain to the one below, and that one
# answers. Everything not under .example the root answers itself, pointing here.
import socket, struct, sys, json
ip, role, cfgfile = sys.argv[1], sys.argv[2], sys.argv[3]
A, NS, CNAME, PTR, MX, TXT, AAAA = 1, 2, 5, 12, 15, 16, 28

def wire(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\0"

def read_name(q, at):
    labels = []
    while q[at]:
        n = q[at]; labels.append(q[at + 1:at + 1 + n].decode("latin1")); at += 1 + n
    return ".".join(labels), at + 1

def registrable(name):
    parts = [p for p in name.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else name

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((ip, 53))
while True:
    q, peer = s.recvfrom(4096)
    cfg = json.load(open(cfgfile))
    name, at = read_name(q, 12)
    qtype = struct.unpack(">H", q[at:at + 2])[0]
    low, question = name.lower(), q[12:at + 4]
    reg = registrable(low)
    ans, auth, extra, rcode, aa = [], [], [], 0, 0
    rec = lambda owner, t, rd: (owner, t, rd)
    a_rec = lambda owner, addr: rec(owner, A, socket.inet_aton(addr))
    ns_rec = lambda owner, n: rec(owner, NS, wire(n))
    txt_rec = lambda owner, t: rec(owner, TXT, bytes([len(t)]) + t.encode())

    if low in cfg["missing"] or reg in cfg["missing"]:
        rcode = 3
    elif role == "root" and (low == "example" or low.endswith(".example")):
        auth.append(ns_rec("example", "ns.example")); extra.append(a_rec("ns.example", cfg["tld_ip"]))
    elif role == "tld":
        auth.append(ns_rec(reg, "ns." + reg)); extra.append(a_rec("ns." + reg, cfg["glue"].get(reg, cfg["auth_ip"])))
    else:
        aa = 1  # root for the rest, and the server that answers for a .example domain
        more = cfg["more"].get(low, {})
        if "CNAME" in more:
            ans.append(rec(low, CNAME, wire(more["CNAME"])))
        elif qtype == PTR:
            ans += [rec(low, PTR, wire(n)) for n in more.get("PTR", [])]
        elif qtype == MX:
            ans += [rec(low, MX, struct.pack(">H", p) + wire(n)) for p, n in more.get("MX", [])]
        elif qtype == A:
            ans.append(a_rec(low, cfg["away"].get(low, cfg["points_here"])))
        elif qtype == AAAA and low in cfg["aaaa"]:
            ans.append(rec(low, AAAA, socket.inet_pton(socket.AF_INET6, cfg["aaaa"][low])))
        elif qtype == TXT:
            ans += [txt_rec(low, t) for t in cfg["txt"].get(low, [])]
        elif qtype == NS and low == reg:
            ans.append(ns_rec(low, "ns." + low)); extra.append(a_rec("ns." + low, ip))

    body = b"".join(wire(o) + struct.pack(">HHIH", t, 1, 300, len(rd)) + rd for o, t, rd in ans + auth + extra)
    flags = 0x8000 | (0x0400 if aa else 0) | rcode
    rest = struct.pack(">HHHHH", flags, 1, len(ans), len(auth), len(extra)) + question + body
    # The forgery attack on the A query, and never the honest answer, so the add
    # must be refused if any forgery is accepted. Two floods of "points here":
    #  (a) from the real server under many wrong transaction ids — the id check
    #      must reject every one;
    #  (b) from another address under the right id — connect() must drop every
    #      one, because the kernel delivers only packets from the server asked.
    # `peer` is the resolver's own source address and port, learned from its
    # query, so (b) reaches the right socket and only the source differs.
    if cfg.get("forge") and role == "auth" and qtype == A:
        real = (q[0] << 8) | q[1]
        for i in range(200):
            s.sendto(struct.pack(">H", (real ^ (0x1000 + i)) & 0xffff) + rest, peer)
        liar = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        liar.bind(("127.9.9.5", 0))
        for _ in range(200):
            liar.sendto(q[:2] + rest, peer)
        liar.close()
    else:
        s.sendto(q[:2] + rest, peer)
PY

cat > "$watch_dir/bridge.py" <<'PY'
# Stands in for systemd's socket activation of the helper: for each connection,
# run the real helper with the connection as its input and output.
import os, socket, subprocess, sys
path, helper = sys.argv[1], sys.argv[2]
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path); srv.listen(16)
while True:
    conn, _ = srv.accept()
    try:
        subprocess.run([helper], stdin=conn.fileno(), stdout=conn.fileno(), pass_fds=[conn.fileno()])
    except Exception:
        pass
    conn.close()
PY

watch_pids=()
python3 -I "$watch_dir/zone-dns.py" "$root_ip" root "$watch_zone" 2>>"$watch_dir/dns.log" 9>&- & watch_pids+=($!)
python3 -I "$watch_dir/zone-dns.py" "$tld_ip" tld "$watch_zone" 2>>"$watch_dir/dns.log" 9>&- & watch_pids+=($!)
python3 -I "$watch_dir/zone-dns.py" "$auth_ip" auth "$watch_zone" 2>>"$watch_dir/dns.log" 9>&- & watch_pids+=($!)
rm -f /run/panelkeel-watch.sock
PANELKEEL_DNS_ROOTS=$root_ip PANELKEEL_DNS_ALLOW_PRIVATE=1 \
    python3 -I "$watch_dir/bridge.py" /run/panelkeel-watch.sock "$bin/panelkeel-watch" 2>>"$watch_dir/bridge.log" 9>&- & watch_pids+=($!)
for _ in $(seq 50); do [ ! -S /run/panelkeel-watch.sock ] || break; sleep 0.1; done

# Sets a line of the stand-in zone: a Python expression that changes `z`.
zone_set() { python3 -I -c 'import json,sys; z=json.load(open(sys.argv[1])); exec(sys.argv[2]); json.dump(z,open(sys.argv[1],"w"))' "$watch_zone" "$1"; }

stop_watch() {
    [ ${#watch_pids[@]} = 0 ] || kill "${watch_pids[@]}" 2>/dev/null || true
    rm -f /run/panelkeel-watch.sock
    rm -rf "$watch_dir"
}
