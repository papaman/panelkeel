# Read by mail.sh and lists.sh: a mail server for the rest of the world, programs that send and read mail, and the broker with the limits of its service.
# shellcheck shell=bash
# Needs mail-servers.sh, $dir, $started, $bin and the functions ok and no.
cat > "$dir/outside.py" <<'P'
# The rest of the world: writes everything down, and accepts all but refused@ and later@.
import socketserver, sys
log = open(sys.argv[2], "ab", 0)
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        say = lambda text: self.wfile.write(text + b"\r\n")
        say(b"220 outside")
        while line := self.rfile.readline():
            word = line[:4].upper()
            if word == b"DATA":
                say(b"354 go on")
                text = b""
                while (part := self.rfile.readline()) != b".\r\n": text += part
                log.write(text + b"=====\n"); say(b"250 ok")
            elif word == b"QUIT": say(b"221 bye"); break
            else:
                if word in (b"MAIL", b"RCPT"): log.write(line)
                say(b"550 nobody here" if b"<refused@" in line else b"451 come back later" if b"<later@" in line else b"250 ok")
class Server(socketserver.ThreadingTCPServer): allow_reuse_address = True; daemon_threads = True
Server((sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
P
cat > "$dir/send.py" <<'P'
# [-a LOGIN[:PASSWORD]] [-f SENDER] [-F FROM] [-s SUBJECT] [-T TO] [-H HEADER]... [-b BODY] RECIPIENT...
import argparse, smtplib, ssl, sys
p = argparse.ArgumentParser()
for name in "afFsTb": p.add_argument("-" + name)
p.add_argument("-H", action="append", default=[]); p.add_argument("to", nargs="+")
a = p.parse_args()
s = smtplib.SMTP("127.0.0.1", SUBMISSION if a.a else SMTP, timeout=30)
sender = a.f if a.f is not None else "stranger@out.example"
try:
    if a.a:
        user, _, password = a.a.partition(":")
        s.starttls(context=ssl._create_unverified_context()); s.ehlo()
        # Not login(), which tries a wrong password twice, and slower each time.
        s.user, s.password = user, password or "box-secret-1"; s.auth("PLAIN", s.auth_plain)
    head = ["From: " + (a.F if a.F is not None else sender), "To: " + (a.T or "list@out.example"), "Subject: " + (a.s or "hello")] + a.H
    refused = s.sendmail(sender, a.to, ("\r\n".join(head) + "\r\n\r\n" + (a.b or "body") + "\r\n").encode())
    print("sent" if not refused else "partly " + str(refused))
except smtplib.SMTPRecipientsRefused as e: print("refused", *(text.decode() for _, text in e.recipients.values())); sys.exit(1)
except (smtplib.SMTPException, OSError) as e: print("refused", e); sys.exit(1)
P
sed -i "s/SUBMISSION/$submission/; s/SMTP if/SMTP if/; s/else SMTP,/else $smtp,/" "$dir/send.py"
cat > "$dir/read.py" <<'P'
# LOGIN PASSWORD [FOLDER]: signs in with IMAP and POP3, and prints the subjects in a folder.
import imaplib, poplib, re, ssl, sys
c = ssl._create_unverified_context()
try:
    i = imaplib.IMAP4_SSL("127.0.0.1", IMAPS, ssl_context=c, timeout=30); i.login(*sys.argv[1:3])
    p = poplib.POP3_SSL("127.0.0.1", POP3S, context=c, timeout=30); p.user(sys.argv[1]); p.pass_(sys.argv[2]); p.quit()
    kind, _ = i.select('"' + (sys.argv[3] if len(sys.argv) > 3 else "INBOX") + '"')
    if kind != "OK": print("no such folder"); sys.exit(1)
    found = i.search(None, "ALL")[1][0].split()
    print(",".join(re.sub(r"(?s)^Subject: *|\s+$", "", i.fetch(n, "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])")[1][0][1].decode()) for n in found))
except (imaplib.IMAP4.error, poplib.error_proto) as e: print("refused", e); sys.exit(1)
P
sed -i "s/IMAPS/$imaps/; s/POP3S,/$pop3s,/" "$dir/read.py"
: > "$dir/outside.txt"
python3 -I "$dir/outside.py" $outside "$dir/outside.txt" 2>"$dir/outside.log" 9>&- & started+=($!)
send() { python3 -I "$dir/send.py" "$@"; }
inbox() { python3 -I "$dir/read.py" "$@"; }
# Waits until a command prints a text.
soon() { local n=$1 want=$2 out=; shift 2; for _ in $(seq 60); do out=$("$@" 2>&1 || true); [[ "$out" != *"$want"* ]] || { ok "$n"; return; }; sleep 0.1; done; no "$n" "got [${out: -300}], wanted [$want] in it"; }
world() { cat "$dir/outside.txt"; }
# After this, every message so far has arrived somewhere.
settle() { local mark=mark$RANDOM; send -a mailtwo:"$pass" -f mailtwo@"$host" -s $mark $mark@out.example >/dev/null; soon "mail before $mark has arrived" $mark world; sleep 0.3; }

cat > "$dir/limits.py" <<'P'
# Starts a program with the limits of the broker's systemd unit: no network, only
# local, netlink and internet sockets (Apache's configuration test opens some), and no memory that can be both written and run.
import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
arch, socket, mmap, mprotect = {"x86_64": (0xC000003E, 41, 9, 10), "aarch64": (0xC00000B7, 198, 222, 226)}[os.uname().machine]
LOAD, AND, EQUAL, BITS, RETURN = 0x20, 0x54, 0x15, 0x45, 0x06
code = [
    (LOAD, 0, 0, 4), (EQUAL, 0, 15, arch), (LOAD, 0, 0, 0),
    (EQUAL, 0, 6, socket), (LOAD, 0, 0, 16), (EQUAL, 11, 0, 1), (EQUAL, 10, 0, 16), (EQUAL, 9, 0, 2), (EQUAL, 8, 0, 10),
    (RETURN, 0, 0, 0x50000 | 97),
    (EQUAL, 0, 3, mmap), (LOAD, 0, 0, 32), (AND, 0, 0, 6), (EQUAL, 4, 3, 6),
    (EQUAL, 0, 2, mprotect), (LOAD, 0, 0, 32), (BITS, 1, 0, 4),
    (RETURN, 0, 0, 0x7FFF0000), (RETURN, 0, 0, 0x50000 | 1)]
raw = b"".join(struct.pack("HBBI", *c) for c in code); buffer = ctypes.create_string_buffer(raw)
class Program(ctypes.Structure): _fields_ = [("length", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
program = Program(len(code), ctypes.addressof(buffer))
if libc.unshare(0x40000000): raise OSError(ctypes.get_errno(), "unshare")
if libc.prctl(22, 2, ctypes.byref(program), 0, 0): raise OSError(ctypes.get_errno(), "seccomp")
os.execv(sys.argv[1], sys.argv[1:])
P
start_broker() {
    rm -f "$PANELKEEL_USER_SOCKET"
    python3 -I "$dir/limits.py" "$bin/panelkeel-broker" 2>>"$dir/broker.log" 9>&- & broker=$!
    for _ in $(seq 100); do [ -S "$PANELKEEL_USER_SOCKET" ] && break; sleep 0.1; done
}
# The program that asks Exim where addresses lead. Without systemd, a stand-in for its socket starts it, with the same rights.
start_mailroute() {
    [ ! -S /run/panelkeel-mailroute.sock ] || return 0
    install -m 0755 "$bin/panelkeel-mailroute" "$dir/panelkeel-mailroute"
    (umask 177; exec systemd-socket-activate --accept --inetd -l /run/panelkeel-mailroute.sock setpriv --reuid=Debian-exim --regid=Debian-exim --clear-groups --no-new-privs \
        --bounding-set=-all "$dir/panelkeel-mailroute") 2>"$dir/mailroute.log" 9>&- & started+=($!)
    mailroute=yes
    for _ in $(seq 50); do [ -S /run/panelkeel-mailroute.sock ] && break; sleep 0.1; done
}
