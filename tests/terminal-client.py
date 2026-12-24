"""A browser's side of a terminal, for terminal.sh. Only Python's own library.

terminal-client.py ADDRESS COOKIE [--origin ORIGIN] [--header 'Name: value'] STEP...
Steps: send:TEXT (with \\n and \\x03), wait:TEXT (up to 20 s), size:COLUMNSxROWS, sleep:SECONDS, lazy (says no longer
what it has drawn), paste:BYTES, end (waits up to 25 s for the end), leave (without a word), keep:SECONDS.
Prints what came. Ends with 3 if the connection was refused, 4 if a text did not come.
"""
import base64, os, re, socket, ssl, struct, sys, time, urllib.parse

args = sys.argv[1:]
url, cookie = urllib.parse.urlsplit(args.pop(0)), args.pop(0)
origin, extra = f"https://{url.netloc}", []
while args and args[0].startswith("--"):
    name, value = args.pop(0), args.pop(0)
    if name == "--origin":
        origin = value
    else:
        extra.append(value)
context = ssl.create_default_context()
context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
raw = socket.create_connection((url.hostname, url.port), 20)
sock = context.wrap_socket(raw, server_hostname=url.hostname)
lines = [f"GET {url.path}?{url.query} HTTP/1.1", f"Host: {url.netloc}", "Upgrade: websocket", "Connection: Upgrade",
         f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}", "Sec-WebSocket-Version: 13"]
if origin:
    lines.append(f"Origin: {origin}")
if cookie:
    lines.append(f"Cookie: {cookie}")
sock.sendall(("\r\n".join(lines + extra) + "\r\n\r\n").encode())
buffer = b""
while b"\r\n\r\n" not in buffer:
    piece = sock.recv(4096)
    if not piece:
        break
    buffer += piece
head, _, buffer = buffer.partition(b"\r\n\r\n")
if b" 101 " not in head.split(b"\r\n")[0]:
    print(head.split(b"\r\n")[0].decode())
    sys.exit(3)
output, lazy, over, received = b"", False, None, 0


def send(kind, data):
    mask = os.urandom(4)
    size = len(data)
    length = bytes([128 | size]) if size < 126 else bytes([254]) + struct.pack(">H", size) if size < 65536 else bytes([255]) + struct.pack(">Q", size)
    many = (mask * (size // 4 + 1))[:size]
    sock.sendall(bytes([128 | kind]) + length + mask + (int.from_bytes(data, "big") ^ int.from_bytes(many, "big")).to_bytes(size, "big"))


def frame():
    if len(buffer) < 2:
        return None
    size, at = buffer[1] & 127, 2
    if size == 126:
        size, at = struct.unpack(">H", buffer[2:4])[0] if len(buffer) >= 4 else 1 << 40, 4
    elif size == 127:
        size, at = struct.unpack(">Q", buffer[2:10])[0] if len(buffer) >= 10 else 1 << 40, 10
    return (buffer[0] & 15, buffer[at:at + size], at + size) if len(buffer) >= at + size else None


def take(seconds):
    """Reads for at most this long, or until something came."""
    global buffer, output, over, received
    sock.settimeout(max(0.01, seconds))
    try:
        piece = sock.recv(65536)
        if not piece:
            over = over or "nothing"
        buffer += piece
    except (TimeoutError, ssl.SSLWantReadError):
        return
    except OSError:
        over = over or "nothing"
    while (got := frame()) is not None:
        kind, data, length = got
        buffer = buffer[length:]
        if kind == 2:
            output += data
            received += len(data)
            if not lazy:
                send(2, b"\x02" + struct.pack(">I", len(data)))
        elif kind == 1:
            over = data.decode()


def until(done, seconds):
    end = time.time() + seconds
    while not done() and over is None and time.time() < end:
        take(min(0.5, end - time.time()))
    return done()


def show():
    text = re.sub(rb"\x1b\][^\x07]*\x07|\x1b\[[0-9;?]*[a-zA-Z]", b"", output[-20000:])
    print(text.decode(errors="replace").replace("\r", ""))
    print(f"received {received}")
    print(f"over: {over}")


for step in args:
    name, _, value = step.partition(":")
    if name == "send":
        send(2, b"\x00" + value.encode().decode("unicode_escape").encode("latin-1"))
    elif name == "wait":
        if not until(lambda: value.encode() in output, 20):
            show()
            sys.exit(4)
    elif name == "size":
        send(2, b"\x01" + struct.pack(">HH", *map(int, value.split("x"))))
    elif name in ("sleep", "keep"):
        until(lambda: False, float(value))
    elif name == "lazy":
        lazy = True
    elif name == "paste":
        for _ in range(int(value) // 1000):
            send(2, b"\x00" + b"x" * 1000)
    elif name == "raw":
        send(2, bytes.fromhex(value))
    elif name == "end":
        until(lambda: False, 25)
    elif name == "leave":
        os._exit(0)
show()
