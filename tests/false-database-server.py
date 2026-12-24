"""A database server that attacks its client: it asks for the password as it is, or for a file.

    false-database-server.py password|file PORT

Prints what it got."""
import socket
import struct
import sys

kind, port = sys.argv[1], int(sys.argv[2])
listener = socket.create_server(("", port))


def send(c, number, body):
    c.sendall(struct.pack("<I", len(body))[:3] + bytes([number]) + body)


def exactly(c, n):
    out = b""
    while len(out) < n:
        more = c.recv(n - len(out))
        if not more:
            raise EOFError
        out += more
    return out


def receive(c):
    head = exactly(c, 4)
    return head[3], exactly(c, int.from_bytes(head[:3], "little"))


FINE = b"\0\0\0\2\0\0\0"
# Everything a server can offer, but no TLS.
can = 0x00FFF7FF
greeting = (b"\x0a5.5.5-10.11.14-MariaDB\0" + struct.pack("<I", 7) + b"abcdefgh\0" + struct.pack("<H", can & 0xFFFF)
            + b"\x21\x02\x00" + struct.pack("<H", can >> 16) + bytes([21]) + b"\0" * 10 + b"ijklmnopqrst\0mysql_native_password\0")
while True:
    c, _ = listener.accept()
    c.settimeout(5)
    try:
        send(c, 0, greeting)
        number, _ = receive(c)
        print("CONNECTED", flush=True)
        if kind == "password":
            send(c, number + 1, b"\xfemysql_clear_password\0")
            print("GOT", receive(c)[1], flush=True)
            continue
        send(c, number + 1, FINE)
        while True:
            number, body = receive(c)
            if body[:1] == b"\1":
                break
            send(c, 1, b"\xfb/etc/hostname")
            number, body = receive(c)
            if body:
                print("GOT", body, flush=True)
                receive(c)
            send(c, number + 1, FINE)
    except (OSError, EOFError):
        pass
    finally:
        c.close()
