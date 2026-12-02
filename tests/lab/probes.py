"""Wire probes executed inside the isolated client namespace."""

import socket
import struct
import sys
import time
from pathlib import Path

V4 = "10.231.60.1"
V6 = "fd45:bb28:91c8::1"
TCP = 51286
UDP = 53625
PAYLOAD = b"vps-ops-isolated-echo"


def expect(conn, n):
    out = bytearray()
    while len(out) < n:
        data = conn.recv(n - len(out))
        if not data:
            raise OSError("connection closed before reply")
        out.extend(data)
    return bytes(out)


def header(conn, command, address, port):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    kind = 4 if family == socket.AF_INET6 else 1
    payload = bytes([kind]) + socket.inet_pton(family, address) + struct.pack("!H", port)
    conn.sendall(bytes([5, command, 0]) + payload)
    version, status, reserved, kind = expect(conn, 4)
    if version != 5 or reserved != 0 or status:
        raise OSError(f"SOCKS request rejected ({status})")
    if kind == 1:
        addr = socket.inet_ntoa(expect(conn, 4))
    elif kind == 4:
        addr = socket.inet_ntop(socket.AF_INET6, expect(conn, 16))
    else:
        addr = expect(conn, expect(conn, 1)[0]).decode()
    return addr, struct.unpack("!H", expect(conn, 2))[0]


def proxy(port, mode):
    with socket.create_connection(("127.0.0.1", port), 4) as conn:
        conn.sendall(b"\x05\x01\x00")
        if expect(conn, 2) != b"\x05\x00":
            raise OSError("unexpected SOCKS method")
        if mode == "tcp":
            header(conn, 1, V4, TCP)
            conn.sendall(PAYLOAD)
            return expect(conn, len(PAYLOAD))
        if mode == "ipv6":
            header(conn, 1, V6, TCP)
            conn.sendall(PAYLOAD)
            return expect(conn, len(PAYLOAD))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            udp.settimeout(4)
            address, relay = header(conn, 3, "127.0.0.1", udp.getsockname()[1])
            if address == "0.0.0.0":
                address = "127.0.0.1"
            udp.connect((address, relay))
            udp.send(bytes([0, 0, 0, 1]) + socket.inet_aton(V4) + struct.pack("!H", UDP) + PAYLOAD)
            packet = udp.recv(256)
            if not packet.startswith(bytes([0, 0, 0, 1])):
                raise OSError("invalid SOCKS datagram")
            return packet[10:]


def direct(mode, address):
    if mode == "tcp":
        with socket.create_connection((address, TCP), 3) as conn:
            conn.sendall(PAYLOAD)
            return expect(conn, len(PAYLOAD))
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as conn:
        conn.settimeout(3)
        conn.connect((address, UDP))
        conn.send(PAYLOAD)
        return conn.recv(256)


def retained(ready: Path, revoked: Path):
    with socket.create_connection((V4, TCP), 4) as conn:
        conn.sendall(PAYLOAD)
        if expect(conn, len(PAYLOAD)) != PAYLOAD:
            raise OSError("unexpected initial echo")
        ready.touch()
        for _ in range(40):
            if revoked.exists():
                break
            time.sleep(0.1)
        else:
            raise OSError("revocation was not triggered")
        try:
            conn.sendall(PAYLOAD)
            expect(conn, len(PAYLOAD))
        except OSError:
            return
        raise OSError("revoked flow carried payload")


def serve():
    import socketserver
    from threading import Thread

    class TCPHandler(socketserver.BaseRequestHandler):
        def handle(self):
            while data := self.request.recv(256):
                self.request.sendall(data)

    class UDPHandler(socketserver.BaseRequestHandler):
        def handle(self):
            data, conn = self.request
            conn.sendto(data, self.client_address)

    class TCP4(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    class TCP6(TCP4):
        address_family = socket.AF_INET6

    class UDP6(socketserver.ThreadingUDPServer):
        address_family = socket.AF_INET6

    servers = [
        TCP4((V4, TCP), TCPHandler),
        TCP6((V6, TCP), TCPHandler),
        socketserver.ThreadingUDPServer((V4, UDP), UDPHandler),
        UDP6((V6, UDP), UDPHandler),
    ]
    for server in servers[:-1]:
        Thread(target=server.serve_forever, daemon=True).start()
    print("ready", flush=True)
    servers[-1].serve_forever()


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve()
    elif sys.argv[1] == "retained":
        retained(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        try:
            result = (
                proxy(int(sys.argv[3]), sys.argv[2])
                if sys.argv[1] == "proxy"
                else direct(sys.argv[2], sys.argv[3])
            )
            if result != PAYLOAD:
                raise OSError("unexpected echo result")
        except OSError as exc:
            sys.exit(str(exc))
