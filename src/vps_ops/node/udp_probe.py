"""Bounded diagnostic for a provisioned SOCKS5 UDP relay."""

import ipaddress
import json
import secrets
import socket
import struct
import sys


def read_exact(stream, length):
    data = b""
    while len(data) < length:
        chunk = stream.recv(length - len(data))
        if not chunk:
            raise OSError("Truncated SOCKS response")
        data += chunk
    return data


def relay_address(stream, kind, server):
    if kind == 1:
        address = ipaddress.ip_address(read_exact(stream, 4))
    elif kind == 4:
        address = ipaddress.ip_address(read_exact(stream, 16))
    else:
        raise ValueError("UDP relay must return a numeric address")
    return str(address) if not address.is_unspecified else server


def probe(config):
    host, port = config["host"], config["port"]
    auth = config.get("authentication")
    allowed = [ipaddress.ip_network(cidr) for cidr in config["relay_cidrs"]]
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with (
        socket.create_connection((host, port), 5) as stream,
        socket.socket(family, socket.SOCK_DGRAM) as udp,
    ):
        stream.sendall(b"\x05\x01" + (b"\x02" if auth else b"\x00"))
        if read_exact(stream, 2) != (b"\x05\x02" if auth else b"\x05\x00"):
            raise ValueError("Proxy did not accept the configured authentication method")
        if auth:
            username, password = (field.encode() for field in auth)
            if not 0 < len(username) <= 255 or not 0 < len(password) <= 255:
                raise ValueError("SOCKS authentication fields exceed protocol limits")
            stream.sendall(
                b"\x01" + bytes((len(username),)) + username + bytes((len(password),)) + password
            )
            if read_exact(stream, 2) != b"\x01\x00":
                raise ValueError("Proxy rejected authentication")
        stream.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        header = read_exact(stream, 4)
        if header[:3] != b"\x05\x00\x00":
            raise ValueError("Proxy rejected UDP association")
        relay = relay_address(stream, header[3], host)
        relay_port = int.from_bytes(read_exact(stream, 2), "big")
        if (
            not any(ipaddress.ip_address(relay) in cidr for cidr in allowed)
            or relay_port not in config["relay_ports"]
        ):
            raise ValueError("Proxy returned a relay outside the declared addresses and ports")
        udp.connect((relay, relay_port))
        udp.settimeout(4)
        for target in ("1.1.1.1", "8.8.8.8"):
            nonce = secrets.token_bytes(2)
            question = (
                nonce
                + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
            )
            destination = (
                b"\x00\x00\x00\x01" + ipaddress.ip_address(target).packed + struct.pack("!H", 53)
            )
            udp.send(destination + question)
            response = udp.recv(4096)
            if (
                len(response) < 22
                or response[:10] != destination
                or response[10:12] != nonce
                or not response[12] & 0x80
            ):
                raise ValueError("UDP reply does not match the expected destination and request")
    return {"host": relay, "port": relay_port}


if __name__ == "__main__":
    try:
        print(json.dumps(probe(json.load(sys.stdin))))
    except (KeyError, ValueError, OSError):
        raise SystemExit(1) from None
