"""Exercise OpenVPN packet forwarding, IPv6 rejection, and revocation over two isolated links."""

import argparse
import base64
import secrets
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import yaml
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from probes import PAYLOAD, TCP, V4, V6

from vps_ops import openvpn
from vps_ops.cli import main
from vps_ops.fleet import Fleet, PacketVPN
from vps_ops.manifest import load_bundle
from vps_ops.workspace import Workspace

ENTRY = "192.0.2.7"
PORT = 62981
PROBES = Path(__file__).with_name("probes.py")


def run(*args: str | Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    command = list(map(str, args))
    result = subprocess.run(command, capture_output=True, text=True, timeout=20, check=False)
    if check and result.returncode:
        raise RuntimeError(f"{' '.join(command)}: {result.stderr or result.stdout}")
    return result


def ns(name: str, *args: str | Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run("ip", "netns", "exec", name, *args, check=check)


@contextmanager
def process(name: str, log: Path, *args: str | Path) -> Iterator[subprocess.Popen[bytes]]:
    with log.open("wb") as stream:
        child = subprocess.Popen(
            ["ip", "netns", "exec", name, *map(str, args)],
            stdout=stream,
            stderr=subprocess.STDOUT,
        )
    try:
        yield child
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=4)


def wait_for(ready: Callable[[], bool], description: str, timeout: int = 12) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if ready():
            return
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for {description}")


def link(
    left: str, right: str, ip4: tuple[str, str], ip6: tuple[str, str], delay: str, mtu: int = 1500
) -> None:
    run(
        "ip", "-n", left, "link", "add", right, "type", "veth", "peer", "name", left, "netns", right
    )
    for name, interface, address, address6 in zip(
        (left, right), (right, left), ip4, ip6, strict=True
    ):
        run("ip", "-n", name, "addr", "add", f"{address}/24", "dev", interface)
        run("ip", "-n", name, "-6", "addr", "add", f"{address6}/64", "dev", interface, "nodad")
        run("ip", "-n", name, "link", "set", interface, "mtu", str(mtu), "up")
        ns(name, "tc", "qdisc", "add", "dev", interface, "root", "netem", "delay", delay)


def topology(
    stack: ExitStack, gateway: str, client: str, other: str, target: str, outer_mtu: int
) -> None:
    for name in (gateway, client, other, target):
        run("ip", "netns", "add", name)
        stack.callback(run, "ip", "netns", "delete", name)
        run("ip", "-n", name, "link", "set", "lo", "up")
    link(
        client,
        gateway,
        ("192.0.2.2", ENTRY),
        ("fd45:bb28:91c7::2", "fd45:bb28:91c7::1"),
        "25ms",
        outer_mtu,
    )
    link(
        other,
        gateway,
        ("198.51.100.2", "198.51.100.1"),
        ("fd45:bb28:91c6::2", "fd45:bb28:91c6::1"),
        "25ms",
        outer_mtu,
    )
    link(gateway, target, ("10.231.60.254", V4), ("fd45:bb28:91c8::fe", V6), "10ms")
    run("ip", "-n", client, "route", "add", "default", "via", ENTRY)
    run("ip", "-n", client, "-6", "route", "add", "default", "via", "fd45:bb28:91c7::1")
    run("ip", "-n", other, "route", "add", "default", "via", "198.51.100.1")
    run("ip", "-n", other, "-6", "route", "add", "default", "via", "fd45:bb28:91c6::1")
    run("ip", "-n", target, "route", "add", "default", "via", "10.231.60.254")
    run("ip", "-n", target, "-6", "route", "add", "default", "via", "fd45:bb28:91c8::fe")
    ns(gateway, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")


def create_workspace(root: Path, inner_mtu: int) -> tuple[Workspace, Fleet, Path]:
    example = Fleet.model_validate(
        yaml.safe_load((Path(__file__).parents[2] / "examples" / "ipv4-only.yaml").read_bytes())
    )
    private = X25519PrivateKey.generate()
    reality_key = root / "reality.key"
    reality_key.write_bytes(base64.urlsafe_b64encode(private.private_bytes_raw()).rstrip(b"="))
    public_key = base64.urlsafe_b64encode(private.public_key().public_bytes_raw()).decode()[:-1]
    fleet = example.model_copy(
        update={
            "address": IPv4Address(ENTRY),
            "domain": "sub.lab.test",
            "reality": example.reality.model_copy(update={"public_key": public_key}),
            "openvpn": PacketVPN(
                port=PORT, subnet=IPv4Network("10.231.61.0/24"), dns=IPv4Address(V4), mtu=inner_mtu
            ),
        }
    )
    fleet_file = root / "fleet.json"
    fleet_file.write_text(fleet.model_dump_json())
    password, certificate, key = (
        root / name for name in ("vault-password", "leaf.pem", "leaf.key")
    )
    password.touch(mode=0o600)
    password.write_text(secrets.token_urlsafe())
    run(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-noenc",
        "-days",
        "1",
        "-subj",
        f"/CN={fleet.domain}",
        "-addext",
        f"subjectAltName=DNS:{fleet.domain}",
        "-out",
        certificate,
        "-keyout",
        key,
    )
    ws = Workspace(root / "workspace", password)
    controller = ["--workspace", str(ws.path), "--vault-password-file", str(password)]
    operations = (
        (
            "init",
            "--fleet",
            fleet_file,
            "--reality-key",
            reality_key,
            "--certificate",
            certificate,
            "--tls-key",
            key,
        ),
        ("device", "add", "first", "--platform", "windows"),
        ("device", "add", "packet", "--platform", "windows", "--openvpn"),
        ("device", "openvpn", "first"),
        ("device", "export", "packet", "--format", "openvpn", "--output", root / "client.ovpn"),
        ("device", "export", "first", "--format", "openvpn", "--output", root / "other.ovpn"),
    )
    for operation in operations:
        if main([*controller, *map(str, operation)]):
            raise RuntimeError(f"controller command {operation[:2]} failed")
    return ws, fleet, root / "client.ovpn"


def build(ws: Workspace, release: Path) -> Path:
    result = main(
        [
            "--workspace",
            str(ws.path),
            "--vault-password-file",
            str(ws.password_file),
            "build",
            "--output",
            str(release),
            "--install-root",
            str(release),
        ]
    )
    if result:
        raise RuntimeError("controller failed to build OpenVPN release")
    _, manifest = load_bundle(release)
    assert manifest.get("packet_vpn") == {"interface": openvpn.TUN, "dco": False}
    assert ("udp", ENTRY, PORT) in manifest["listeners"]
    return release / "server.nft"


@dataclass(frozen=True)
class Capture:
    source: str
    ttl: int
    ip_flags: int
    tcp_header: bytes


def first_ip_packet(path: Path) -> bytes:
    data = path.read_bytes()
    order = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    link_type = int.from_bytes(data[20:24], "little" if order == "<" else "big")
    return data[40 + {1: 14, 101: 0}[link_type] :]


def captured_syn(path: Path) -> Capture:
    ip = first_ip_packet(path)
    length = (ip[0] & 0x0F) * 4
    tcp = ip[length:]
    header_length = (tcp[12] >> 4) * 4
    # NAT recalculates the TCP checksum for the translated IPv4 pseudo-header.
    stable_header = tcp[:16] + tcp[18:header_length]
    return Capture(
        socket.inet_ntoa(ip[12:16]), ip[8], struct.unpack("!H", ip[6:8])[0], stable_header
    )


def persistent_echo(ready: Path, revoked: Path) -> None:
    with socket.create_connection((V4, TCP), timeout=4) as conn:
        for _ in range(16):
            conn.sendall(PAYLOAD)
            assert conn.recv(len(PAYLOAD), socket.MSG_WAITALL) == PAYLOAD
        ready.touch()
        wait_for(revoked.is_file, "firewall revocation to take effect", timeout=24)
        conn.sendall(PAYLOAD)
        try:
            reply = conn.recv(len(PAYLOAD))
        except OSError:
            return
        if reply:
            raise RuntimeError("revoked TCP flow carried data")


def ipv4_identity(client: str, other: str, other_address: str, server_log: Path) -> None:
    ns(other, "ping", "-c1", "-W2", "-I", other_address, V4)
    run("ip", "-n", client, "addr", "add", f"{other_address}/32", "dev", "tun0")
    try:
        refused = ns(client, "ping", "-c1", "-W2", "-I", other_address, V4, check=False)
        assert refused.returncode != 0
        assert f"bad source address from client [{other_address}]" in server_log.read_text()
    finally:
        run("ip", "-n", client, "addr", "del", f"{other_address}/32", "dev", "tun0")
    ns(other, "ping", "-c1", "-W2", "-I", other_address, V4)


def packet_mtu(root: Path, gateway: str, client: str, inner_mtu: int, outer_mtu: int) -> None:
    log, capture = root / "tcpdump-outer.log", root / "outer.pcap"
    with process(
        gateway,
        log,
        "tcpdump",
        "-ni",
        client,
        "-U",
        "-c1",
        "-w",
        capture,
        f"udp dst port {PORT} and ip[2:2] > {inner_mtu}",
    ) as tcpdump:
        wait_for(lambda: "listening on" in log.read_text(), "outer capture")
        ns(client, "ping", "-c1", "-W2", "-M", "do", "-s", str(inner_mtu - 28), V4)
        assert tcpdump.wait(timeout=6) == 0
    ip = first_ip_packet(capture)
    total_length, fragment = struct.unpack("!H2xH", ip[2:8])
    assert inner_mtu < total_length <= outer_mtu
    assert fragment & 0x3FFF == 0
    print(
        f"Inner IPv4 {inner_mtu} bytes, outer IPv4 {total_length} bytes, no fragmentation",
        flush=True,
    )


def http3(root: Path, client: str, target: str, caddy: Path) -> None:
    from applications import HTTP3_PORT

    config = root / "http3.Caddyfile"
    certificate, key = root / "leaf.pem", root / "leaf.key"
    config.write_text(
        "{\n  admin off\n  auto_https disable_redirects\n}\n"
        f"https://sub.lab.test:{HTTP3_PORT} {{\n  bind {V4}\n"
        f'  tls "{certificate}" "{key}"\n  respond "isolated HTTP/3 response" 200\n}}\n'
    )
    with process(
        target,
        root / "http3.log",
        "env",
        f"XDG_CONFIG_HOME={root / 'xdg-config'}",
        f"XDG_DATA_HOME={root / 'xdg-data'}",
        caddy,
        "run",
        "--adapter",
        "caddyfile",
        "--config",
        config,
    ):
        wait_for(
            lambda: bool(ns(target, "ss", "-H", "-lun", f"sport = :{HTTP3_PORT}").stdout),
            "HTTP/3 receiver",
        )
        ns(
            client,
            sys.executable,
            Path(__file__).with_name("applications.py"),
            "http3",
            certificate,
        )
    print("HTTP/3 completed a verified request over OpenVPN TUN", flush=True)


def scenario(root: Path, inner_mtu: int, outer_mtu: int, caddy: Path | None) -> None:
    ws, fleet, client_config = create_workspace(root, inner_mtu)
    _, registry = ws.load()
    assigned = openvpn.assignments(fleet, registry)
    peer = assigned["packet"]
    assert peer.address.compressed == "10.231.61.2"
    release = root / "release"
    nft = build(ws, release)

    suffix = secrets.token_hex(3)
    gateway, client, other, target = [name + suffix for name in ("ovg", "ovc", "ovo", "ovt")]
    with ExitStack() as stack:
        topology(stack, gateway, client, other, target, outer_mtu)
        echo_log = root / "echo.log"
        stack.enter_context(process(target, echo_log, sys.executable, PROBES, "serve"))
        wait_for(lambda: "ready" in echo_log.read_text(), "receiver")
        ns(client, sys.executable, PROBES, "direct", "tcp", V6)
        ns(gateway, "nft", "-f", nft)

        server_log = root / "server.log"
        daemon = stack.enter_context(
            process(
                gateway,
                server_log,
                "openvpn",
                "--config",
                release / "openvpn/server.conf",
                "--verb",
                "4",
            )
        )
        wait_for(
            lambda: "Initialization Sequence Completed" in server_log.read_text(), "OpenVPN server"
        )
        link_details = run("ip", "-n", gateway, "-d", "-j", "link", "show", openvpn.TUN).stdout
        print(link_details.strip(), flush=True)

        client_log = root / "client.log"
        tunnel = stack.enter_context(
            process(client, client_log, "openvpn", "--config", client_config, "--disable-dco")
        )
        wait_for(
            lambda: "Initialization Sequence Completed" in client_log.read_text(), "OpenVPN client"
        )
        other_log = root / "other.log"
        stack.enter_context(
            process(other, other_log, "openvpn", "--config", root / "other.ovpn", "--disable-dco")
        )
        wait_for(
            lambda: "Initialization Sequence Completed" in other_log.read_text(),
            "second OpenVPN client",
        )
        ipv4_identity(client, other, str(assigned["first"].address), server_log)
        assert "dev tun0" in run("ip", "-n", client, "route", "get", V4).stdout
        assert "dev tun0" in run("ip", "-n", client, "-6", "route", "get", V6).stdout
        refusal = ns(client, sys.executable, PROBES, "direct", "tcp", V6, check=False)
        assert refusal.returncode != 0
        ns(client, sys.executable, PROBES, "direct", "udp", V4)
        packet_mtu(root, gateway, client, inner_mtu, outer_mtu)
        if caddy is not None:
            http3(root, client, target, caddy)

        captures = []
        for name, device, label in ((client, "tun0", "client"), (target, gateway, "receiver")):
            capture_log = root / f"tcpdump-{label}.log"
            captures.append(
                stack.enter_context(
                    process(
                        name,
                        capture_log,
                        "tcpdump",
                        "-ni",
                        device,
                        "-U",
                        "-c1",
                        "-w",
                        root / f"{label}.pcap",
                        f"tcp dst port {TCP} and tcp[tcpflags] & tcp-syn != 0",
                    )
                )
            )
            wait_for(lambda log=capture_log: "listening on" in log.read_text(), f"{label} capture")

        ready, revoke = root / "echo-ready", root / "echo-revoked"
        retained = stack.enter_context(
            process(
                client,
                root / "retained.log",
                sys.executable,
                Path(__file__),
                "--retained",
                ready,
                revoke,
            )
        )
        wait_for(ready.is_file, "persistent TCP echo")
        assert all(capture.wait(timeout=6) == 0 for capture in captures)
        outgoing = captured_syn(root / "client.pcap")
        incoming = captured_syn(root / "receiver.pcap")
        assert outgoing.source == str(peer.address)
        assert incoming.source == ENTRY
        assert outgoing.ttl == incoming.ttl + 1
        assert outgoing.ip_flags == incoming.ip_flags
        assert outgoing.tcp_header == incoming.tcp_header
        assert incoming.tcp_header[18:22] == struct.pack("!BBH", 2, 4, inner_mtu - 40)
        print(
            f"SYN {outgoing.source} → {incoming.source}, TTL {outgoing.ttl} → {incoming.ttl}, "
            f"MSS {inner_mtu - 40}",
            flush=True,
        )
        stats = ns(target, "ss", "-tin", f"sport = :{TCP}").stdout.strip()
        min_rtt = next(float(field[7:]) for field in stats.split() if field.startswith("minrtt:"))
        assert min_rtt >= 60, "Receiver RTT skipped at least part of the two-link delay"
        print(stats, flush=True)

        ws.revoke("packet")
        revoked_release = root / "revoked"
        nft = root / "replace.nft"
        nft.write_bytes(b"delete table inet vps_ops\n" + build(ws, revoked_release).read_bytes())
        ns(gateway, "nft", "-f", nft)
        revoke.touch()
        assert retained.wait(timeout=8) == 0
        ns(other, sys.executable, PROBES, "direct", "tcp", V4)
        tunnel.terminate()
        tunnel.wait(timeout=8)
        daemon.terminate()
        daemon.wait(timeout=8)
        revoked_server = root / "revoked-server.log"
        stack.enter_context(
            process(
                gateway,
                revoked_server,
                "openvpn",
                "--config",
                revoked_release / "openvpn/server.conf",
            )
        )
        wait_for(
            lambda: "Initialization Sequence Completed" in revoked_server.read_text(),
            "revoked release",
        )
        stack.enter_context(
            process(
                client,
                root / "revoked-client.log",
                "openvpn",
                "--config",
                client_config,
                "--disable-dco",
            )
        )
        wait_for(
            lambda: "certificate revoked" in revoked_server.read_text(),
            "revoked certificate denial",
        )

    print(
        "IPv4 TCP/UDP and IPv6 rejection passed. Revocation stopped the active TCP flow and denied reconnect.",
        flush=True,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--output", type=Path)
    operation.add_argument("--retained", nargs=2, type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--ethernet-mtu", action="store_true")
    parser.add_argument("--caddy", type=Path)
    args = parser.parse_args()
    if args.retained:
        persistent_echo(*args.retained)
    else:
        path: Path = args.output.resolve()
        path.mkdir(mode=0o700)
        inner_mtu, outer_mtu = (1500, 1600) if args.ethernet_mtu else (1400, 1500)
        scenario(path, inner_mtu, outer_mtu, args.caddy.resolve() if args.caddy else None)
