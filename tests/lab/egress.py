"""Capture real Xray outbound SYNs and complete TLS over an isolated IPv4 link."""

import argparse
import json
import os
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from socketserver import BaseRequestHandler, ThreadingTCPServer
from time import sleep

import yaml
from acceptance import await_ready, ns, run, start, topology
from probes import expect, header

from vps_ops.bundle import compile_bundle, write_bundle
from vps_ops.fleet import Device, Fleet, Material, Registry, new_device
from vps_ops.node_package import build_node
from vps_ops.syn import checksum

TARGET = "10.231.59.2"
PORT = 51286
ETHERNET_MSS = 1460
WINDOW = 28000
TTL = 97
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).resolve()
PYTHON = sys.executable


def tcp_info(conn: socket.socket) -> dict[str, int]:
    info = conn.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 152)
    return {
        "rtt_us": int(struct.unpack_from("=I", info, 68)[0]),
        "min_rtt_us": int(struct.unpack_from("=I", info, 148)[0]),
        "send_mss": int(struct.unpack_from("=I", info, 16)[0]),
        "timestamps": int(bool(info[5] & 1)),
    }


def receive(folder: Path) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "tls.pem", folder / "tls.key")

    class Handler(BaseRequestHandler):
        def handle(self) -> None:
            with context.wrap_socket(self.request, server_side=True) as conn:
                print(json.dumps(tcp_info(conn)), flush=True)
                while data := conn.recv(65536):
                    conn.sendall(data)
                print(json.dumps(tcp_info(conn)), flush=True)
                conn.unwrap().close()

    with ThreadingTCPServer((TARGET, PORT), Handler) as listener:
        listener.serve_forever()


def dial(proxy: int, credentials: str, folder: Path, persistent: bool) -> None:
    username, password = credentials.encode().split(b":", 1)
    with socket.create_connection(("127.0.0.1", proxy), timeout=3) as raw:
        raw.sendall(b"\x05\x01\x02")
        assert expect(raw, 2) == b"\x05\x02"
        raw.sendall(bytes((1, len(username))) + username + bytes((len(password),)) + password)
        assert expect(raw, 2) == b"\x01\x00"
        header(raw, 1, TARGET, PORT)
        tls = ssl.create_default_context(cafile=str(folder / "tls.pem"))
        with tls.wrap_socket(raw, server_hostname=TARGET) as conn:
            conn.sendall(b"ready")
            assert expect(conn, 5) == b"ready"
            if persistent:
                (folder / "warm").touch()
                for _ in range(120):
                    if (folder / "stopped").exists():
                        break
                    sleep(0.05)
                else:
                    raise RuntimeError("queue shutdown was never triggered")
            block = secrets.token_bytes(64 * 1024)
            for _ in range(32):
                conn.sendall(block)
                assert expect(conn, len(block)) == block
            conn.unwrap().close()


def capture() -> None:
    protocol = socket.htons(0x0800)
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, protocol) as wire:
        wire.bind(("wire", 0))
        print("ready", flush=True)
        while True:
            packet = wire.recv(65535)
            if (
                len(packet) >= 40
                and packet[0] == 0x45
                and packet[9] == socket.IPPROTO_TCP
                and packet[16:20] == socket.inet_aton(TARGET)
                and packet[22:24] == struct.pack("!H", PORT)
                and packet[33] & 0x12 == 0x02
            ):
                print(packet.hex(), flush=True)


def syns(log: Path) -> list[bytes]:
    return [bytes.fromhex(line) for line in log.read_text().splitlines()[1:]]


def wait_for(
    path: Path, process: subprocess.Popen[bytes], state: str, *, marker: bool = False
) -> None:
    for _ in range(120):
        if path.exists() and (marker or path.stat().st_size):
            return
        if process.poll() is not None:
            break
        sleep(0.05)
    raise RuntimeError(f"timed out waiting for {state}; inspect the isolation logs")


def verify(xray: Path, folder: Path, max_segment: int | None) -> None:
    raw = yaml.safe_load((ROOT / "examples/ipv4-only.yaml").read_text())
    raw["address"] = "10.231.59.1"
    shaped_policy: dict[str, object] = {
        "window_clamp": 4_194_240,
        "ttl": TTL,
        "syn_window": WINDOW,
        "drop_timestamp": True,
        "options": ["mss", "nop", "ws", "nop", "nop", "sack"],
    }
    if max_segment is not None:
        shaped_policy["max_segment"] = max_segment
    raw["tcp_egress"] = {"shaped": shaped_policy}
    expected_mss = min(max_segment, ETHERNET_MSS) if max_segment is not None else ETHERNET_MSS
    fleet = Fleet.model_validate(raw)
    shaped = new_device("shaped", "windows", 62642, 24981)
    native = new_device("native", "windows", 62643, 24982)
    registry = Registry.model_validate(
        {"reality_private_key": "A" * 43, "devices": [shaped, native]}
    )
    cert, key = folder / "tls.pem", folder / "tls.key"
    run(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        2,
        "-subj",
        f"/CN={fleet.domain}",
        "-addext",
        f"subjectAltName=DNS:{fleet.domain},IP:{TARGET}",
        "-out",
        cert,
        "-keyout",
        key,
    )
    release = folder / "current"
    write_bundle(
        release,
        compile_bundle(fleet, registry, Material(certificate=cert, private_key=key), str(release)),
    )
    node = folder / "vps-ops-node.pyz"
    build_node(node)
    token = secrets.token_hex(3)
    proxy, target = f"vep{token}", f"vet{token}"
    pcap, receiver = folder / "syns.hex", folder / "receiver.log"

    def request(device: Device, *, keep_open: bool = False) -> list[str]:
        auth = f"{device.id}:{device.socks_password.get_secret_value()}"
        return [
            PYTHON,
            str(SCRIPT),
            "dial",
            str(device.socks_port),
            auth,
            str(folder),
            str(int(keep_open)),
        ]

    with ExitStack() as stack:
        topology(stack, proxy, target)
        for namespace in (proxy, target):
            ns(namespace, "tc", "qdisc", "add", "dev", "wire", "root", "netem", "delay", "10ms")
        ns(proxy, "sysctl", "-q", "-w", "net.ipv4.tcp_rmem=4096 524288 16777216")
        ns(proxy, "nft", "-f", release / "server.nft")
        probe = start(stack, target, [PYTHON, SCRIPT, "receive", folder], receiver)
        await_ready(target, PORT, probe)
        capture_process = start(stack, target, [PYTHON, SCRIPT, "capture"], pcap)
        wait_for(pcap, capture_process, "SYN capture")
        xray_process = start(
            stack, proxy, [xray, "run", "-config", release / "xray.json"], folder / "xray.log"
        )
        for device in (native, shaped):
            await_ready(proxy, device.socks_port, xray_process)
        ns(proxy, *request(native))
        (baseline,) = syns(pcap)
        assert baseline[8] == 64 and baseline[40:44] == struct.pack("!BBH", 2, 4, ETHERNET_MSS)

        notify = folder / "notify"
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
            channel.bind(str(notify))
            channel.settimeout(5)
            queue = start(
                stack,
                proxy,
                [PYTHON, node, "syn-egress", "--root", folder],
                folder / "queue.log",
                os.environ | {"NOTIFY_SOCKET": str(notify)},
            )
            assert channel.recv(32) == b"READY=1"

        # Drop the first SYN at the receiver after capture, forcing a retransmission.
        ns(target, "nft", "add", "table", "inet", "loss")
        ns(
            target,
            "nft",
            "add",
            "chain",
            "inet",
            "loss",
            "input",
            "{ type filter hook input priority 0; }",
        )
        ns(
            target,
            "nft",
            "add",
            "rule",
            "inet",
            "loss",
            "input",
            "tcp",
            "dport",
            PORT,
            "tcp",
            "flags",
            "&",
            "(syn|ack)",
            "==",
            "syn",
            "drop",
        )
        session = start(stack, proxy, request(shaped, keep_open=True), folder / "session.log")
        for _ in range(60):
            if len(syns(pcap)) > 1:
                break
            sleep(0.02)
        else:
            raise RuntimeError("first shaped SYN did not reach the receiver")
        ns(target, "nft", "delete", "table", "inet", "loss")
        wait_for(folder / "warm", session, "TLS establishment", marker=True)
        captured = syns(pcap)[1:]
        assert len(captured) >= 2
        syn = captured[0]
        assert struct.unpack_from("!H", syn, 34)[0] == WINDOW
        assert (
            syn[40:]
            == struct.pack("!BBH", 2, 4, expected_mss) + b"\x01\x03\x03\x06\x01\x01\x04\x02"
        )
        for packet in captured:
            assert packet[8] == TTL and checksum(packet[:20]) == 0
            assert packet[20:] == syn[20:]
            pseudo = packet[12:20] + struct.pack("!BBH", 0, 6, len(packet) - 20)
            assert checksum(pseudo + packet[20:]) == 0

        queue.terminate()
        assert queue.wait(5) == 0
        (folder / "stopped").touch()
        assert session.wait(10) == 0, (folder / "session.log").read_text()
        assert ns(proxy, *request(shaped), check=False).returncode
        assert syns(pcap)[1:] == captured
        ns(proxy, *request(native))
        assert len(syns(pcap)) == len(captured) + 2
        native_first, native_sustained, shaped_first, shaped_sustained, _, _ = [
            json.loads(line) for line in receiver.read_text().splitlines()
        ]
        assert shaped_first["timestamps"] == 0 and shaped_first["send_mss"] == expected_mss
        assert native_first["timestamps"] == 1
        assert min(native_sustained["min_rtt_us"], shaped_sustained["min_rtt_us"]) >= 16000
        print(
            json.dumps(
                {
                    "native_syn": baseline.hex(),
                    "shaped_syn": syn.hex(),
                    "shaped_syn_copies": len(captured),
                    "native_target_first": native_first,
                    "native_target_sustained": native_sustained,
                    "shaped_target_first": shaped_first,
                    "shaped_target_sustained": shaped_sustained,
                    "queue_counters": json.loads((folder / "queue.log").read_text()),
                },
                indent=2,
            )
        )


def main() -> None:
    match sys.argv[1:]:
        case ["receive", folder]:
            receive(Path(folder))
        case ["capture"]:
            capture()
        case ["dial", proxy, auth, folder, persistent]:
            dial(int(proxy), auth, Path(folder), persistent == "1")
        case _:
            parser = argparse.ArgumentParser(description=__doc__)
            parser.add_argument("--xray", type=Path, required=True)
            parser.add_argument("--output", type=Path, required=True)
            parser.add_argument("--max-segment", type=int, help="exercise an explicit TCP MSS cap")
            args = parser.parse_args()
            args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
            folder = Path(tempfile.mkdtemp(prefix="tcp-egress-", dir=args.output))
            print(f"TCP egress artifacts in {folder}", flush=True)
            verify(args.xray.resolve(), folder, args.max_segment)


if __name__ == "__main__":
    main()
