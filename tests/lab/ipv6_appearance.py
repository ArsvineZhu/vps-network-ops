"""Verify marked IPv4/IPv6 SYNs and data transfer in isolated Linux namespaces."""

import argparse
import json
import os
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from vps_ops.appearance import IOS, LINUX, WINDOWS, configure, queue_config, queue_rules

V4 = "10.234.123.2"
V6 = "fd23:1234:5678::2"
PORT = 51286
SCRIPT = Path(__file__).resolve()
PYTHON = sys.executable


def run(*args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(args, capture_output=True, check=check, timeout=15)


def ns(name: str, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return run("ip", "netns", "exec", name, *args, check=check)


def listen(family: int) -> None:
    address = V4 if family == 4 else V6
    with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((address, PORT))
        server.listen()
        print("ready", flush=True)
        while True:
            connection, _ = server.accept()
            with connection:
                while data := connection.recv(65536):
                    connection.sendall(data)


def capture() -> None:
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003)) as wire:
        wire.bind(("wire", 0))
        print("ready", flush=True)
        while True:
            packet = wire.recv(65535)
            family = packet[0] >> 4 if packet else 0
            if family == 4 and len(packet) >= 40 and packet[9] == socket.IPPROTO_TCP:
                start, destination = 20, socket.inet_aton(V4)
                selected = packet[16:20] == destination
            elif family == 6 and len(packet) >= 60 and packet[6] == socket.IPPROTO_TCP:
                start, destination = 40, socket.inet_pton(socket.AF_INET6, V6)
                selected = packet[24:40] == destination
            else:
                continue
            if selected and packet[start + 2 : start + 4] == struct.pack("!H", PORT):
                if packet[start + 13] & 0x3F == 0x02:
                    print(packet.hex(), flush=True)


def send(family: int, mark: int) -> None:
    address = V4 if family == 4 else V6
    with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6) as conn:
        conn.settimeout(3)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        conn.connect((address, PORT))
        block = secrets.token_bytes(16384)
        for _ in range(32):
            conn.sendall(block)
            received = bytearray()
            while len(received) < len(block):
                data = conn.recv(len(block) - len(received))
                if not data:
                    raise RuntimeError("echo connection closed")
                received.extend(data)
            if received != block:
                raise RuntimeError("echo payload changed")


def wait_ready(path: Path, process: subprocess.Popen[bytes]) -> None:
    for _ in range(100):
        if path.exists() and path.stat().st_size:
            return
        if process.poll() is not None:
            break
        time.sleep(0.05)
    raise RuntimeError(f"process did not become ready: {path.name}")


def stop(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.terminate()
        process.wait(timeout=5)


def verify(syn: Path) -> None:
    suffix = secrets.token_hex(3)
    sender, receiver = f"v6s{suffix}", f"v6r{suffix}"
    with (
        tempfile.TemporaryDirectory(prefix="vps-ops-ipv6-test-") as directory,
        ExitStack() as stack,
    ):
        root = Path(directory)
        for name in (sender, receiver):
            run("ip", "netns", "add", name)
            stack.callback(run, "ip", "netns", "delete", name, check=False)
            run("ip", "-n", name, "link", "set", "lo", "up")
        run("ip", "link", "add", sender, "type", "veth", "peer", "name", receiver)
        for name, addr4, addr6 in (
            (sender, "10.234.123.1/24", "fd23:1234:5678::1/64"),
            (receiver, f"{V4}/24", f"{V6}/64"),
        ):
            run("ip", "link", "set", name, "netns", name)
            run("ip", "-n", name, "link", "set", name, "name", "wire")
            run("ip", "-n", name, "addr", "add", addr4, "dev", "wire")
            run("ip", "-n", name, "-6", "addr", "add", addr6, "dev", "wire", "nodad")
            run("ip", "-n", name, "link", "set", "wire", "up")
        run("ip", "-n", sender, "route", "add", "default", "via", V4, "dev", "wire")
        run("ip", "-n", sender, "-6", "route", "add", "default", "via", V6, "dev", "wire")
        ns(sender, PYTHON, str(SCRIPT), "routes")
        rules = root / "rules.nft"
        rules.write_text(
            "table inet test {\n chain output { type filter hook output priority filter; policy accept;\n"
            + queue_rules()
            + " }\n}\n"
        )
        ns(sender, "nft", "-f", str(rules))
        config = root / "syn.json"
        config.write_text(json.dumps(queue_config()))

        def start(name: str, mode: str, *args: str) -> subprocess.Popen[bytes]:
            log = root / (mode + "-" + (args[0] if args else "log"))
            output = stack.enter_context(log.open("wb"))
            process = subprocess.Popen(
                ["ip", "netns", "exec", name, PYTHON, str(SCRIPT), mode, *args],
                stdout=output,
                stderr=subprocess.STDOUT,
            )
            stack.callback(stop, process)
            wait_ready(log, process)
            return process

        start(receiver, "listen", "4")
        start(receiver, "listen", "6")
        capture_log = root / "capture-log"
        start(receiver, "capture")
        notify = root / "notify.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
            channel.bind(str(notify))
            channel.settimeout(5)
            queue = subprocess.Popen(
                ["ip", "netns", "exec", sender, str(syn.resolve()), "-config", str(config)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=os.environ | {"NOTIFY_SOCKET": str(notify)},
            )
            stack.callback(stop, queue)
            if channel.recv(32) != b"READY=1":
                raise RuntimeError("SYN queue did not initialize")
        for appearance in (LINUX, WINDOWS, IOS):
            for family in (4, 6):
                ns(sender, PYTHON, str(SCRIPT), "send", str(family), str(appearance.mark))
        lines: list[str] = []
        for _ in range(40):
            lines = capture_log.read_text().splitlines()[1:]
            if len(lines) >= 6:
                break
            time.sleep(0.05)
        if len(lines) != 6:
            raise RuntimeError(f"expected six SYN packets, received {len(lines)}")
        for line, appearance, family in zip(
            lines, (LINUX, LINUX, WINDOWS, WINDOWS, IOS, IOS), (4, 6, 4, 6, 4, 6), strict=True
        ):
            packet = bytes.fromhex(line)
            offset = 20 if family == 4 else 40
            ttl = packet[8] if family == 4 else packet[7]
            if ttl != appearance.ttl:
                raise RuntimeError(f"{appearance.name} IPv{family} hop limit {ttl}")
            if appearance.layout:
                options = packet[offset + 20 :]
                expected = (2, 1, 3, 1, 1, 4) if appearance == WINDOWS else (2, 1, 3, 1, 1, 8, 4)
                kinds = []
                scale = None
                at = 0
                while at < len(options) and options[at]:
                    kind = options[at]
                    kinds.append(kind)
                    if kind == 3:
                        scale = options[at + 2]
                    at += 1 if kind == 1 else options[at + 1]
                if tuple(kinds) != expected:
                    raise RuntimeError(f"{appearance.name} IPv{family} option order {kinds}")
                if scale != appearance.window_scale:
                    raise RuntimeError(f"{appearance.name} IPv{family} window scale {scale}")
                mss = struct.unpack_from("!H", options, 2)[0]
                if mss != (1460 if family == 4 else 1440):
                    raise RuntimeError(f"{appearance.name} IPv{family} MSS {mss}")
                if bool(packet[offset + 13] & 0xC0) != appearance.ecn:
                    raise RuntimeError(f"{appearance.name} IPv{family} ECN flags")
                pseudo = (
                    packet[12:20] + struct.pack("!BBH", 0, 6, len(packet) - 20)
                    if family == 4
                    else packet[8:40] + struct.pack("!I3xB", len(packet) - 40, 6)
                )
                words = struct.iter_unpack("!H", pseudo + packet[offset:])
                if sum(word for (word,) in words) % 65535:
                    raise RuntimeError(f"{appearance.name} IPv{family} TCP checksum")
                window = struct.unpack_from("!H", packet, offset + 14)[0]
                if window != appearance.syn_window:
                    raise RuntimeError(f"{appearance.name} IPv{family} window {window}")
        queue.send_signal(signal.SIGTERM)
        queue.wait(timeout=5)
        if (
            ns(sender, PYTHON, str(SCRIPT), "send", "6", str(WINDOWS.mark), check=False).returncode
            == 0
        ):
            raise RuntimeError("Windows IPv6 should fail closed when the queue stops")
        ns(sender, PYTHON, str(SCRIPT), "send", "6", str(LINUX.mark))
        print(json.dumps({"IPv4": "passed", "IPv6": "passed", "queue_failure": "closed"}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("verify", "routes", "listen", "capture", "send"))
    parser.add_argument("args", nargs="*")
    args = parser.parse_args()
    if args.mode == "verify":
        verify(Path(args.args[0]))
    elif args.mode == "routes":
        configure()
    elif args.mode == "listen":
        listen(int(args.args[0]))
    elif args.mode == "capture":
        capture()
    else:
        send(int(args.args[0]), int(args.args[1]))
