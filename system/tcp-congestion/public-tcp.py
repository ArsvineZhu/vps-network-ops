"""Set congestion control on sing-box's public TCP listeners only."""

import ctypes
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path


def command(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=5).stdout


def listeners():
    config = json.loads(Path("/etc/vps-ops/singbox/public.json").read_bytes())
    ports = {
        inbound["listen_port"]
        for inbound in config["inbounds"]
        if inbound["tag"] in {"in_reality", "in_anytls"} and inbound["type"] in {"vless", "anytls"}
    }
    if not ports:
        raise RuntimeError("No public VLESS or AnyTLS listeners are configured")
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        pid = int(command("systemctl", "show", "vps-public.service", "-p", "MainPID", "--value"))
        found = {}
        if pid:
            for line in command("ss", "-H", "-lntp").splitlines():
                port = int(line.split()[3].rsplit(":", 1)[1])
                match = re.search(rf"\bpid={pid},fd=(\d+)\b", line)
                if port in ports and match:
                    found[port] = int(match[1])
            if found.keys() == ports:
                return pid, found
        time.sleep(0.2)
    raise RuntimeError("The configured public TCP listeners did not start")


def configure(mode):
    if os.uname().machine not in {"x86_64", "aarch64"}:
        raise RuntimeError("pidfd_getfd is supported on amd64 and arm64")
    pid, descriptors = listeners()
    if mode == "bbr":
        command("/usr/sbin/modprobe", "tcp_bbr")
    libc = ctypes.CDLL(None, use_errno=True)
    pidfd = os.pidfd_open(pid)
    sockets = {}
    try:
        for port, descriptor in descriptors.items():
            fd = libc.syscall(438, pidfd, descriptor, 0)
            if fd < 0:
                code = ctypes.get_errno()
                raise OSError(code, os.strerror(code))
            sockets[port] = socket.socket(fileno=fd)
        option = socket.TCP_CONGESTION

        def read(listener):
            return listener.getsockopt(socket.IPPROTO_TCP, option, 32).split(b"\0", 1)[0]

        previous = {port: read(listener) for port, listener in sockets.items()}
        if mode != "read":
            try:
                for listener in sockets.values():
                    listener.setsockopt(socket.IPPROTO_TCP, option, mode.encode())
                if any(read(listener) != mode.encode() for listener in sockets.values()):
                    raise RuntimeError("A public TCP listener retained its previous algorithm")
            except (OSError, RuntimeError):
                for port, listener in sockets.items():
                    listener.setsockopt(socket.IPPROTO_TCP, option, previous[port])
                raise
        return {port: read(listener).decode() for port, listener in sockets.items()}
    finally:
        for listener in sockets.values():
            listener.close()
        os.close(pidfd)


if __name__ == "__main__":
    if os.geteuid() != 0 or len(sys.argv) != 2 or sys.argv[1] not in {"bbr", "cubic", "read"}:
        raise SystemExit("Run as root with bbr, cubic or read")
    print(json.dumps(configure(sys.argv[1]), sort_keys=True))
