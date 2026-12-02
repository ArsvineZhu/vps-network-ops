"""Rewrite only the initial TCP SYN on explicitly selected IPv4 exits."""

import ctypes as c
import errno
import json
import os
import select
import signal
import socket
import struct
from pathlib import Path
from types import FrameType
from typing import TypedDict, cast

QUEUE = 31909
KINDS = {"mss": 2, "ws": 3, "sack": 4, "timestamp": 8}
LENGTHS = {2: 4, 3: 3, 4: 2, 8: 10}
NF_DROP = 0
NF_ACCEPT = 1
NFQNL_COPY_PACKET = 2


class SynProfile(TypedDict):
    options: list[str]
    drop_timestamp: bool
    syn_window: int | None


def checksum(data: bytes) -> int:
    total = sum(value for (value,) in struct.iter_unpack("!H", data + b"\0" * (len(data) % 2)))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def options_from(header: bytes) -> list[tuple[int, bytes]]:
    result: list[tuple[int, bytes]] = []
    seen: set[int] = set()
    at = 0
    while at < len(header):
        kind = header[at]
        if kind == 0:
            if any(header[at:]):
                raise ValueError("invalid TCP SYN option padding")
            break
        length = 1 if kind == 1 else LENGTHS.get(kind)
        if length is None or at + length > len(header):
            raise ValueError("unsupported TCP SYN option")
        if kind != 1 and (header[at + 1] != length or kind in seen):
            raise ValueError("invalid TCP SYN option")
        if kind == KINDS["ws"] and header[at + 2] > 14:
            raise ValueError("invalid TCP window scale")
        result.append((kind, header[at : at + length]))
        seen.add(kind)
        at += length
    return result


def rewrite(packet: bytes, profile: SynProfile) -> bytes:
    if len(packet) < 40 or packet[0] != 0x45 or packet[9] != socket.IPPROTO_TCP:
        raise ValueError("expected unextended IPv4 TCP")
    size, fragment = struct.unpack_from("!H2xH", packet, 2)
    tcp_size = (packet[32] >> 4) * 4
    if size != len(packet) or fragment & 0xBFFF or tcp_size > size - 20:
        raise ValueError("invalid length or IPv4 fragment in initial SYN")
    if tcp_size < 20 or packet[33] & 0x3F != 0x02:
        raise ValueError("expected an initial SYN")
    options_end = 20 + tcp_size
    original_options = packet[40:options_end]
    order = profile["options"]
    drop_timestamp = profile["drop_timestamp"]
    options = options_from(original_options)
    if drop_timestamp:
        options = [(kind, value) for kind, value in options if kind != KINDS["timestamp"]]
    raw = original_options
    if order:
        available = {kind: value for kind, value in options if kind != 1}
        parts = [b"\x01" if name == "nop" else available.pop(KINDS[name], b"") for name in order]
        raw = b"".join((*parts, *available.values()))
    elif drop_timestamp:
        raw = b"".join(value for _, value in options)
    raw += b"\0" * (-len(raw) % 4)
    if len(raw) > 40:
        raise ValueError("TCP option header exceeds 40 bytes")
    if size - len(original_options) + len(raw) > 65535:
        raise ValueError("modified IPv4 datagram exceeds 65535 bytes")
    revised = bytearray(packet[:40] + raw + packet[options_end:])
    revised[32] = (packet[32] & 0x0F) | ((5 + len(raw) // 4) << 4)
    if profile["syn_window"] is not None:
        original = struct.unpack_from("!H", packet, 34)[0]
        struct.pack_into("!H", revised, 34, min(original, profile["syn_window"]))
    struct.pack_into("!H", revised, 2, len(revised))
    revised[10:12] = b"\0\0"
    revised[36:38] = b"\0\0"
    ip_sum = checksum(bytes(revised[:20]))
    pseudo = bytes(revised[12:20]) + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(revised) - 20)
    tcp_sum = checksum(pseudo + bytes(revised[20:]))
    struct.pack_into("!H", revised, 10, ip_sum)
    struct.pack_into("!H", revised, 36, tcp_sum)
    return bytes(revised)


def notify_ready() -> None:
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
            channel.connect("\0" + address[1:] if address.startswith("@") else address)
            channel.sendall(b"READY=1")


def serve(root: Path) -> None:
    configured = cast(
        "dict[str, SynProfile]", json.loads((root / "current/syn-egress.json").read_bytes())
    )
    if not configured:
        raise ValueError("no configured SYN policies")
    lib = c.CDLL("libnetfilter_queue.so.1", use_errno=True)
    ptr, uint = c.c_void_p, c.c_uint32
    cb_type = c.CFUNCTYPE(c.c_int, ptr, ptr, ptr, ptr)
    for name, result, args in (
        ("open", ptr, ()),
        ("close", c.c_int, (ptr,)),
        ("create_queue", ptr, (ptr, c.c_uint16, cb_type, ptr)),
        ("destroy_queue", c.c_int, (ptr,)),
        ("set_mode", c.c_int, (ptr, c.c_uint8, uint)),
        ("fd", c.c_int, (ptr,)),
        ("handle_packet", c.c_int, (ptr, c.c_char_p, c.c_int)),
        ("get_msg_packet_hdr", ptr, (ptr,)),
        ("get_nfmark", uint, (ptr,)),
        ("get_payload", c.c_int, (ptr, c.POINTER(ptr))),
        ("set_verdict", c.c_int, (ptr, uint, uint, uint, c.c_char_p)),
    ):
        function = getattr(lib, "nfq_" + name)
        function.restype = result
        function.argtypes = args
    counts = {"accepted": 0, "dropped": 0, "receive_overruns": 0}

    @cb_type
    def verdict(queue: int, _message: int, attrs: int, _arg: int | None) -> int:
        header = lib.nfq_get_msg_packet_hdr(attrs)
        if not header:
            return -1
        packet_id = struct.unpack("!I", c.string_at(header, 4))[0]
        data = ptr()
        length = lib.nfq_get_payload(attrs, c.byref(data))
        try:
            if length <= 0:
                raise ValueError("missing queued SYN")
            profile = configured[str(lib.nfq_get_nfmark(attrs))]
            modified = rewrite(c.string_at(data, length), profile)
        except (KeyError, ValueError):
            counts["dropped"] += 1
            return lib.nfq_set_verdict(queue, packet_id, NF_DROP, 0, None)
        counts["accepted"] += 1
        return lib.nfq_set_verdict(queue, packet_id, NF_ACCEPT, len(modified), modified)

    stopping = False

    def stop(_number: int, _frame: FrameType | None) -> None:
        nonlocal stopping
        stopping = True

    handle = lib.nfq_open()
    if not handle:
        raise OSError(c.get_errno(), "cannot open netfilter queue")
    queue = None
    try:
        queue = lib.nfq_create_queue(handle, QUEUE, verdict, None)
        if not queue or lib.nfq_set_mode(queue, NFQNL_COPY_PACKET, 65535) < 0:
            raise OSError(c.get_errno(), "cannot subscribe to the VPS-OPS SYN queue")
        fd = lib.nfq_fd(handle)
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        signal.signal(signal.SIGTERM, stop)
        notify_ready()
        while not stopping:
            if not poller.poll(1000) or stopping:
                continue
            try:
                message = os.read(fd, 131072)
            except OSError as error:
                if error.errno == errno.ENOBUFS:
                    counts["receive_overruns"] += 1
                    continue
                raise
            if not message or lib.nfq_handle_packet(handle, message, len(message)) < 0:
                raise RuntimeError("netfilter queue verdict failed")
    finally:
        if queue:
            lib.nfq_destroy_queue(queue)
        lib.nfq_close(handle)
        print(json.dumps(counts), flush=True)
