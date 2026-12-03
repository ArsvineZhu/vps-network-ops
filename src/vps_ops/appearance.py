"""TCP appearances for direct IPv4 egress.

The socket mark selects a policy routing table. Route metrics in that table make the kernel
produce the target TTL, SYN window, window scale and ECN negotiation. A netfilter queue then
orders the SYN options and drops the timestamp offer where the target stack sends none.
"""

import ctypes as c
import errno
import json
import os
import select
import signal
import socket
import struct
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from types import FrameType

QUEUE = 31909
MARK_MASK = 0xFF0000
TABLE_BASE = 7300
MSS = 1460
# A 256 KiB default receive buffer backs a 65535-byte SYN window, and the 32 MiB maximum
# lets a route window clamp select any scale up to 9 regardless of tcp_adv_win_scale.
TCP_RMEM = "4096 262144 33554432"
OPTION_KINDS = {"mss": 2, "ws": 3, "sack": 4, "timestamp": 8}
OPTION_SIZES = {2: 4, 3: 3, 4: 2, 8: 10}
NF_DROP = 0
NF_ACCEPT = 1
NFQNL_COPY_PACKET = 2


@dataclass(frozen=True)
class Appearance:
    name: str
    label: str
    index: int
    ttl: int
    syn_window: int
    window_scale: int
    timestamps: bool
    ecn: bool
    layout: tuple[str, ...] = ()

    @property
    def mark(self) -> int:
        return self.index << 16

    @property
    def table(self) -> int:
        return TABLE_BASE + self.index

    def route_metrics(self) -> list[str]:
        # Linux advertises ilog2(min(tcp_rmem max, window clamp)) - 15 as its scale.
        clamp = 3 << (self.window_scale + 14)
        metrics = ["hoplimit", str(self.ttl), "window", str(clamp)]
        if self.syn_window < 0xFFFF:
            metrics += ["initrwnd", str(self.syn_window // MSS)]
        if self.ecn:
            metrics += ["features", "ecn"]
        return metrics


LINUX = Appearance("linux", "Linux", 1, 64, 64240, 7, timestamps=True, ecn=False)
WINDOWS = Appearance(
    "windows",
    "Windows",
    2,
    128,
    64240,
    8,
    timestamps=False,
    ecn=False,
    layout=("mss", "nop", "ws", "nop", "nop", "sack"),
)
IOS = Appearance(
    "ios",
    "iOS",
    3,
    64,
    0xFFFF,
    6,
    timestamps=True,
    ecn=True,
    layout=("mss", "nop", "ws", "nop", "nop", "timestamp", "sack"),
)
APPEARANCES = {appearance.name: appearance for appearance in (LINUX, WINDOWS, IOS)}
BY_INDEX = {appearance.index: appearance for appearance in APPEARANCES.values()}
PLATFORM_DEFAULTS = {"windows": WINDOWS, "ios": IOS, "android": LINUX}


def ordered(platform: str) -> list[Appearance]:
    """Appearances with the platform's own stack first."""
    first = PLATFORM_DEFAULTS[platform]
    return [first, *(item for item in APPEARANCES.values() if item is not first)]


def queue_rules() -> str:
    """nftables output rules sending reshaped initial SYNs to the queue."""
    return "".join(
        f"    meta mark & {MARK_MASK:#x} == {item.mark:#x} meta nfproto ipv4 "
        f"tcp flags & (fin | syn | rst | ack) == syn counter queue num {QUEUE}\n"
        for item in APPEARANCES.values()
        if item.layout
    )


def run(*argv: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(argv, capture_output=True, timeout=30)
    if check and result.returncode:
        raise RuntimeError(f"{' '.join(argv)}: {result.stderr.decode(errors='replace').strip()}")
    return result


def default_route() -> list[str]:
    routes: list[dict[str, object]] = json.loads(
        run("ip", "-j", "-4", "route", "show", "table", "main", "default").stdout
    )
    if not routes:
        raise RuntimeError("the node has no IPv4 default route")
    route = routes[0]
    argv = ["default", "via", str(route["gateway"]), "dev", str(route["dev"])]
    flags = route.get("flags")
    if isinstance(flags, list) and "onlink" in flags:
        argv.append("onlink")
    for key, option in (("protocol", "proto"), ("metric", "metric"), ("prefsrc", "src")):
        if key in route:
            argv += [option, str(route[key])]
    return argv


def configure(appearances: Iterable[Appearance]) -> None:
    """Install the policy routes and keep the host's own connections on the Linux values."""
    route = default_route()
    run("sysctl", "-q", "-w", f"net.ipv4.tcp_rmem={TCP_RMEM}")
    run("ip", "route", "replace", *route, *LINUX.route_metrics())
    wanted = {item.index for item in appearances}
    for item in APPEARANCES.values():
        priority = str(item.table)
        while run("ip", "rule", "del", "priority", priority, check=False).returncode == 0:
            pass
        if item.index in wanted:
            run("ip", "route", "replace", *route, "table", priority, *item.route_metrics())
            mark = f"{item.mark:#x}/{MARK_MASK:#x}"
            run("ip", "rule", "add", "priority", priority, "fwmark", mark, "lookup", priority)
        else:
            run("ip", "route", "flush", "table", priority, check=False)


def checksum(data: bytes) -> int:
    total = sum(value for (value,) in struct.iter_unpack("!H", data + b"\0" * (len(data) % 2)))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def rewrite(packet: bytes, appearance: Appearance) -> bytes:
    """Lay out the options of an IPv4 initial SYN. Other packets raise ValueError."""
    if len(packet) < 40 or packet[0] != 0x45 or packet[9] != socket.IPPROTO_TCP:
        raise ValueError("expected IPv4 TCP without IP options")
    end = 20 + (packet[32] >> 4) * 4
    if packet[33] & 0x3F != 0x02 or end < 40 or end != len(packet):
        raise ValueError("expected an initial SYN without payload")
    options: dict[int, bytes] = {}
    at = 40
    while at < end and packet[at] != 0:
        kind = packet[at]
        if kind == 1:
            at += 1
            continue
        size = OPTION_SIZES.get(kind)
        if size is None or kind in options or at + size > end or packet[at + 1] != size:
            raise ValueError(f"unexpected TCP option {kind}")
        options[kind] = packet[at : at + size]
        at += size
    if not appearance.timestamps:
        options.pop(OPTION_KINDS["timestamp"], None)
    laid = [
        b"\x01" if name == "nop" else options.pop(OPTION_KINDS[name], b"")
        for name in appearance.layout
    ]
    raw = b"".join((*laid, *options.values()))
    raw += b"\0" * (-len(raw) % 4)
    revised = bytearray(packet[:40] + raw)
    struct.pack_into("!H", revised, 2, len(revised))
    revised[32] = (5 + len(raw) // 4) << 4 | (packet[32] & 0x0F)
    if appearance.syn_window == 0xFFFF:
        # Linux rounds the initial receive window down to a multiple of MSS (64240 at 1460),
        # while Apple stacks advertise 65535; TCP_RMEM backs the extra bytes.
        struct.pack_into("!H", revised, 34, 0xFFFF)
    revised[10:12] = revised[36:38] = b"\0\0"
    struct.pack_into("!H", revised, 10, checksum(bytes(revised[:20])))
    pseudo = bytes(revised[12:20]) + struct.pack("!BBH", 0, socket.IPPROTO_TCP, len(revised) - 20)
    struct.pack_into("!H", revised, 36, checksum(pseudo + bytes(revised[20:])))
    return bytes(revised)


def notify_ready() -> None:
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
            channel.connect("\0" + address[1:] if address.startswith("@") else address)
            channel.sendall(b"READY=1")


def serve() -> None:
    """Rewrite queued SYNs until SIGTERM. Packets that cannot be laid out are dropped."""
    lib = c.CDLL("libnetfilter_queue.so.1", use_errno=True)
    ptr, uint = c.c_void_p, c.c_uint32
    callback = c.CFUNCTYPE(c.c_int, ptr, ptr, ptr, ptr)
    for name, result, args in (
        ("open", ptr, ()),
        ("close", c.c_int, (ptr,)),
        ("create_queue", ptr, (ptr, c.c_uint16, callback, ptr)),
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
    counts = {"rewritten": 0, "dropped": 0, "overruns": 0}

    @callback
    def verdict(queue: int, _message: int, attrs: int, _arg: int | None) -> int:
        header = lib.nfq_get_msg_packet_hdr(attrs)
        packet_id = struct.unpack("!I", c.string_at(header, 4))[0]
        data = ptr()
        length = lib.nfq_get_payload(attrs, c.byref(data))
        appearance = BY_INDEX.get((lib.nfq_get_nfmark(attrs) & MARK_MASK) >> 16)
        try:
            if appearance is None or length <= 0:
                raise ValueError("unmarked packet")
            modified = rewrite(c.string_at(data, length), appearance)
        except ValueError:
            counts["dropped"] += 1
            return lib.nfq_set_verdict(queue, packet_id, NF_DROP, 0, None)
        counts["rewritten"] += 1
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
        if not queue or lib.nfq_set_mode(queue, NFQNL_COPY_PACKET, 0xFFFF) < 0:
            raise OSError(c.get_errno(), "cannot subscribe to the SYN queue")
        fd = lib.nfq_fd(handle)
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        signal.signal(signal.SIGTERM, stop)
        notify_ready()
        while not stopping:
            if not poller.poll(1000):
                continue
            try:
                message = os.read(fd, 131072)
            except OSError as error:
                if error.errno != errno.ENOBUFS:
                    raise
                counts["overruns"] += 1
                continue
            lib.nfq_handle_packet(handle, message, len(message))
    finally:
        if queue:
            lib.nfq_destroy_queue(queue)
        lib.nfq_close(handle)
        print(json.dumps(counts), flush=True)
