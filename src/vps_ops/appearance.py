"""TCP appearances for direct IPv4 and IPv6 egress.

The socket mark selects a policy routing table. Route metrics in that table make the kernel
produce the target TTL, SYN window, window scale and ECN negotiation. A netfilter queue then
orders the SYN options and drops the timestamp offer where the target stack sends none.
"""

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .files import atomic_write

QUEUE = 31909
MARK_MASK = 0xFF0000
TABLE_BASE = 7300
MSS = 1460
MIN_IPV6_MSS = 1220
# Keep 256 KiB default / 32 MiB max TCP rmem so route clamps can select windows and scales
# up to 9 independently of tcp_adv_win_scale, alongside QUIC/TCP buffers and host hardening.
SYSCTL_PATH = Path("/etc/sysctl.d/90-vps-hop.conf")
SYSCTL_SETTINGS: tuple[tuple[str, str], ...] = (
    ("net.core.default_qdisc", "fq"),
    ("net.ipv4.tcp_congestion_control", "bbr"),
    ("net.core.rmem_max", "16777216"),
    ("net.core.wmem_max", "16777216"),
    ("net.core.rmem_default", "262144"),
    ("net.core.wmem_default", "262144"),
    ("net.ipv4.tcp_rmem", "4096 262144 33554432"),
    ("net.ipv4.tcp_wmem", "4096 65536 16777216"),
    ("net.ipv4.udp_rmem_min", "16384"),
    ("net.ipv4.udp_wmem_min", "16384"),
    ("net.core.netdev_max_backlog", "16384"),
    ("net.ipv4.tcp_slow_start_after_idle", "0"),
    ("net.ipv4.tcp_mtu_probing", "1"),
    ("net.ipv4.tcp_fastopen", "2"),
    ("net.ipv4.tcp_notsent_lowat", "131072"),
    ("net.ipv4.conf.all.rp_filter", "2"),
    ("net.ipv4.conf.default.rp_filter", "2"),
    ("net.ipv4.conf.all.accept_redirects", "0"),
    ("net.ipv4.conf.default.accept_redirects", "0"),
    ("net.ipv6.conf.all.accept_redirects", "0"),
    ("net.ipv6.conf.default.accept_redirects", "0"),
    ("net.ipv4.conf.all.send_redirects", "0"),
    ("net.ipv4.conf.default.send_redirects", "0"),
    ("net.ipv4.conf.all.accept_source_route", "0"),
    ("net.ipv6.conf.all.accept_source_route", "0"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", "1"),
    ("net.ipv4.tcp_syncookies", "1"),
    ("kernel.kptr_restrict", "2"),
    ("net.core.bpf_jit_harden", "2"),
)
OPTION_KINDS = {"mss": 2, "ws": 3, "sack": 4, "timestamp": 8}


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

    def route_metrics(self, *, ipv6: bool = False) -> list[str]:
        # Linux advertises ilog2(min(tcp_rmem max, window clamp)) - 15 as its scale.
        clamp = 3 << (self.window_scale + 14)
        metrics = ["hoplimit", str(self.ttl), "window", str(clamp)]
        if self.syn_window < 0xFFFF:
            initial = (
                (self.syn_window + MIN_IPV6_MSS - 1) // MIN_IPV6_MSS
                if ipv6
                else self.syn_window // MSS
            )
            metrics += ["initrwnd", str(initial)]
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
        f"    meta mark & {MARK_MASK:#x} == {item.mark:#x} meta nfproto ipv6 "
        f"tcp flags & (fin | syn | rst | ack) == syn counter queue num {QUEUE}\n"
        for item in APPEARANCES.values()
        if item.layout
    )


def run(*argv: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(argv, capture_output=True, timeout=30)
    if check and result.returncode:
        raise RuntimeError(f"{' '.join(argv)}: {result.stderr.decode(errors='replace').strip()}")
    return result


def default_route(family: int = 4) -> list[str] | None:
    routes: list[dict[str, object]] = json.loads(
        run("ip", "-j", f"-{family}", "route", "show", "table", "main", "default").stdout
    )
    if not routes:
        if family == 4:
            raise RuntimeError("the node has no IPv4 default route")
        return None
    route = routes[0]
    argv = ["default"]
    if "gateway" in route:
        argv += ["via", str(route["gateway"])]
    argv += ["dev", str(route["dev"])]
    flags = route.get("flags")
    if isinstance(flags, list) and "onlink" in flags:
        argv.append("onlink")
    for key, option in (("protocol", "proto"), ("metric", "metric"), ("prefsrc", "src")):
        if key in route:
            argv += [option, str(route[key])]
    return argv


def queue_config() -> dict[str, object]:
    return {
        "queue": QUEUE,
        "mask": MARK_MASK,
        "profiles": [
            {
                "mark": profile.mark,
                "window": profile.syn_window,
                "timestamps": profile.timestamps,
                "layout": [1 if kind == "nop" else OPTION_KINDS[kind] for kind in profile.layout],
            }
            for profile in APPEARANCES.values()
            if profile.layout
        ],
    }


def sysctl_config() -> str:
    return "".join(f"{key} = {value}\n" for key, value in SYSCTL_SETTINGS)


def configure() -> None:
    """Install dedicated rules for relay marks without changing the host default route."""
    routes = {family: default_route(family) for family in (4, 6)}
    if SYSCTL_PATH.parent.is_dir():
        atomic_write(SYSCTL_PATH, sysctl_config().encode(), mode=0o644)
    for key, value in SYSCTL_SETTINGS:
        run("sysctl", "-q", "-w", f"{key}={value}")
    for item in APPEARANCES.values():
        priority = str(item.table)
        mark = f"{item.mark:#x}/{MARK_MASK:#x}"
        for family, route in routes.items():
            option = f"-{family}"
            while (
                run(
                    "ip",
                    option,
                    "rule",
                    "del",
                    "pref",
                    priority,
                    "fwmark",
                    mark,
                    "lookup",
                    priority,
                    check=False,
                ).returncode
                == 0
            ):
                pass
            if route is None:
                run("ip", option, "route", "flush", "table", priority, check=False)
                continue
            run(
                "ip",
                option,
                "route",
                "replace",
                *route,
                "table",
                priority,
                *item.route_metrics(ipv6=family == 6),
            )
            run("ip", option, "rule", "add", "pref", priority, "fwmark", mark, "lookup", priority)
