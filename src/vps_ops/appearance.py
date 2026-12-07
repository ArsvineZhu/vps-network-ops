"""TCP appearances for direct IPv4 and IPv6 egress.

The socket mark selects a policy routing table. Route metrics in that table make the kernel
produce the target TTL, SYN window, window scale and ECN negotiation. A netfilter queue then
orders the SYN options and drops the timestamp offer where the target stack sends none.
"""

import json
import subprocess
from dataclasses import dataclass

QUEUE = 31909
MARK_MASK = 0xFF0000
TABLE_BASE = 7300
MSS = 1460
MIN_IPV6_MSS = 1220
# A 256 KiB default receive buffer backs a 65535-byte SYN window, and the 32 MiB maximum
# lets a route window clamp select any scale up to 9 regardless of tcp_adv_win_scale.
TCP_RMEM = "4096 262144 33554432"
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


def configure() -> None:
    """Install dedicated rules for relay marks without changing the host default route."""
    routes = {family: default_route(family) for family in (4, 6)}
    run("sysctl", "-q", "-w", f"net.ipv4.tcp_rmem={TCP_RMEM}")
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
