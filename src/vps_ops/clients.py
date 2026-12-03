"""Render client profiles from the same device and entry identities as the node."""

from __future__ import annotations

import base64
from collections import defaultdict
from collections.abc import Iterator, Mapping
from typing import TYPE_CHECKING, Literal, NotRequired, TypedDict
from urllib.parse import quote, urlencode

from .appearance import Appearance
from .fleet import Device, Egress, Entry, Fleet
from .routing import (
    ACCOUNT_EXIT,
    APP_GROUPS,
    CAMPUS_PROBES,
    COMMUNITY_PROVIDERS,
    ISP_GROUPS,
    ISP_NODE,
    LOCAL_APP_GROUPS,
    service_rules,
)

if TYPE_CHECKING:
    from .rules import MihomoRuleSource

XRAY_PATH = "/stream"
VISION_FLOW = "xtls-rprx-vision"


class ProxyEndpoint(TypedDict):
    name: str
    server: str
    port: int
    udp: bool
    certificate: NotRequired[str]


class HysteriaEndpoint(ProxyEndpoint):
    type: Literal["hysteria2"]
    password: str
    sni: str
    alpn: list[str]


VlessOptions = TypedDict(
    "VlessOptions",
    {
        "packet-encoding": str,
        "client-fingerprint": NotRequired[str],
        "reality-opts": NotRequired[dict[str, str]],
        "xhttp-opts": NotRequired[dict[str, str]],
    },
)


class VlessEndpoint(ProxyEndpoint, VlessOptions):
    type: Literal["vless"]
    uuid: str
    tls: bool
    servername: str
    flow: NotRequired[str]
    network: NotRequired[str]
    alpn: NotRequired[list[str]]


SocksEndpoint = TypedDict(
    "SocksEndpoint",
    {
        "name": str,
        "type": Literal["socks5"],
        "server": str,
        "port": int,
        "username": str,
        "password": str,
        "udp": bool,
        "dialer-proxy": str,
    },
)
type Endpoint = HysteriaEndpoint | VlessEndpoint
type ProfileFields = dict[str, bool | int | str | list[str]]
type DnsFields = dict[str, bool | str | list[str] | dict[str, str]]
type SniffFields = dict[str, bool | list[str] | dict[str, dict[str, list[int]]]]
MihomoProfile = TypedDict(
    "MihomoProfile",
    {
        "mode": str,
        "log-level": str,
        "ipv6": bool,
        "mixed-port": int,
        "tun": ProfileFields,
        "dns": DnsFields,
        "sniffer": SniffFields,
        "proxies": list[Endpoint | SocksEndpoint],
        "proxy-groups": list[ProfileFields],
        "rule-providers": dict[str, ProfileFields],
        "rules": list[str],
    },
)

RULE_GROUPS = {
    "OpenAI": ("openai",),
    "Claude": ("anthropic",),
    "Gemini": ("google-ai",),
    "Domestic-AI": COMMUNITY_PROVIDERS["Domestic-AI"],
    "AI": ("ai-other", "copilot", "cursor", "x-ai", *COMMUNITY_PROVIDERS["AI"]),
    "Development": (
        "developer",
        "github",
        "docker",
        "rust",
        "npmjs",
        "python",
        "linux-archlinux",
        "linux-debian",
        "linux-canonical",
        "linux-fedora",
        *COMMUNITY_PROVIDERS["Development"],
    ),
    "Domestic-Life": COMMUNITY_PROVIDERS["Domestic-Life"],
    "Travel": COMMUNITY_PROVIDERS["Travel"],
    "Domestic-Games": COMMUNITY_PROVIDERS["Domestic-Games"],
    "Domestic-Office": COMMUNITY_PROVIDERS["Domestic-Office"],
    "Domestic-Video": COMMUNITY_PROVIDERS["Domestic-Video"],
    "Storage": COMMUNITY_PROVIDERS["Storage"],
    "Video": ("youtube", "netflix", "disney", "bilibili", *COMMUNITY_PROVIDERS["Video"]),
    "Payments": ("paypal",),
    "Crypto": ("category-cryptocurrency",),
    "Shopping": ("amazon",),
    "Domestic-Apps": (
        "cn-wechat",
        "cn-douyin",
        "cn-xiaohongshu",
        "cn-baidu",
        "cn-netease-music",
        "cn-jd",
        "cn-alibaba",
        "cn-meituan",
        "cn-tencent-video",
        *COMMUNITY_PROVIDERS["Domestic-Apps"],
    ),
    "Social": ("twitter", "facebook", "instagram", "tiktok", *COMMUNITY_PROVIDERS["Social"]),
    "Google": ("google",),
    "Apple": ("apple", "apple-cn"),
    "Microsoft": ("microsoft", "microsoft-cn"),
    "Communication": (
        "telegram",
        "telegram-ip",
        "discord",
        "whatsapp",
        *COMMUNITY_PROVIDERS["Communication"],
    ),
    "Meetings": ("zoom", "slack"),
    "Music": ("spotify",),
    "Games": ("steam", "steam-cn", "epicgames", "blizzard", "game-download"),
    "Domestic": ("loyal-direct", "cn", "geoip-cn"),
    "LAN": ("private",),
    "Ads": ("ads",),
    "Proxy": ("loyal-proxy",),
}


def group_name(appearance: Appearance) -> str:
    return f"VPS · {appearance.label}"


def endpoints(fleet: Fleet, device: Device) -> Iterator[tuple[Entry, Appearance, Endpoint]]:
    """Entry nodes for every appearance, the device's own stack first."""
    server = str(fleet.address)
    entry_ports: tuple[tuple[Entry, tuple[int, ...]], ...] = (
        ("hy2", fleet.ports.hy2),
        ("raw", fleet.ports.raw),
        ("xhttp", fleet.ports.xhttp),
    )
    for appearance, egress in device.appearances():
        for entry, ports in entry_ports:
            if entry in device.entries:
                for index, port in enumerate(ports, 1):
                    name = f"{entry.upper()}-{index} · {appearance.label}"
                    yield entry, appearance, endpoint(fleet, entry, egress, name, server, port)


def endpoint(
    fleet: Fleet, entry: Entry, egress: Egress, name: str, server: str, port: int
) -> Endpoint:
    common: ProxyEndpoint = {"name": name, "server": server, "port": port, "udp": True}
    if entry == "hy2":
        return {
            **common,
            "type": "hysteria2",
            "password": egress.hy2_password.get_secret_value(),
            "sni": fleet.domain,
            "alpn": ["h3"],
        }
    if entry == "raw":
        return {
            **common,
            "type": "vless",
            "uuid": str(egress.raw_uuid),
            "tls": True,
            "flow": VISION_FLOW,
            "packet-encoding": "xudp",
            "servername": fleet.reality.sni,
            "client-fingerprint": "chrome",
            "reality-opts": {
                "public-key": fleet.reality.public_key,
                "short-id": fleet.reality.short_id,
            },
        }
    return {
        **common,
        "type": "vless",
        "uuid": str(egress.xhttp_uuid),
        "tls": True,
        "packet-encoding": "xudp",
        "servername": fleet.domain,
        "network": "xhttp",
        "alpn": ["h2"],
        "xhttp-opts": {"path": XRAY_PATH, "host": fleet.domain, "mode": "stream-up"},
    }


def mihomo_profile(
    fleet: Fleet,
    device: Device,
    catalog: Mapping[str, MihomoRuleSource],
    ca: str | None = None,
) -> MihomoProfile:
    by_appearance: dict[str, list[str]] = defaultdict(list)
    nodes: list[Endpoint | SocksEndpoint] = []
    realtime: list[str] = []
    for entry, appearance, node in endpoints(fleet, device):
        by_appearance[group_name(appearance)].append(node["name"])
        if entry == "hy2" and appearance is device.appearances()[0][0]:
            realtime.append(node["name"])
        if ca and entry in {"hy2", "xhttp"}:
            node["certificate"] = ca
        nodes.append(node)
    vps = list(by_appearance)
    groups: list[ProfileFields] = [
        {
            "name": name,
            "type": "fallback",
            "proxies": members,
            "url": fleet.health_url,
            "interval": 120,
            "lazy": True,
        }
        for name, members in by_appearance.items()
    ]
    groups.extend(
        [
            {
                "name": "Proxy",
                "type": "select",
                "proxies": [*vps, *(n["name"] for n in nodes), "REJECT"],
            },
            {
                "name": ACCOUNT_EXIT,
                "type": "select",
                "proxies": ["Proxy", *([ISP_NODE] if fleet.isp_exit else []), "REJECT"],
            },
            {"name": "Campus", "type": "select", "proxies": ["DIRECT", "Proxy", "REJECT"]},
            {
                "name": "Realtime-UDP",
                "type": "select",
                "proxies": [*realtime, vps[0], "REJECT"],
            },
        ]
    )
    policy_groups = (
        "Downloads",
        "DNS",
        "Updates",
        "Verification",
        *(g for g in APP_GROUPS if g not in RULE_GROUPS),
        *(g for g in RULE_GROUPS if g != "Proxy"),
    )
    for name in policy_groups:
        choices = ["REJECT", "Proxy"] if name == "Ads" else ["Proxy", *vps, "REJECT"]
        if name == "JMComic":
            choices.insert(0, "DIRECT")
        elif name in LOCAL_APP_GROUPS:
            choices.insert(1, "DIRECT")
        if name in ISP_GROUPS:
            choices.insert(0, ACCOUNT_EXIT)
            if fleet.isp_exit is not None:
                choices.insert(1, ISP_NODE)
        groups.append({"name": name, "type": "select", "proxies": choices})
    if (isp := fleet.isp_exit) is not None:
        nodes.append(
            {
                "name": ISP_NODE,
                "type": "socks5",
                "server": str(isp.server),
                "port": isp.port,
                "username": isp.username.get_secret_value(),
                "password": isp.password.get_secret_value(),
                "udp": False,
                "dialer-proxy": "Proxy",
            }
        )
    providers: dict[str, ProfileFields] = {}
    rules = [
        "IP-CIDR6,::/0,REJECT,no-resolve",
        f"DOMAIN,{fleet.domain},Updates",
        *fleet.client_overrides(),
        *(f"DOMAIN,{host},Campus" for host in CAMPUS_PROBES),
        *(f"DOMAIN-SUFFIX,{host},Campus" for host in fleet.campus_domains),
        *service_rules(),
        r"DOMAIN-REGEX,^[a-z0-9-]+-aiplatform\.googleapis\.com$,Gemini",
    ]
    for group, names in RULE_GROUPS.items():
        for name in names:
            if name not in catalog:
                continue
            record = catalog[name]
            providers[name] = {
                "type": "http",
                "behavior": record.behavior,
                "format": record.format,
                "url": f"https://{fleet.domain}:{fleet.ports.subscription}/rules/{record.file}",
                "path": f"./rules/{record.file}",
                "interval": 86400,
                "proxy": "Updates",
            }
            rules.append(f"RULE-SET,{name},{group}")
    if fleet.isp_exit is not None:
        # Mihomo skips UDP policies without UDP support. Guard the same matches
        # against that fallthrough when a TCP-only ISP exit has been selected.
        guarded: list[str] = []
        for rule in rules:
            guarded.append(rule)
            fields = rule.split(",")
            if len(fields) >= 3 and fields[2] in ISP_GROUPS:
                fields[2] = "REJECT"
                guarded.append(",".join(fields))
        rules = guarded
    dns: DnsFields = {
        "enable": True,
        "ipv6": True,
        "enhanced-mode": "fake-ip",
        "default-nameserver": ["127.0.0.1:9"],
        "nameserver": [f"{name}#DNS" for name in fleet.dns],
        "respect-rules": True,
        "proxy-server-nameserver": [f"{name}#DNS" for name in fleet.dns],
        "fake-ip-filter": [
            "localhost",
            "+.local",
            "+.lan",
            *CAMPUS_PROBES,
            *(f"+.{domain}" for domain in fleet.campus_domains),
        ],
    }
    if fleet.campus_use_system_dns:
        dns["nameserver-policy"] = {f"+.{domain}": "system" for domain in fleet.campus_domains}
    return {
        "mode": "rule",
        "log-level": "warning",
        "ipv6": True,
        "mixed-port": 0,
        "tun": {
            "enable": True,
            "device": "VPSOPS",
            "stack": "gvisor" if device.platform == "windows" else "mixed",
            "mtu": 1500,
            "auto-route": True,
            "auto-redirect": False,
            "auto-detect-interface": True,
            "strict-route": device.platform != "windows",
            "dns-hijack": ["any:53", "tcp://any:53"],
            "inet6-address": ["fdfe:dcba:9876::1/126"],
        },
        "dns": dns,
        "sniffer": {
            "enable": True,
            "parse-pure-ip": True,
            "force-dns-mapping": False,
            "override-destination": False,
            "sniff": {"HTTP": {"ports": [80]}, "TLS": {"ports": [443]}, "QUIC": {"ports": [443]}},
            "skip-dst-address": ["127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10"],
        },
        "proxies": nodes,
        "proxy-groups": groups,
        "rule-providers": providers,
        "rules": [*rules, "AND,((NETWORK,UDP),(DST-PORT,443)),Realtime-UDP", "MATCH,Proxy"],
    }


def share_links(fleet: Fleet, device: Device) -> Iterator[str]:
    for entry, _, node in endpoints(fleet, device):
        server = f"{node['server']}:{node['port']}"
        name = quote(node["name"])
        if node["type"] == "hysteria2":
            yield f"hysteria2://{node['password']}@{server}?{urlencode({'sni': fleet.domain})}#{name}"
        elif entry == "raw":
            query = {
                "type": "tcp",
                "security": "reality",
                "flow": VISION_FLOW,
                "sni": fleet.reality.sni,
                "pbk": fleet.reality.public_key,
                "sid": fleet.reality.short_id,
                "fp": "chrome",
            }
            yield f"vless://{node['uuid']}@{server}?{urlencode(query)}#{name}"
        else:
            query = {
                "type": "xhttp",
                "security": "tls",
                "sni": fleet.domain,
                "alpn": "h2",
                "host": fleet.domain,
                "path": XRAY_PATH,
                "mode": "stream-up",
            }
            yield f"vless://{node['uuid']}@{server}?{urlencode(query)}#{name}"


def shadowrocket_subscription(fleet: Fleet, device: Device) -> bytes:
    return base64.b64encode(("\n".join(share_links(fleet, device)) + "\n").encode())
