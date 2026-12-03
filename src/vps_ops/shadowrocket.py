"""Pinned native rules and profiles for the Shadowrocket client."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING

from .clients import endpoints, group_name
from .fleet import Device, Fleet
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
    from .rules import RuleSource

GROUPS = {
    "OpenAI": (),
    "Claude": (),
    "Gemini": (),
    "Domestic-AI": COMMUNITY_PROVIDERS["Domestic-AI"],
    "AI": COMMUNITY_PROVIDERS["AI"],
    "Verification": (),
    "Development": ("Developer", "GitHub", *COMMUNITY_PROVIDERS["Development"]),
    "Domestic-Life": COMMUNITY_PROVIDERS["Domestic-Life"],
    "Travel": COMMUNITY_PROVIDERS["Travel"],
    "Domestic-Games": COMMUNITY_PROVIDERS["Domestic-Games"],
    "Domestic-Office": COMMUNITY_PROVIDERS["Domestic-Office"],
    "Domestic-Video": COMMUNITY_PROVIDERS["Domestic-Video"],
    "Storage": COMMUNITY_PROVIDERS["Storage"],
    "Video": ("YouTube", "Netflix", "Disney", "BiliBili", *COMMUNITY_PROVIDERS["Video"]),
    "Payments": ("PayPal",),
    "Crypto": ("Cryptocurrency",),
    "Shopping": ("Amazon",),
    "Domestic-Apps": (
        "WeChat",
        "DouYin",
        "XiaoHongShu",
        "Baidu",
        "NetEaseMusic",
        "JingDong",
        "Alibaba",
        "MeiTuan",
        "TencentVideo",
        *COMMUNITY_PROVIDERS["Domestic-Apps"],
    ),
    "Social": ("Twitter", "Facebook", "Instagram", "TikTok", *COMMUNITY_PROVIDERS["Social"]),
    "Google": ("Google",),
    "Music": ("Spotify", "AppleMusic"),
    "Apple": ("Apple",),
    "Microsoft": ("Microsoft",),
    "Communication": ("Telegram", "Discord", "Whatsapp", *COMMUNITY_PROVIDERS["Communication"]),
    "Meetings": ("Slack",),
    "Games": ("Steam", "Game"),
    "LAN": ("Lan",),
    "Domestic": ("ChinaMax",),
    "Ads": ("Advertising",),
}


def profile(fleet: Fleet, device: Device, lock: Mapping[str, RuleSource]) -> bytes:
    entries = list(endpoints(fleet, device))
    own = device.appearances()[0][0]
    members: dict[str, list[str]] = {}
    for _, appearance, node in entries:
        members.setdefault(group_name(appearance), []).append(node["name"])
    names = ",".join(members)
    realtime = ",".join(
        [*(node["name"] for e, a, node in entries if e == "hy2" and a is own), "Proxy", "REJECT"]
    )
    primary = fleet.dns[0]
    others = ",".join(fleet.dns[1:])
    origin = f"https://{fleet.domain}:{fleet.ports.subscription}"
    token = device.subscription.get_secret_value()
    lines = [
        "[General]",
        "ipv6 = true",
        "dns-direct-system = false",
        "dns-fallback-system = false",
        f"proxy-dns-server = {primary}",
        "block-quic = always-allow",
        "allow-dns-all = true",
        "allow-dns-svcb = true",
        "udp-policy-not-supported-behaviour = REJECT",
        f"dns-server = {primary}",
        f"fallback-dns-server = {others}",
        f"update-url = {origin}/s/{token}/shadowrocket.conf",
        "always-real-ip = "
        + ",".join(
            (
                "localhost",
                "*.local",
                "*.lan",
                *CAMPUS_PROBES,
                *(name for domain in fleet.campus_domains for name in (domain, f"*.{domain}")),
            )
        ),
        "",
        "[Proxy Group]",
        *(f"{name} = select,{','.join(nodes)}" for name, nodes in members.items()),
        f"Proxy = select,{names},REJECT",
        f"{ACCOUNT_EXIT} = select,Proxy,{ISP_NODE + ',' if fleet.isp_exit else ''}REJECT",
        "Campus = select,DIRECT,Proxy,REJECT",
        f"Realtime-UDP = select,{realtime}",
        f"Downloads = select,Proxy,{names},REJECT",
        f"DNS = select,Proxy,{names},REJECT",
        f"Updates = select,Proxy,{names},REJECT",
    ]
    for group in dict.fromkeys((*APP_GROUPS, *GROUPS)):
        choices = ("REJECT", "Proxy") if group == "Ads" else ("Proxy", names, "REJECT")
        if group == "JMComic":
            choices = ("DIRECT", *choices)
        elif group in LOCAL_APP_GROUPS:
            choices = ("Proxy", "DIRECT", *choices[1:])
        if group in ISP_GROUPS:
            choices = (ACCOUNT_EXIT, *choices)
            if fleet.isp_exit is not None:
                choices = (choices[0], ISP_NODE, *choices[1:])
        lines.append(f"{group} = select,{','.join(choices)}")
    lines.extend(
        (
            "",
            "[Rule]",
            "IP-CIDR,::/0,REJECT,no-resolve",
            f"DOMAIN,{fleet.domain},Updates",
            *fleet.client_overrides(),
            *(f"DOMAIN,{host},Campus" for host in CAMPUS_PROBES),
            *(f"DOMAIN-SUFFIX,{host},Campus" for host in fleet.campus_domains),
            *service_rules(),
        )
    )
    lines.extend(
        f"RULE-SET,{origin}/rules/{lock[name].file},{group}"
        for group, source_names in GROUPS.items()
        for name in source_names
        if name in lock
    )
    lines.extend(("AND,((PROTOCOL,UDP),(DEST-PORT,443)),Realtime-UDP", "FINAL,Proxy"))
    if fleet.campus_use_system_dns:
        lines.extend(("", "[Host]"))
        for domain in fleet.campus_domains:
            lines.extend((f"{domain} = server:system", f"*.{domain} = server:system"))
    return ("\n".join(lines) + "\n").encode()
