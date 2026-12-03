"""Relay hop: VLESS REALITY on sing-box with a direct exit and fixed commercial SOCKS5 exits.

The private hop directory holds `hop.yaml` and the generated `state.json`. A build produces
the node release, which the node helper applies, and the client files for each device.
"""

import base64
import hashlib
import json
import secrets
from ipaddress import IPv4Address
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import quote, urlencode
from uuid import uuid4

import yaml
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints

from . import rules
from .appearance import APPEARANCES, Appearance, ordered, queue_rules
from .clients import RULE_GROUPS
from .files import atomic_write
from .hop_routing import CAMPUS_SUFFIXES, ISP, domain_rules, provider_order, selectors
from .routing import CAMPUS_PROBES
from .shadowrocket import GROUPS

Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{0,31}$")]
Port = Annotated[int, Field(ge=1, le=65535)]
ROOT = "/etc/vps-hop"
SUBSCRIPTION_FILES = ("mihomo.yaml", "provider.yaml", "shadowrocket", "shadowrocket.conf")


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class Exit(Model):
    name: str
    port: Port
    udp: bool


class Upstream(Model):
    server: str
    username: SecretStr
    password: SecretStr
    exits: tuple[Exit, ...] = Field(min_length=1)


class Reality(Model):
    sni: str
    address: IPv4Address


class HopDevice(Model):
    id: Identifier
    platform: Literal["windows", "ios", "android"]


class Hop(Model):
    name: Identifier
    label: str
    address: IPv4Address
    ssh_port: Port = 22
    vless_port: Port = 443
    subscription_port: Port
    reality: Reality
    upstream: Upstream
    devices: tuple[HopDevice, ...] = Field(min_length=1)
    transit_gateways: tuple[str, ...] = ()

    @property
    def origin(self) -> str:
        return f"https://{self.address}:{self.subscription_port}"

    @property
    def direct(self) -> str:
        return f"{self.label}-Direct"


class DeviceState(Model):
    subscription: str
    direct: dict[str, str]
    exits: dict[str, str]


class State(Model):
    private_key: str
    public_key: str
    short_id: str
    devices: dict[str, DeviceState] = Field(default_factory=dict)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def load(directory: Path) -> tuple[Hop, State]:
    """Read the hop and add credentials for new devices, appearances and exits."""
    hop = Hop.model_validate(yaml.safe_load((directory / "hop.yaml").read_bytes()))
    path = directory / "state.json"
    if path.exists():
        state = State.model_validate_json(path.read_bytes())
    else:
        key = X25519PrivateKey.generate()
        state = State(
            private_key=b64(key.private_bytes_raw()),
            public_key=b64(key.public_key().public_bytes_raw()),
            short_id=secrets.token_hex(8),
        )
    original = state.model_dump_json()
    for device in hop.devices:
        entry = state.devices.setdefault(
            device.id, DeviceState(subscription=secrets.token_urlsafe(32), direct={}, exits={})
        )
        for name in APPEARANCES:
            entry.direct.setdefault(name, str(uuid4()))
        for item in hop.upstream.exits:
            entry.exits.setdefault(str(item.port), str(uuid4()))
    if state.model_dump_json() != original:
        atomic_write(path, (state.model_dump_json(indent=2) + "\n").encode())
    return hop, state


def node_name(hop: Hop, appearance: Appearance) -> str:
    return f"{hop.direct} · {appearance.label}"


def relay(hop: Hop, state: State) -> dict[str, object]:
    users: list[dict[str, str]] = []
    rules_: list[dict[str, object]] = [
        {"ip_version": 6, "action": "reject"},
        {"ip_is_private": True, "action": "reject"},
    ]
    outbounds: list[dict[str, object]] = []
    for appearance in APPEARANCES.values():
        tag = f"direct-{appearance.name}"
        outbounds.append({"type": "direct", "tag": tag, "routing_mark": appearance.mark})
        names = [f"{device}-{appearance.name}" for device in state.devices]
        rules_.append({"auth_user": names, "action": "route", "outbound": tag})
    for item in hop.upstream.exits:
        tag = f"exit-{item.port}"
        outbound: dict[str, object] = {
            "type": "socks",
            "tag": tag,
            "server": hop.upstream.server,
            "server_port": item.port,
            "version": "5",
            "username": hop.upstream.username.get_secret_value(),
            "password": hop.upstream.password.get_secret_value(),
        }
        names = [f"{device}-{item.port}" for device in state.devices]
        if not item.udp:
            outbound["network"] = "tcp"
            rules_.append({"auth_user": names, "network": "udp", "action": "reject"})
        outbounds.append(outbound)
        rules_.append({"auth_user": names, "action": "route", "outbound": tag})
    for device_id, entry in state.devices.items():
        users += [
            {"name": f"{device_id}-{name}", "uuid": uuid} for name, uuid in entry.direct.items()
        ]
        users += [
            {"name": f"{device_id}-{port}", "uuid": uuid} for port, uuid in entry.exits.items()
        ]
    return {
        "log": {"level": "warn", "timestamp": True},
        "dns": {"servers": [{"type": "local", "tag": "host"}], "final": "host"},
        "inbounds": [
            {
                "type": "vless",
                "tag": "reality",
                "listen": "0.0.0.0",
                "listen_port": hop.vless_port,
                "users": users,
                "tls": {
                    "enabled": True,
                    "server_name": hop.reality.sni,
                    "reality": {
                        "enabled": True,
                        "handshake": {"server": str(hop.reality.address), "server_port": 443},
                        "private_key": state.private_key,
                        "short_id": [state.short_id],
                    },
                },
            }
        ],
        "outbounds": outbounds,
        "route": {
            "default_domain_resolver": {"server": "host", "strategy": "ipv4_only"},
            "rules": [*rules_, {"action": "reject"}],
        },
    }


def nodes(hop: Hop, state: State, device: HopDevice) -> list[dict[str, object]]:
    entry = state.devices[device.id]
    common: dict[str, object] = {
        "type": "vless",
        "server": str(hop.address),
        "port": hop.vless_port,
        "tls": True,
        "packet-encoding": "xudp",
        "servername": hop.reality.sni,
        "client-fingerprint": "chrome",
        "reality-opts": {"public-key": state.public_key, "short-id": state.short_id},
    }
    direct: list[dict[str, object]] = [
        {"name": node_name(hop, item), "uuid": entry.direct[item.name], "udp": True, **common}
        for item in ordered(device.platform)
    ]
    exits: list[dict[str, object]] = [
        {"name": item.name, "uuid": entry.exits[str(item.port)], "udp": item.udp, **common}
        for item in hop.upstream.exits
    ]
    return direct + exits


def policy(hop: Hop, device: HopDevice, route: list[str]) -> dict[str, list[str]]:
    groups = dict.fromkeys(rule.split(",")[2] for rule in route)
    choices = selectors(
        sorted(set(groups) - {"REJECT"}), hop.direct, [item.name for item in hop.upstream.exits]
    )
    return {hop.direct: [node_name(hop, item) for item in ordered(device.platform)], **choices}


def shared_rules(hop: Hop) -> list[str]:
    return [f"IP-CIDR,{hop.address}/32,Updates,no-resolve", *domain_rules()]


def campus_names(wildcard: str) -> list[str]:
    return [*CAMPUS_PROBES, *(f"{wildcard}{suffix}" for suffix in CAMPUS_SUFFIXES)]


def mihomo(
    hop: Hop, device: HopDevice, proxies: list[dict[str, object]], catalog: rules.Catalog
) -> dict[str, object]:
    route = ["IP-CIDR6,::/0,REJECT,no-resolve", *shared_rules(hop)]
    providers: dict[str, dict[str, object]] = {}
    for name, group in provider_order(RULE_GROUPS).items():
        if (record := catalog.mihomo.get(name)) is None:
            continue
        providers[name] = {
            "type": "http",
            "behavior": record.behavior,
            "format": record.format,
            "url": f"{hop.origin}/rules/{record.file}",
            "path": f"./{hop.name}-rules/{record.file}",
            "interval": 86400,
            "proxy": "Updates",
        }
        route.append(f"RULE-SET,{name},{group}")
    choices = policy(hop, device, route)
    guarded: list[str] = []
    for rule in route:
        guarded.append(rule)
        parts = rule.split(",")
        # A TCP-only exit must not let UDP fall through to another public address.
        if ISP in choices.get(parts[2], []):
            guarded.append(",".join([*parts[:2], "REJECT", *parts[3:]]))
    return {
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "allow-lan": False,
        "mixed-port": 7890,
        "tun": {
            "enable": device.platform != "windows",
            "stack": "mixed",
            "strict-route": True,
            "auto-route": True,
            "auto-detect-interface": True,
            "dns-hijack": ["any:53", "tcp://any:53"],
        },
        "dns": {
            "enable": True,
            "ipv6": False,
            "respect-rules": True,
            "enhanced-mode": "fake-ip",
            "default-nameserver": ["127.0.0.1:9"],
            "fake-ip-filter": ["localhost", *campus_names("+.")],
            "nameserver-policy": dict.fromkeys(campus_names("+."), "system"),
            "nameserver": ["https://1.1.1.1/dns-query#DNS", "https://9.9.9.9/dns-query#DNS"],
            "proxy-server-nameserver": ["https://1.1.1.1/dns-query#DNS"],
        },
        "sniffer": {
            "enable": True,
            "parse-pure-ip": True,
            "override-destination": False,
            "sniff": {"HTTP": {"ports": [80]}, "TLS": {"ports": [443]}, "QUIC": {"ports": [443]}},
        },
        "proxies": proxies,
        "proxy-groups": [{"name": k, "type": "select", "proxies": v} for k, v in choices.items()],
        "rule-providers": providers,
        "rules": [*guarded, "MATCH,Proxy"],
    }


def share_links(hop: Hop, state: State, proxies: list[dict[str, object]]) -> bytes:
    query = urlencode(
        {
            "encryption": "none",
            "security": "reality",
            "type": "tcp",
            "sni": hop.reality.sni,
            "fp": "chrome",
            "pbk": state.public_key,
            "sid": state.short_id,
        }
    )
    links = [
        f"vless://{node['uuid']}@{hop.address}:{hop.vless_port}?{query}#{quote(str(node['name']))}"
        for node in proxies
    ]
    return base64.b64encode(("\n".join(links) + "\n").encode())


def shadowrocket(hop: Hop, state: State, device: HopDevice, catalog: rules.Catalog) -> bytes:
    token = state.devices[device.id].subscription
    route = ["IP-CIDR,::/0,REJECT,no-resolve", *shared_rules(hop)]
    for name, group in provider_order(GROUPS).items():
        if (record := catalog.shadowrocket.get(name)) is not None:
            route.append(f"RULE-SET,{hop.origin}/rules/{record.file},{group}")
    choices = policy(hop, device, route)
    lines = [
        "[General]",
        "ipv6 = true",
        "dns-direct-system = false",
        "dns-fallback-system = false",
        "dns-server = https://1.1.1.1/dns-query",
        "proxy-dns-server = https://1.1.1.1/dns-query",
        "block-quic = always-allow",
        "udp-policy-not-supported-behaviour = REJECT",
        "always-real-ip = " + ",".join(("localhost", *campus_names("*."))),
        f"update-url = {hop.origin}/s/{token}/shadowrocket.conf",
        "",
        "[Proxy Group]",
        *(f"{name} = select,{','.join(members)}" for name, members in choices.items()),
        "",
        "[Rule]",
        *route,
        "FINAL,Proxy",
        "",
        "[Host]",
        *(f"{name} = server:system" for name in campus_names("*.")),
        "",
    ]
    return "\n".join(lines).encode()


def transit_extension(hop: Hop, profile: dict[str, object]) -> bytes:
    """Clash Verge script that reaches the hop through the gateways of another subscription."""
    imported = {
        key: profile[key] for key in ("proxy-groups", "rule-providers", "rules", "dns", "sniffer")
    }
    gateways = json.dumps(list(hop.transit_gateways), ensure_ascii=False)
    source = f"""const hopNodes = {json.dumps(profile["proxies"], ensure_ascii=False)};
const hopPolicy = {json.dumps(imported, ensure_ascii=False)};

function main(config) {{
  const gateways = {gateways};
  const existing = config.proxies || [];
  const candidates = gateways.filter(name => existing.some(node => node.name === name));
  if (!candidates.length) throw new Error("当前订阅里没有可用的 {hop.label} 中转节点");
  const nodes = hopNodes.map(node => ({{...node, "dialer-proxy": "{hop.label}-Transit"}}));
  const names = new Set(nodes.map(node => node.name));
  const proxies = [...existing.filter(node => !names.has(node.name)), ...nodes];
  const transit = {{name: "{hop.label}-Transit", type: "select", proxies: candidates}};
  const groups = [...hopPolicy["proxy-groups"], transit];
  return {{...config, ...hopPolicy, mode: "rule", proxies, "proxy-groups": groups}};
}}
"""
    return source.encode()


def caddyfile(hop: Hop, state: State) -> str:
    paths = " ".join(
        f"/s/{entry.subscription}/{name}"
        for entry in state.devices.values()
        for name in SUBSCRIPTION_FILES
    )
    return f"""{{
    admin off
    auto_https disable_redirects
    servers {{
        protocols h1 h2
    }}
}}

https://{hop.address}:{hop.subscription_port} {{
    bind {hop.address}
    tls {{
        issuer acme https://acme-v02.api.letsencrypt.org/directory {{
            profile shortlived
            disable_tlsalpn_challenge
        }}
    }}
    root * {ROOT}/current/public
    @private path {paths}
    handle @private {{
        header Cache-Control "no-store"
        file_server
    }}
    @rules path /rules/*
    handle @rules {{
        file_server
    }}
    handle {{
        respond "Not found" 404
    }}
}}
"""


def firewall(hop: Hop) -> str:
    ports = ", ".join(
        str(port) for port in sorted({hop.ssh_port, 80, hop.vless_port, hop.subscription_port})
    )
    return f"""destroy table inet vps_hop
table inet vps_hop {{
  set ssh4 {{ type ipv4_addr; flags dynamic; timeout 10m; }}
  set ssh6 {{ type ipv6_addr; flags dynamic; timeout 10m; }}
  chain input {{
    type filter hook input priority filter; policy drop;
    iif "lo" accept
    ct state invalid drop
    ct state established,related accept
    meta l4proto {{ icmp, ipv6-icmp }} accept
    tcp dport {hop.ssh_port} ct state new add @ssh4 {{ ip saddr limit rate over 6/minute burst 6 packets }} drop
    tcp dport {hop.ssh_port} ct state new add @ssh6 {{ ip6 saddr limit rate over 6/minute burst 6 packets }} drop
    tcp dport {{ {ports} }} accept
  }}
  chain forward {{
    type filter hook forward priority filter; policy drop;
  }}
  chain output {{
    type filter hook output priority filter; policy accept;
{queue_rules()}  }}
}}
"""


def build(
    hop: Hop, state: State, snapshot: Path | None = None
) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """Return the node release and the private client files."""
    directory = snapshot or rules.bundled()
    catalog = rules.local_catalog(directory)
    release = catalog.read(directory)
    release["relay.json"] = (json.dumps(relay(hop, state), indent=2) + "\n").encode()
    release["Caddyfile"] = caddyfile(hop, state).encode()
    release["vps-hop.nft"] = firewall(hop).encode()
    clients: dict[str, bytes] = {}
    urls: dict[str, dict[str, str]] = {}
    for device in hop.devices:
        token = state.devices[device.id].subscription
        proxies = nodes(hop, state, device)
        profile = mihomo(hop, device, proxies, catalog)
        base = f"public/s/{token}"
        release[f"{base}/mihomo.yaml"] = yaml.safe_dump(
            profile, sort_keys=False, allow_unicode=True
        ).encode()
        release[f"{base}/provider.yaml"] = yaml.safe_dump(
            {"proxies": proxies}, sort_keys=False, allow_unicode=True
        ).encode()
        release[f"{base}/shadowrocket"] = share_links(hop, state, proxies)
        release[f"{base}/shadowrocket.conf"] = shadowrocket(hop, state, device, catalog)
        urls[device.id] = {name: f"{hop.origin}/s/{token}/{name}" for name in SUBSCRIPTION_FILES}
        if device.platform == "windows" and hop.transit_gateways:
            clients[f"{device.id}-clash-verge-transit.js"] = transit_extension(hop, profile)
    clients["subscriptions.json"] = (json.dumps(urls, indent=2) + "\n").encode()
    manifest = {
        "hop": hop.name,
        "address": str(hop.address),
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(release.items())},
    }
    release["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    return release, clients
