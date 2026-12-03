"""Relay hop: AnyTLS, Hysteria2 and VLESS REALITY on sing-box with direct and commercial exits.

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
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints, model_validator

from . import rules
from .appearance import APPEARANCES, ordered, queue_rules
from .clients import RULE_GROUPS
from .files import atomic_write
from .hop_routing import CAMPUS_SUFFIXES, ISP, domain_rules, provider_order, selectors
from .routing import CAMPUS_PROBES
from .shadowrocket import GROUPS

Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{0,31}$")]
Port = Annotated[int, Field(ge=1, le=65535)]
ROOT = "/etc/vps-hop"
TLS_CERT = f"{ROOT}/tls/cert.pem"
TLS_KEY = f"{ROOT}/tls/key.pem"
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
    anytls_port: Port | None = None
    hy2_port: Port | None = None
    subscription_port: Port
    reality: Reality
    upstream: Upstream
    devices: tuple[HopDevice, ...] = Field(min_length=1)
    transit_exclude: str = (
        "(?i)剩余|流量|到期|官网|重置|套餐|过期|群|通知|客服|网址|订阅|expire|traffic|reset|info"
    )

    @model_validator(mode="after")
    def distinct_ports(self):
        tcp = [self.ssh_port, 80, self.vless_port, self.subscription_port]
        if self.anytls_port is not None:
            tcp.append(self.anytls_port)
        if len(tcp) != len(set(tcp)):
            raise ValueError("hop TCP ports overlap")
        return self

    @property
    def origin(self) -> str:
        return f"https://{self.address}:{self.subscription_port}"

    @property
    def direct(self) -> str:
        return f"{self.label}-Direct"

    @property
    def transit(self) -> str:
        return f"{self.label}-Transit"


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


def entry_name(base: str, protocol: str, primary: str) -> str:
    if protocol == primary:
        return base
    return f"{base} · {protocol.upper()}"


def primary_protocol(hop: Hop) -> str:
    if hop.anytls_port is not None:
        return "anytls"
    if hop.hy2_port is not None:
        return "hy2"
    return "vless"


def relay(hop: Hop, state: State) -> dict[str, object]:
    vless_users: list[dict[str, str]] = []
    password_users: list[dict[str, str]] = []
    for device_id, entry in state.devices.items():
        for name, uuid in entry.direct.items():
            user = f"{device_id}-{name}"
            vless_users.append({"name": user, "uuid": uuid})
            password_users.append({"name": user, "password": uuid})
        for port, uuid in entry.exits.items():
            user = f"{device_id}-{port}"
            vless_users.append({"name": user, "uuid": uuid})
            password_users.append({"name": user, "password": uuid})

    inbounds: list[dict[str, object]] = [
        {
            "type": "vless",
            "tag": "reality",
            "listen": "0.0.0.0",
            "listen_port": hop.vless_port,
            "users": vless_users,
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
    ]
    ip_tls = {"enabled": True, "certificate_path": TLS_CERT, "key_path": TLS_KEY}
    if hop.anytls_port is not None:
        inbounds.append(
            {
                "type": "anytls",
                "tag": "anytls",
                "listen": "0.0.0.0",
                "listen_port": hop.anytls_port,
                "users": password_users,
                "tls": ip_tls,
            }
        )
    if hop.hy2_port is not None:
        inbounds.append(
            {
                "type": "hysteria2",
                "tag": "hy2",
                "listen": "0.0.0.0",
                "listen_port": hop.hy2_port,
                "up_mbps": 500,
                "down_mbps": 500,
                "ignore_client_bandwidth": False,
                "users": password_users,
                "tls": ip_tls,
            }
        )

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
    return {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [{"type": "local", "tag": "host"}],
            "final": "host",
            "cache_capacity": 4096,
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "default_domain_resolver": {"server": "host", "strategy": "ipv4_only"},
            "rules": [*rules_, {"action": "reject"}],
        },
    }


def make_node(
    hop: Hop, state: State, device: HopDevice, protocol: str, name: str, secret: str, udp: bool
) -> dict[str, object]:
    server = str(hop.address)
    if protocol == "anytls":
        assert hop.anytls_port is not None
        desktop = device.platform == "windows"
        return {
            "name": name,
            "type": "anytls",
            "server": server,
            "port": hop.anytls_port,
            "password": secret,
            "udp": udp,
            "client-fingerprint": "chrome",
            "skip-cert-verify": False,
            "idle-session-check-interval": 30,
            "idle-session-timeout": 60 if desktop else 30,
            "min-idle-session": 2 if desktop else 0,
            "dialer-proxy": hop.transit,
        }
    if protocol == "hy2":
        assert hop.hy2_port is not None
        return {
            "name": name,
            "type": "hysteria2",
            "server": server,
            "port": hop.hy2_port,
            "password": secret,
            "udp": udp,
            "up": "100 Mbps",
            "down": "300 Mbps",
            "skip-cert-verify": False,
        }
    return {
        "name": name,
        "type": "vless",
        "server": server,
        "port": hop.vless_port,
        "uuid": secret,
        "tls": True,
        "udp": udp,
        "packet-encoding": "xudp",
        "servername": hop.reality.sni,
        "client-fingerprint": "chrome",
        "reality-opts": {"public-key": state.public_key, "short-id": state.short_id},
        "dialer-proxy": hop.transit,
    }


def protocols(hop: Hop) -> tuple[str, ...]:
    enabled: list[str] = []
    if hop.anytls_port is not None:
        enabled.append("anytls")
    if hop.hy2_port is not None:
        enabled.append("hy2")
    enabled.append("vless")
    return tuple(enabled)


def nodes(
    hop: Hop, state: State, device: HopDevice
) -> tuple[list[dict[str, object]], list[str], list[str]]:
    entry = state.devices[device.id]
    primary = primary_protocol(hop)
    direct_nodes: list[dict[str, object]] = []
    exit_nodes: list[dict[str, object]] = []
    for protocol in protocols(hop):
        for item in ordered(device.platform):
            name = entry_name(f"{hop.direct} · {item.label}", protocol, primary)
            direct_nodes.append(
                make_node(hop, state, device, protocol, name, entry.direct[item.name], True)
            )
        for item in hop.upstream.exits:
            name = entry_name(item.name, protocol, primary)
            exit_nodes.append(
                make_node(hop, state, device, protocol, name, entry.exits[str(item.port)], item.udp)
            )
    direct_names = [str(node["name"]) for node in direct_nodes]
    exit_names = [str(node["name"]) for node in exit_nodes]
    return direct_nodes + exit_nodes, direct_names, exit_names


def policy(
    hop: Hop, direct_names: list[str], exit_names: list[str], route: list[str], *, mihomo_mode: bool
) -> dict[str, list[str]]:
    groups = dict.fromkeys(rule.split(",")[2] for rule in route)
    choices = selectors(sorted(set(groups) - {"REJECT"}), hop.direct, exit_names)
    choices["Updates"] = [hop.direct, "DIRECT", "REJECT"]
    head = {hop.transit: ["DIRECT"]} if mihomo_mode else {}
    return {**head, hop.direct: direct_names, **choices}


def shared_rules(hop: Hop) -> list[str]:
    return [f"IP-CIDR,{hop.address}/32,Updates,no-resolve", *domain_rules()]


def campus_names(wildcard: str) -> list[str]:
    return [*CAMPUS_PROBES, *(f"{wildcard}{suffix}" for suffix in CAMPUS_SUFFIXES)]


def mihomo(
    hop: Hop,
    device: HopDevice,
    proxies: list[dict[str, object]],
    direct_names: list[str],
    exit_names: list[str],
    catalog: rules.Catalog,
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
    choices = policy(hop, direct_names, exit_names, route, mihomo_mode=True)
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
    vless_query = urlencode(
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
    links: list[str] = []
    for node in proxies:
        kind = node["type"]
        label = quote(str(node["name"]))
        if kind == "anytls":
            links.append(
                f"anytls://{node['password']}@{hop.address}:{node['port']}?insecure=0#{label}"
            )
        elif kind == "hysteria2":
            links.append(
                f"hysteria2://{node['password']}@{hop.address}:{node['port']}?insecure=0#{label}"
            )
        else:
            links.append(
                f"vless://{node['uuid']}@{hop.address}:{node['port']}?{vless_query}#{label}"
            )
    return base64.b64encode(("\n".join(links) + "\n").encode())


def shadowrocket(
    hop: Hop,
    state: State,
    device: HopDevice,
    direct_names: list[str],
    exit_names: list[str],
    catalog: rules.Catalog,
) -> bytes:
    token = state.devices[device.id].subscription
    route = ["IP-CIDR,::/0,REJECT,no-resolve", *shared_rules(hop)]
    for name, group in provider_order(GROUPS).items():
        if (record := catalog.shadowrocket.get(name)) is not None:
            route.append(f"RULE-SET,{hop.origin}/rules/{record.file},{group}")
    choices = policy(hop, direct_names, exit_names, route, mihomo_mode=False)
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


def transit_override(hop: Hop) -> bytes:
    """Client-local Mihomo JS override (Clash Verge / FlClash) injecting an airport provider."""
    ping = f"{hop.origin}/ping"
    auto = f"{hop.transit}-Auto"
    return f"""// 仅修改下面这一行即可切换机场；留空或未填时自动直连 {hop.label}。
// 适用于 Clash Verge 与 FlClash 脚本覆写。
const AIRPORT_URL = "https://替换为你的机场订阅链接";
const EXCLUDE = {json.dumps(hop.transit_exclude, ensure_ascii=False)};

function main(config) {{
  if (!AIRPORT_URL.startsWith("http") || AIRPORT_URL.includes("替换为")) return config;
  config["proxy-providers"] = {{
    ...(config["proxy-providers"] || {{}}),
    Airport: {{
      type: "http",
      url: AIRPORT_URL,
      path: "./providers/{hop.name}-airport.yaml",
      interval: 86400,
      proxy: "Updates",
      "health-check": {{
        enable: true,
        url: "{ping}",
        "expected-status": "204",
        interval: 300,
        lazy: false,
      }},
    }},
  }};
  // 把 DIRECT 一并纳入 url-test：自动选出到 {hop.label} 最快的机场节点；
  // 机场全挂、订阅拉取失败或比直连更慢时自动回退 DIRECT。
  const autoGroup = {{
    name: "{auto}",
    type: "url-test",
    proxies: ["DIRECT"],
    use: ["Airport"],
    "exclude-filter": EXCLUDE,
    url: "{ping}",
    "expected-status": "204",
    interval: 300,
    tolerance: 30,
    lazy: false,
  }};
  const groups = (config["proxy-groups"] || []).map(group =>
    group.name === "{hop.transit}"
      ? {{
          ...group,
          proxies: ["{auto}", "DIRECT"],
          use: ["Airport"],
          "exclude-filter": EXCLUDE,
        }}
      : group
  );
  config["proxy-groups"] = [autoGroup, ...groups];
  return config;
}}
""".encode()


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
    @ping path /ping
    handle @ping {{
        respond 204
    }}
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
    tcp_set = {hop.ssh_port, 80, hop.vless_port, hop.subscription_port}
    if hop.anytls_port is not None:
        tcp_set.add(hop.anytls_port)
    tcp_ports = ", ".join(str(port) for port in sorted(tcp_set))
    udp_rule = f"    udp dport {hop.hy2_port} accept\n" if hop.hy2_port is not None else ""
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
    tcp dport {{ {tcp_ports} }} accept
{udp_rule}  }}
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
    clients: dict[str, bytes] = {f"{hop.name}-airport-override.js": transit_override(hop)}
    urls: dict[str, dict[str, str]] = {}
    for device in hop.devices:
        token = state.devices[device.id].subscription
        proxies, direct_names, exit_names = nodes(hop, state, device)
        profile = mihomo(hop, device, proxies, direct_names, exit_names, catalog)
        base = f"public/s/{token}"
        release[f"{base}/mihomo.yaml"] = yaml.safe_dump(
            profile, sort_keys=False, allow_unicode=True
        ).encode()
        release[f"{base}/provider.yaml"] = yaml.safe_dump(
            {"proxies": proxies}, sort_keys=False, allow_unicode=True
        ).encode()
        release[f"{base}/shadowrocket"] = share_links(hop, state, proxies)
        release[f"{base}/shadowrocket.conf"] = shadowrocket(
            hop, state, device, direct_names, exit_names, catalog
        )
        urls[device.id] = {name: f"{hop.origin}/s/{token}/{name}" for name in SUBSCRIPTION_FILES}
    clients["subscriptions.json"] = (json.dumps(urls, indent=2) + "\n").encode()
    manifest = {
        "hop": hop.name,
        "address": str(hop.address),
        "needs_tls": hop.anytls_port is not None or hop.hy2_port is not None,
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(release.items())},
    }
    release["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    return release, clients
