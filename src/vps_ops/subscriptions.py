"""Device subscriptions and optional transit selection scripts."""

import base64
import hashlib
import json
from importlib.resources import files
from urllib.parse import quote, urlencode

from . import rules
from .appearance import ordered
from .hop_config import Hop, HopDevice, State
from .hop_routing import (
    CAMPUS_SUFFIXES,
    ISP,
    LAN_CIDRS,
    RULE_GROUPS,
    SHADOWROCKET_GROUPS,
    domain_rules,
    provider_order,
    selectors,
)
from .routing import (
    CAMPUS_PROBES,
    DOMESTIC_APP_FALLBACK,
    LOCAL_LOGIN_HOSTS,
    LOCAL_LOGIN_NAMES,
    domestic_game_dns_policy,
)

SUBSCRIPTION_FILES = ("mihomo.yaml", "provider.yaml", "shadowrocket", "shadowrocket.conf")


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


def assets_origin(hop: Hop, state: State) -> str:
    return f"{hop.origin}/r/{state.assets_token}"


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
            "idle-session-timeout": 60,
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
            "obfs": "salamander",
            "obfs-password": state.hy2_obfs,
            "udp": udp,
            "skip-cert-verify": False,
        }
    return {
        "name": name,
        "type": "vless",
        "server": server,
        "port": hop.vless_port,
        "uuid": secret,
        "flow": "xtls-rprx-vision",
        "tls": True,
        "udp": udp,
        "packet-encoding": "xudp",
        "servername": hop.reality.sni,
        "client-fingerprint": "chrome",
        "reality-opts": {"public-key": state.public_key, "short-id": state.short_id},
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
    return [
        f"IP-CIDR,{hop.address}/32,Updates,no-resolve",
        *(f"IP-CIDR,{network},LAN,no-resolve" for network in LAN_CIDRS),
        *domain_rules(),
    ]


def domestic_app_fallback() -> list[str]:
    return [f"DOMAIN-SUFFIX,{domain},Domestic-Apps" for domain in DOMESTIC_APP_FALLBACK]


def campus_names(wildcard: str) -> list[str]:
    return [*CAMPUS_PROBES, *(f"{wildcard}{suffix}" for suffix in CAMPUS_SUFFIXES)]


def mihomo(
    hop: Hop,
    state: State,
    device: HopDevice,
    proxies: list[dict[str, object]],
    direct_names: list[str],
    exit_names: list[str],
    catalog: rules.Catalog,
) -> dict[str, object]:
    assets = assets_origin(hop, state)
    route = ["IP-CIDR6,::/0,REJECT,no-resolve", *shared_rules(hop)]
    providers: dict[str, dict[str, object]] = {}
    for name, group in provider_order(RULE_GROUPS).items():
        if name == "loyal-direct":
            route.extend(domestic_app_fallback())
        if (record := catalog.mihomo.get(name)) is None:
            continue
        providers[name] = {
            "type": "http",
            "behavior": record.behavior,
            "format": record.format,
            "url": f"{assets}/rules/{record.file}",
            "path": f"./{hop.name}-rules/{record.file}",
            "interval": 86400,
            "proxy": "Updates",
        }
        # Match known domains before asking DNS just to test an unrelated IP range.
        # China GeoIP remains the resolving fallback for otherwise unknown domains.
        no_resolve = record.behavior in {"classical", "ipcidr"} and name != "geoip-cn"
        route.append(f"RULE-SET,{name},{group}{',no-resolve' if no_resolve else ''}")
    choices = policy(hop, direct_names, exit_names, route, mihomo_mode=True)
    transport_groups: list[dict[str, object]] = []
    if device.platform == "windows" and hop.anytls_port is not None and hop.hy2_port is not None:
        for index, item in enumerate(hop.upstream.exits):
            name = f"{item.name} · AUTO"
            transport_groups.append(
                {
                    "name": name,
                    "type": "fallback",
                    "proxies": [f"{item.name} · HY2", item.name, f"{item.name} · VLESS"],
                    "url": f"{assets}/ping",
                    "expected-status": "204",
                    "interval": 60,
                    "timeout": 4000,
                    "lazy": index != 0,
                }
            )
        choices[ISP] = [*(str(group["name"]) for group in transport_groups), *choices[ISP]]
    mobile_probe: list[dict[str, object]] = []
    if device.platform == "ios":
        mobile_probe.append(
            {
                "name": f"{hop.transit}-Probe",
                "type": "select",
                "proxies": ["DIRECT"],
                "include-all-providers": True,
                "exclude-filter": hop.transit_exclude,
                "hidden": True,
            }
        )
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
        "tcp-concurrent": True,
        "unified-delay": True,
        "global-client-fingerprint": "chrome",
        "hosts": dict.fromkeys(LOCAL_LOGIN_HOSTS, "127.0.0.1"),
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
            "fake-ip-filter": ["localhost", *LOCAL_LOGIN_NAMES, *campus_names("+.")],
            "nameserver-policy": {
                **dict.fromkeys([*LOCAL_LOGIN_NAMES, *campus_names("+.")], "system"),
                **domestic_game_dns_policy(),
            },
            "direct-nameserver": ["https://223.5.5.5/dns-query#DIRECT"],
            "direct-nameserver-follow-policy": True,
            "nameserver": ["https://1.1.1.1/dns-query#DNS", "https://9.9.9.9/dns-query#DNS"],
            "proxy-server-nameserver": ["https://223.5.5.5/dns-query#DIRECT"],
        },
        "sniffer": {
            "enable": True,
            "parse-pure-ip": True,
            "override-destination": False,
            "sniff": {"HTTP": {"ports": [80]}, "TLS": {"ports": [443]}, "QUIC": {"ports": [443]}},
        },
        "proxies": proxies,
        "proxy-groups": [
            *({"name": k, "type": "select", "proxies": v} for k, v in choices.items()),
            *transport_groups,
            *mobile_probe,
        ],
        "rule-providers": providers,
        "rules": [*guarded, "MATCH,Proxy"],
    }


def share_links(hop: Hop, state: State, proxies: list[dict[str, object]]) -> bytes:
    vless_query = urlencode(
        {
            "encryption": "none",
            "flow": "xtls-rprx-vision",
            "security": "reality",
            "type": "tcp",
            "sni": hop.reality.sni,
            "fp": "chrome",
            "pbk": state.public_key,
            "sid": state.short_id,
        }
    )
    hy2_query = urlencode({"obfs": "salamander", "obfs-password": state.hy2_obfs, "insecure": "0"})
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
                f"hysteria2://{node['password']}@{hop.address}:{node['port']}?{hy2_query}#{label}"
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
    assets = assets_origin(hop, state)
    route = ["IP-CIDR,::/0,REJECT,no-resolve", *shared_rules(hop)]
    for name, group in provider_order(SHADOWROCKET_GROUPS).items():
        if name == "ChinaMax":
            route.extend(domestic_app_fallback())
        if (record := catalog.shadowrocket.get(name)) is not None:
            route.append(f"RULE-SET,{assets}/rules/{record.file},{group}")
    choices = policy(hop, direct_names, exit_names, route, mihomo_mode=False)
    lines = [
        "[General]",
        "ipv6 = true",
        "dns-direct-system = true",
        "dns-fallback-system = false",
        "dns-server = https://1.1.1.1/dns-query",
        "proxy-dns-server = https://1.1.1.1/dns-query",
        "block-quic = always-allow",
        "udp-policy-not-supported-behaviour = REJECT",
        "always-real-ip = " + ",".join(("localhost", *LOCAL_LOGIN_NAMES, *campus_names("*."))),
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
        *(f"{name} = 127.0.0.1" for name in LOCAL_LOGIN_HOSTS),
        "localhost.sec.qq.com = server:system",
        *(f"{name} = server:system" for name in campus_names("*.")),
        "",
    ]
    return "\n".join(lines).encode()


def transit_override(hop: Hop, state: State) -> bytes:
    """Client-local Mihomo JS override (Clash Verge / FlClash) injecting an airport provider."""
    ping = f"{assets_origin(hop, state)}/ping"
    auto = f"{hop.transit}-Auto"
    measured = f"{hop.transit}-Measured"
    latency = f"{hop.transit}-Latency"
    probe = f"{hop.transit}-Probe"
    probe_endpoint = f"{probe}-Endpoint"
    return f"""// 仅修改下面这一行即可切换机场；留空或未填时自动直连 {hop.label}。
// 适用于 Clash Verge 与 FlClash 脚本覆写。
const AIRPORT_URL = "https://替换为你的机场订阅链接";
const EXCLUDE = {json.dumps(hop.transit_exclude, ensure_ascii=False)};
const PROBE_PORT = 17897;

function main(config) {{
  if (!AIRPORT_URL.startsWith("http") || AIRPORT_URL.includes("替换为")) return config;
  const directGroup = (config["proxy-groups"] || []).find(group => group.name === "{hop.direct}");
  const proxies = (config.proxies || []).filter(proxy => proxy.name !== "{probe_endpoint}");
  const directNode = proxies.find(proxy =>
    (directGroup?.proxies || []).includes(proxy.name) && proxy["dialer-proxy"] === "{hop.transit}"
  );
  if (!directNode) return config;
  config.proxies = [
    ...proxies,
    {{
      ...directNode,
      name: "{probe_endpoint}",
      "dialer-proxy": "{probe}",
      ...(directNode.type === "anytls" ? {{ "min-idle-session": 0, "disable-reuse": true }} : {{}}),
    }},
  ];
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
  // 延迟测速提供在线状态；下载测速程序选择实际表现更好的线路。
  const latencyGroup = {{
    name: "{latency}",
    type: "url-test",
    proxies: ["DIRECT"],
    use: ["Airport"],
    "exclude-filter": EXCLUDE,
    url: "{ping}",
    "expected-status": "204",
    interval: 300,
    tolerance: 30,
    lazy: false,
    hidden: true,
  }};
  const measuredGroup = {{
    name: "{measured}",
    type: "select",
    proxies: ["{latency}", "DIRECT"],
    use: ["Airport"],
    "exclude-filter": EXCLUDE,
    hidden: true,
  }};
  const probeGroup = {{
    name: "{probe}",
    type: "select",
    proxies: ["DIRECT"],
    use: ["Airport"],
    "exclude-filter": EXCLUDE,
    hidden: true,
  }};
  const autoGroup = {{
    name: "{auto}",
    type: "fallback",
    proxies: ["{measured}", "{latency}"],
    url: "{ping}",
    "expected-status": "204",
    interval: 60,
    lazy: false,
  }};
  const groups = (config["proxy-groups"] || [])
    .filter(group => !["{auto}", "{measured}", "{latency}", "{probe}"].includes(group.name))
    .map(group =>
    group.name === "{hop.transit}"
      ? {{
          ...group,
          proxies: ["{auto}", "DIRECT"],
          use: ["Airport"],
          "exclude-filter": EXCLUDE,
        }}
      : group
  );
  config["proxy-groups"] = [autoGroup, measuredGroup, latencyGroup, probeGroup, ...groups];
  config.listeners = [
    ...(config.listeners || []).filter(listener => listener.name !== "{probe}"),
    {{ name: "{probe}", type: "mixed", listen: "127.0.0.1", port: PROBE_PORT, proxy: "{probe_endpoint}" }},
  ];
  return config;
}}
""".encode()


def mobile_transit_script(hop: Hop, state: State) -> bytes:
    source = files("vps_ops").joinpath("assets/mobile_transit.js").read_text(encoding="utf-8")
    return (
        source.replace("__TRANSIT_NAME__", json.dumps(hop.transit, ensure_ascii=False))
        .replace(
            "__PROBE_URL__", json.dumps(f"{assets_origin(hop, state)}/rules/loyal-direct.yaml")
        )
        .encode()
    )


def mobile_transit_module(hop: Hop, state: State) -> bytes:
    digest = hashlib.sha256(mobile_transit_script(hop, state)).hexdigest()[:16]
    script = f"{assets_origin(hop, state)}/rules/{hop.name}-mobile-transit.js?sha256={digest}"
    return (
        f"#!name={hop.label} 中转测速\n"
        f"#!desc=根据下载速度选择 {hop.label} 的中转线路；需要启用 HTTPS Decryption 并信任证书\n\n"
        "[General]\n"
        "force-http-engine-hosts = alice-transit.invalid:80\n\n"
        "[Host]\n"
        "alice-transit.invalid = 192.0.2.1\n\n"
        "[Script]\n"
        f'cron "0 * * * *" script-path={script},timeout=80,tag={hop.label} 中转测速\n'
        f"http-request ^http://alice-transit\\.invalid/measure$ script-path={script},"
        f"timeout=60,tag={hop.label} 测速执行\n"
        f"generic script-path={script},timeout=5,tag={hop.label} 测速状态\n\n"
        "[Panel]\n"
        f"{hop.label} 中转 = title={hop.label} 中转测速,content=等待首次测速,"
        f"script-name={hop.label} 测速状态,update-interval=60\n"
    ).encode()
