"""Compile a private VPN Hop release and client exports."""

import hashlib
import json
from pathlib import Path

import yaml

from . import rules, subscriptions
from .appearance import APPEARANCES, queue_config, queue_rules
from .hop_config import ROOT, TLS_CERT, TLS_KEY, Hop, State


def relay(hop: Hop, state: State) -> dict[str, object]:
    vless_users: list[dict[str, str]] = []
    password_users: list[dict[str, str]] = []
    for device in hop.devices:
        device_id, entry = device.id, state.devices[device.id]
        for name, uuid in entry.direct.items():
            user = f"{device_id}-{name}"
            vless_users.append({"name": user, "uuid": uuid, "flow": "xtls-rprx-vision"})
            password_users.append({"name": user, "password": uuid})
        for port, uuid in entry.exits.items():
            user = f"{device_id}-{port}"
            vless_users.append({"name": user, "uuid": uuid, "flow": "xtls-rprx-vision"})
            password_users.append({"name": user, "password": uuid})

    inbounds: list[dict[str, object]] = [
        {
            "type": "vless",
            "tag": "reality",
            "listen": "0.0.0.0",
            "listen_port": hop.vless_port,
            "tcp_fast_open": True,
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
                "tcp_fast_open": True,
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
                "ignore_client_bandwidth": True,
                "obfs": {"type": "salamander", "password": state.hy2_obfs},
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
        outbounds.append(
            {
                "type": "direct",
                "tag": tag,
                "routing_mark": appearance.mark,
                "domain_resolver": {"server": "host", "strategy": "prefer_ipv6"},
            }
        )
        names = [f"{device.id}-{appearance.name}" for device in hop.devices]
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
        names = [f"{device.id}-{item.port}" for device in hop.devices]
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


def caddyfile(hop: Hop, state: State) -> str:
    paths = " ".join(
        f"/s/{state.devices[device.id].subscription}/{name}"
        for device in hop.devices
        for name in subscriptions.SUBSCRIPTION_FILES
    )
    return f"""{{
    admin off
    http_port {hop.http_challenge_port}
    auto_https disable_redirects
    servers {{
        protocols h1 h2
    }}
}}

https://{hop.address}:{hop.subscription_port} {{
    bind {hop.address}
    header -Server
    header X-Robots-Tag "noindex, nofollow"
    tls {{
        issuer acme https://acme-v02.api.letsencrypt.org/directory {{
            profile shortlived
            disable_tlsalpn_challenge
        }}
    }}
    root * {ROOT}/current/public
    @ping path /r/{state.assets_token}/ping
    handle @ping {{
        header Cache-Control "no-store"
        respond 204
    }}
    @private path {paths}
    handle @private {{
        header Cache-Control "no-store"
        file_server
    }}
    @rules path /r/{state.assets_token}/rules/*
    handle @rules {{
        uri strip_prefix /r/{state.assets_token}
        header Cache-Control "no-store"
        file_server
    }}
    handle {{
        respond 404
    }}
}}
"""


def firewall() -> str:
    return f"""destroy table inet vps_hop
table inet vps_hop {{
  chain output {{
    type filter hook output priority filter; policy accept;
    meta skuid {{ "vps-hop-relay", "vps-hop-sub" }} ip daddr {{ 127.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 }} reject
    meta skuid {{ "vps-hop-relay", "vps-hop-sub" }} ip6 daddr {{ ::1/128, fc00::/7, fe80::/10 }} reject
{queue_rules()}  }}
}}
"""


def host_ingress(hop: Hop) -> str:
    tcp_ports = {hop.http_challenge_port, hop.vless_port, hop.subscription_port}
    if hop.anytls_port is not None:
        tcp_ports.add(hop.anytls_port)
    tcp_list = ", ".join(str(port) for port in sorted(tcp_ports))
    udp_rule = (
        f"    meta nfproto ipv4 udp dport {hop.hy2_port} accept\n"
        if hop.hy2_port is not None
        else ""
    )
    return f"""destroy table inet vps_hop_input
table inet vps_hop_input {{
  chain input {{
    type filter hook input priority filter; policy drop;
    iif "lo" accept
    ct state established,related accept
    ct state invalid drop
    meta l4proto {{ icmp, ipv6-icmp }} accept
    udp sport 67 udp dport 68 accept
    tcp dport 22 ct state new meter ssh_v4 {{ ip saddr limit rate over 6/minute burst 10 packets }} drop
    tcp dport 22 ct state new meter ssh_v6 {{ ip6 saddr limit rate over 6/minute burst 10 packets }} drop
    tcp dport 22 accept
    meta nfproto ipv4 tcp dport {{ {tcp_list} }} accept
{udp_rule}  }}
}}
"""


def sshd_hardening() -> str:
    return (
        "PermitRootLogin prohibit-password\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "PubkeyAuthentication yes\n"
        "X11Forwarding no\n"
        "AllowAgentForwarding no\n"
        "MaxAuthTries 3\n"
        "LoginGraceTime 30\n"
        "MaxStartups 10:30:60\n"
        "ClientAliveInterval 60\n"
        "ClientAliveCountMax 3\n"
    )


def build(
    hop: Hop, state: State, snapshot: Path | None = None
) -> tuple[dict[str, bytes], dict[str, bytes]]:
    """Return the node release and the private client files."""
    directory = snapshot or rules.bundled()
    catalog = rules.local_catalog(directory)
    release = catalog.read(directory)
    release[f"public/rules/{hop.name}-mobile-transit.js"] = subscriptions.mobile_transit_script(
        hop, state
    )
    release[f"public/rules/{hop.name}-mobile-transit.plugin"] = subscriptions.mobile_transit_module(
        hop, state
    )
    release["relay.json"] = (json.dumps(relay(hop, state), indent=2) + "\n").encode()
    release["Caddyfile"] = caddyfile(hop, state).encode()
    release["syn.json"] = (json.dumps(queue_config(), indent=2) + "\n").encode()
    release["vps-hop.nft"] = firewall().encode()
    release["host-ingress.nft"] = host_ingress(hop).encode()
    release["sshd-hardening.conf"] = sshd_hardening().encode()
    clients: dict[str, bytes] = {
        f"{hop.name}-airport-override.js": subscriptions.transit_override(hop, state),
        f"{hop.name}-mobile-transit-module-url.txt": (
            f"{subscriptions.assets_origin(hop, state)}/rules/{hop.name}-mobile-transit.plugin\n"
        ).encode(),
    }
    urls: dict[str, dict[str, str]] = {}
    for device in hop.devices:
        token = state.devices[device.id].subscription
        proxies, direct_names, exit_names = subscriptions.nodes(hop, state, device)
        profile = subscriptions.mihomo(
            hop, state, device, proxies, direct_names, exit_names, catalog
        )
        base = f"public/s/{token}"
        release[f"{base}/mihomo.yaml"] = yaml.safe_dump(
            profile, sort_keys=False, allow_unicode=True
        ).encode()
        release[f"{base}/provider.yaml"] = yaml.safe_dump(
            {"proxies": proxies}, sort_keys=False, allow_unicode=True
        ).encode()
        release[f"{base}/shadowrocket"] = subscriptions.share_links(hop, state, proxies)
        release[f"{base}/shadowrocket.conf"] = subscriptions.shadowrocket(
            hop, state, device, direct_names, exit_names, catalog
        )
        urls[device.id] = {
            name: f"{hop.origin}/s/{token}/{name}" for name in subscriptions.SUBSCRIPTION_FILES
        }
    clients["subscriptions.json"] = (json.dumps(urls, indent=2) + "\n").encode()
    manifest = {
        "hop": hop.name,
        "address": str(hop.address),
        "needs_tls": hop.anytls_port is not None or hop.hy2_port is not None,
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(release.items())},
    }
    release["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    return release, clients
