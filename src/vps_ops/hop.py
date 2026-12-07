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
                "ignore_client_bandwidth": True,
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


def firewall() -> str:
    return f"""destroy table inet vps_hop
table inet vps_hop {{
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
    release[f"public/rules/{hop.name}-mobile-transit.js"] = subscriptions.mobile_transit_script(hop)
    release[f"public/rules/{hop.name}-mobile-transit.plugin"] = subscriptions.mobile_transit_module(
        hop
    )
    release["relay.json"] = (json.dumps(relay(hop, state), indent=2) + "\n").encode()
    release["Caddyfile"] = caddyfile(hop, state).encode()
    release["syn.json"] = (json.dumps(queue_config(), indent=2) + "\n").encode()
    release["vps-hop.nft"] = firewall().encode()
    clients: dict[str, bytes] = {
        f"{hop.name}-airport-override.js": subscriptions.transit_override(hop)
    }
    urls: dict[str, dict[str, str]] = {}
    for device in hop.devices:
        token = state.devices[device.id].subscription
        proxies, direct_names, exit_names = subscriptions.nodes(hop, state, device)
        profile = subscriptions.mihomo(hop, device, proxies, direct_names, exit_names, catalog)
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
