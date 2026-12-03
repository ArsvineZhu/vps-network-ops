"""Compile one IPv4-only node release and its device-specific subscriptions."""

import hashlib
import json
from collections.abc import Iterator
from pathlib import Path

import yaml

from . import openvpn, rules, shadowrocket
from .appearance import Appearance
from .clients import XRAY_PATH, mihomo_profile, shadowrocket_subscription
from .firewall import revoked_marks, server_firewall
from .fleet import Device, Egress, Fleet, Material, Registry


def dump_yaml(value: object) -> bytes:
    return yaml.safe_dump(value, sort_keys=False, allow_unicode=True).encode()


def egresses(registry: Registry) -> Iterator[tuple[Device, Appearance, Egress]]:
    for device in registry.active:
        for appearance, egress in device.appearances():
            yield device, appearance, egress


def socks_destination(device: Device, appearance: Appearance, egress: Egress) -> dict[str, object]:
    return {
        "name": device.egress_tag(appearance),
        "type": "socks5",
        "server": "127.0.0.1",
        "port": egress.socks_port,
        "username": device.user(appearance),
        "password": egress.socks_password.get_secret_value(),
        "udp": True,
    }


def mihomo_server(
    fleet: Fleet, registry: Registry, certificate: str, private_key: str
) -> dict[str, object]:
    listeners: list[dict[str, object]] = []
    if fleet.hy2_variant == "mihomo":
        listeners.append(
            {
                "type": "hysteria2",
                "name": "hy2",
                "listen": str(fleet.address),
                "port": fleet.ports.hy2[0],
                "alpn": ["h3"],
                "certificate": certificate,
                "private-key": private_key,
                "users": {
                    d.user(a): e.hy2_password.get_secret_value()
                    for d, a, e in egresses(registry)
                    if "hy2" in d.entries
                },
            }
        )
    for index, port in enumerate(fleet.ports.raw, 1):
        listeners.append(
            {
                "type": "vless",
                "name": f"raw-{index}",
                "listen": str(fleet.address),
                "port": port,
                "users": [
                    {"username": d.user(a), "uuid": str(e.raw_uuid), "flow": "xtls-rprx-vision"}
                    for d, a, e in egresses(registry)
                    if "raw" in d.entries
                ],
                "reality-config": {
                    "dest": fleet.reality.target,
                    "server-names": [fleet.reality.sni],
                    "proxy": "DIRECT",
                    "short-id": [fleet.reality.short_id],
                    "private-key": registry.reality_private_key.get_secret_value(),
                },
            }
        )
    listeners.append(
        {
            "type": "vless",
            "name": "xhttp",
            "listen": "127.0.0.1",
            "port": fleet.ports.xhttp_internal,
            "allow-insecure": True,
            "users": [
                {"username": d.user(a), "uuid": str(e.xhttp_uuid)}
                for d, a, e in egresses(registry)
                if "xhttp" in d.entries
            ],
            "xhttp-config": {"path": XRAY_PATH, "host": fleet.domain, "mode": "auto"},
        }
    )
    return {
        "mode": "rule",
        "ipv6": True,
        "log-level": "warning",
        "listeners": listeners,
        "proxies": [socks_destination(*item) for item in egresses(registry)],
        "rules": [
            "IP-CIDR6,::/0,REJECT,no-resolve",
            *[f"IN-USER,{d.user(a)},{d.egress_tag(a)}" for d, a, _ in egresses(registry)],
            "MATCH,REJECT",
        ],
    }


def xray_template(registry: Registry) -> dict[str, object]:
    inbounds: list[dict[str, object]] = []
    outbounds: list[dict[str, object]] = [{"tag": "vps-ops-reject", "protocol": "blackhole"}]
    rules: list[dict[str, object]] = [
        {"type": "field", "ip": ["::/0"], "outboundTag": "vps-ops-reject"}
    ]
    for device, appearance, egress in egresses(registry):
        tag = device.egress_tag(appearance)
        inbounds.append(
            {
                "tag": tag,
                "listen": "127.0.0.1",
                "port": egress.socks_port,
                "protocol": "socks",
                "settings": {
                    "auth": "password",
                    "udp": True,
                    "ip": "127.0.0.1",
                    "accounts": [
                        {
                            "user": device.user(appearance),
                            "pass": egress.socks_password.get_secret_value(),
                        }
                    ],
                },
            }
        )
        sockopt = {"mark": device.egress_mark(appearance), "domainStrategy": "ForceIPv4"}
        outbounds.append(
            {"tag": tag, "protocol": "freedom", "streamSettings": {"sockopt": sockopt}}
        )
        rules.append({"type": "field", "inboundTag": [tag], "outboundTag": tag})
    return {"inbounds": inbounds, "outbounds": outbounds, "routing": {"rules": rules}}


def official_hy2(fleet: Fleet, registry: Registry, root: str) -> dict[str, object]:
    users = [item for item in egresses(registry) if "hy2" in item[0].entries]
    return {
        "listen": f"{fleet.address}:{fleet.ports.hy2[0]}",
        "tls": {"cert": f"{root}/tls/fullchain.pem", "key": f"{root}/tls/key.pem"},
        "auth": {"type": "http", "http": {"url": f"http://127.0.0.1:{fleet.hy2_local_auth}/auth"}},
        "acl": {
            "rules": [
                *[
                    {"outbound": d.egress_tag(a), "match": f'auth.id == "{d.user(a)}"'}
                    for d, a, _ in users
                ],
                {"outbound": "reject"},
            ]
        },
        "outbounds": [
            {
                "name": d.egress_tag(a),
                "type": "socks5",
                "socks5": {
                    "addr": f"127.0.0.1:{e.socks_port}",
                    "username": d.user(a),
                    "password": e.socks_password.get_secret_value(),
                },
            }
            for d, a, e in users
        ],
    }


def caddy_config(fleet: Fleet, registry: Registry, root: str) -> str:
    header = (
        "{\n  admin off\n  auto_https disable_redirects\n  servers {\n    protocols h1 h2\n  }\n}\n"
    )
    cert = f'tls "{root}/tls/fullchain.pem" "{root}/tls/key.pem"'
    config = header
    for port in fleet.ports.xhttp:
        config += f"""
https://{fleet.domain}:{port} {{
  bind {fleet.address}
  {cert}
  @xhttp path {XRAY_PATH} {XRAY_PATH}/*
  handle @xhttp {{
    reverse_proxy h2c://127.0.0.1:{fleet.ports.xhttp_internal}
  }}
  handle {{
    respond "Not found" 404
  }}
}}
"""
    config += f"""
https://{fleet.domain}:{fleet.ports.subscription} {{
  bind {fleet.address}
  {cert}
  root * "{root}/public"
  @rules path /rules/*
  handle @rules {{
    file_server
  }}
"""
    for index, device in enumerate(registry.active):
        base = f"/s/{device.subscription.get_secret_value()}"
        config += f"""
  @subscription{index} path {base}/mihomo.yaml {base}/shadowrocket {base}/shadowrocket.conf
  handle @subscription{index} {{
    header Cache-Control "no-store"
    file_server
  }}
"""
    return config + '  respond "Not found" 404\n}\n'


def compile_bundle(
    fleet: Fleet, registry: Registry, material: Material, root: str, snapshot: Path | None = None
) -> dict[str, bytes]:
    directory = snapshot or rules.bundled()
    catalog = rules.local_catalog(directory)
    result = catalog.read(directory)
    certificate = material.certificate.read_bytes()
    private_key = material.private_key.read_bytes()
    server = mihomo_server(fleet, registry, certificate.decode(), private_key.decode())
    result.update(
        {
            "tls/fullchain.pem": certificate,
            "tls/key.pem": private_key,
            "mihomo.yaml": dump_yaml(server),
            "xray.json": (json.dumps(xray_template(registry), indent=2) + "\n").encode(),
            "Caddyfile": caddy_config(fleet, registry, root).encode(),
            "server.nft": server_firewall(fleet, registry).encode(),
        }
    )
    packet_mode = fleet.openvpn
    if packet_mode is not None:
        result.update(openvpn.server(fleet, registry, root))
    if fleet.hy2_variant == "official":
        result["hysteria.yaml"] = dump_yaml(official_hy2(fleet, registry, root))
        passwords = {
            e.hy2_password.get_secret_value(): d.user(a)
            for d, a, e in egresses(registry)
            if "hy2" in d.entries
        }
        result["hy2-auth.json"] = json.dumps(passwords).encode()
    for device in registry.active:
        base = f"public/s/{device.subscription.get_secret_value()}"
        result[f"{base}/mihomo.yaml"] = dump_yaml(mihomo_profile(fleet, device, catalog.mihomo))
        result[f"{base}/shadowrocket"] = shadowrocket_subscription(fleet, device)
        result[f"{base}/shadowrocket.conf"] = shadowrocket.profile(
            fleet, device, catalog.shadowrocket
        )
    address = str(fleet.address)
    listeners = [
        *[["udp", address, port] for port in fleet.ports.hy2],
        *([["udp", address, packet_mode.port]] if packet_mode else []),
        *[
            ["tcp", address, port]
            for port in (*fleet.ports.raw, *fleet.ports.xhttp, fleet.ports.subscription)
        ],
        ["tcp", "127.0.0.1", fleet.ports.xhttp_internal],
        *[["tcp", "127.0.0.1", e.socks_port] for _, _, e in egresses(registry)],
        *([["tcp", "127.0.0.1", fleet.hy2_local_auth]] if fleet.hy2_variant == "official" else []),
    ]
    manifest: dict[str, object] = {
        "node": fleet.name,
        "address": address,
        "backend": fleet.hy2_variant,
        "install_root": root,
        "hy2_auth_port": fleet.hy2_local_auth,
        "revoked_marks": sorted(revoked_marks(registry)),
        "listeners": listeners,
        "files": {
            name: hashlib.sha256(value).hexdigest() for name, value in sorted(result.items())
        },
    }
    if packet_mode is not None:
        manifest["packet_vpn"] = {"interface": openvpn.TUN, "dco": packet_mode.dco}
    result["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    return result


def write_bundle(directory: Path, payload: dict[str, bytes]):
    directory.mkdir(mode=0o700, exist_ok=False)
    for name, value in payload.items():
        path = directory / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(value)
        path.chmod(0o600)
