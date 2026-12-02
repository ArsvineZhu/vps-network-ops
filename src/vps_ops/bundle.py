"""Compile one IPv4-only node release and its device-specific subscriptions."""

import hashlib
import json
import posixpath
from pathlib import Path, PurePosixPath

import yaml

from . import openvpn, rules, shadowrocket
from .clients import XRAY_PATH, mihomo_profile, shadowrocket_subscription
from .firewall import server_firewall
from .fleet import Device, Fleet, Material, Registry


def dump_yaml(value: object) -> bytes:
    return yaml.safe_dump(value, sort_keys=False, allow_unicode=True).encode()


def socks_destination(device: Device) -> dict[str, object]:
    return {
        "type": "socks5",
        "server": "127.0.0.1",
        "port": device.socks_port,
        "username": device.id,
        "password": device.socks_password.get_secret_value(),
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
                    d.id: d.hy2_password.get_secret_value()
                    for d in registry.active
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
                    {"username": d.id, "uuid": str(d.raw_uuid), "flow": "xtls-rprx-vision"}
                    for d in registry.active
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
                {"username": d.id, "uuid": str(d.xhttp_uuid)}
                for d in registry.active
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
        "proxies": [socks_destination(device) | {"name": device.tag} for device in registry.active],
        "rules": [
            "IP-CIDR6,::/0,REJECT,no-resolve",
            *[f"IN-USER,{device.id},{device.tag}" for device in registry.active],
            "MATCH,REJECT",
        ],
    }


def xray_template(registry: Registry, fleet: Fleet) -> dict[str, object]:
    inbounds: list[dict[str, object]] = []
    outbounds: list[dict[str, object]] = [{"tag": "vps-ops-reject", "protocol": "blackhole"}]
    rules: list[dict[str, object]] = [
        {"type": "field", "ip": ["::/0"], "outboundTag": "vps-ops-reject"}
    ]
    for device in registry.active:
        sockopt: dict[str, int | bool | str] = {"mark": device.mark, "domainStrategy": "ForceIPv4"}
        profile = fleet.tcp_egress.get(device.id)
        if profile is not None:
            if profile.window_clamp is not None:
                sockopt["tcpWindowClamp"] = profile.window_clamp
            if profile.max_segment is not None:
                sockopt["tcpMaxSeg"] = profile.max_segment
            if profile.reshape:
                sockopt["tcpFastOpen"] = False
                sockopt["tcpMptcp"] = False
        inbounds.append(
            {
                "tag": device.tag,
                "listen": "127.0.0.1",
                "port": device.socks_port,
                "protocol": "socks",
                "settings": {
                    "auth": "password",
                    "udp": True,
                    "ip": "127.0.0.1",
                    "accounts": [
                        {"user": device.id, "pass": device.socks_password.get_secret_value()}
                    ],
                },
            }
        )
        outbounds.append(
            {
                "tag": device.tag,
                "protocol": "freedom",
                "streamSettings": {"sockopt": sockopt},
            }
        )
        rules.append({"type": "field", "inboundTag": [device.tag], "outboundTag": device.tag})
    return {"inbounds": inbounds, "outbounds": outbounds, "routing": {"rules": rules}}


def official_hy2(fleet: Fleet, registry: Registry, root: str) -> dict[str, object]:
    devices = [device for device in registry.active if "hy2" in device.entries]
    rules = [{"outbound": device.tag, "match": f'auth.id == "{device.id}"'} for device in devices]
    return {
        "listen": f"{fleet.address}:{fleet.ports.hy2[0]}",
        "tls": {"cert": f"{root}/tls/fullchain.pem", "key": f"{root}/tls/key.pem"},
        "auth": {"type": "http", "http": {"url": f"http://127.0.0.1:{fleet.hy2_local_auth}/auth"}},
        "acl": {"rules": [*rules, {"outbound": "reject"}]},
        "outbounds": [
            {
                "name": device.tag,
                "type": "socks5",
                "socks5": {
                    "addr": f"127.0.0.1:{device.socks_port}",
                    "username": device.id,
                    "password": device.socks_password.get_secret_value(),
                },
            }
            for device in devices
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
    root_path = PurePosixPath(root)
    if not root_path.is_absolute() or ".." in root_path.parts or any(c in root for c in '"\n\r'):
        raise ValueError("install path must be an absolute, normalized POSIX path")
    root = posixpath.normpath(root)
    if set(fleet.tcp_egress) - {device.id for device in registry.devices}:
        raise ValueError("TCP exit policy references an unknown device")
    if any(dev.socks_port in fleet.service_ports for dev in registry.devices):
        raise ValueError("device SOCKS port overlaps an entry")
    directory = snapshot or rules.bundled()
    catalog = rules.local_catalog(directory)
    result = catalog.read(directory)
    certificate = material.certificate.read_bytes()
    private_key = material.private_key.read_bytes()
    result.update(
        {
            "tls/fullchain.pem": certificate,
            "tls/key.pem": private_key,
            "mihomo.yaml": dump_yaml(
                mihomo_server(fleet, registry, certificate.decode(), private_key.decode())
            ),
            "xray.json": (json.dumps(xray_template(registry, fleet), indent=2) + "\n").encode(),
            "Caddyfile": caddy_config(fleet, registry, root).encode(),
            "server.nft": server_firewall(fleet, registry).encode(),
        }
    )
    shapes = {
        str(device.mark): profile.model_dump(
            mode="json", include={"options", "drop_timestamp", "syn_window"}
        )
        for device in registry.active
        if (profile := fleet.tcp_egress.get(device.id)) is not None and profile.reshape
    }
    if shapes:
        result["syn-egress.json"] = json.dumps(shapes, sort_keys=True).encode()
    packet_mode = fleet.openvpn
    if packet_mode is not None:
        result.update(openvpn.server(fleet, registry, root))
    if fleet.hy2_variant == "official":
        result["hysteria.yaml"] = dump_yaml(official_hy2(fleet, registry, root))
        result["hy2-auth.json"] = json.dumps(
            {
                device.hy2_password.get_secret_value(): device.id
                for device in registry.active
                if "hy2" in device.entries
            }
        ).encode()
    for device in registry.active:
        base = f"public/s/{device.subscription.get_secret_value()}"
        result[f"{base}/mihomo.yaml"] = dump_yaml(mihomo_profile(fleet, device, catalog.mihomo))
        result[f"{base}/shadowrocket"] = shadowrocket_subscription(fleet, device)
        result[f"{base}/shadowrocket.conf"] = shadowrocket.profile(
            fleet, device, catalog.shadowrocket
        )
    result["manifest.json"] = (
        json.dumps(
            {
                "node": fleet.name,
                "address": str(fleet.address),
                "domain": fleet.domain,
                "ipv6": fleet.ipv6,
                "backend": fleet.hy2_variant,
                **(
                    {"packet_vpn": {"interface": openvpn.TUN, "dco": packet_mode.dco}}
                    if packet_mode is not None
                    else {}
                ),
                "install_root": root,
                "hy2_auth_port": fleet.hy2_local_auth,
                "revoked_marks": sorted(
                    device.mark for device in registry.devices if device.revoked
                ),
                "listeners": [
                    *[["udp", str(fleet.address), port] for port in fleet.ports.hy2],
                    *([["udp", str(fleet.address), packet_mode.port]] if packet_mode else []),
                    *[
                        ["tcp", str(fleet.address), port]
                        for port in (*fleet.ports.raw, *fleet.ports.xhttp, fleet.ports.subscription)
                    ],
                    ["tcp", "127.0.0.1", fleet.ports.xhttp_internal],
                    *[["tcp", "127.0.0.1", device.socks_port] for device in registry.active],
                    *(
                        [["tcp", "127.0.0.1", fleet.hy2_local_auth]]
                        if fleet.hy2_variant == "official"
                        else []
                    ),
                ],
                "files": {
                    name: hashlib.sha256(value).hexdigest()
                    for name, value in sorted(result.items())
                },
            },
            indent=2,
        )
        + "\n"
    ).encode()
    return result


def write_bundle(directory: Path, payload: dict[str, bytes]):
    directory.mkdir(mode=0o700, exist_ok=False)
    for name, value in payload.items():
        path = directory / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(value)
        path.chmod(0o600)
