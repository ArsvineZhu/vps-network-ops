"""Relay hop builds expose selectable TCP appearances, multi-protocol entries, and local transit."""

import base64
import json

import yaml

from vps_ops import hop
from vps_ops.appearance import IOS, LINUX, WINDOWS


def test_hop_build_offers_anytls_hy2_vless_and_selectable_appearances(tmp_path) -> None:
    spec_data = {
        "name": "slc",
        "label": "Alice",
        "address": "198.51.100.10",
        "anytls_port": 62417,
        "hy2_port": 63829,
        "subscription_port": 61672,
        "reality": {"sni": "www.cloudflare.com", "address": "104.16.124.96"},
        "upstream": {
            "server": "isp.example.net",
            "username": "user",
            "password": "secret",
            "exits": [
                {"name": "US-1", "port": 10001, "udp": True},
                {"name": "US-2", "port": 10002, "udp": False},
            ],
        },
        "devices": [
            {"id": "pc", "platform": "windows"},
            {"id": "phone", "platform": "ios"},
            {"id": "tablet", "platform": "android"},
        ],
    }
    (tmp_path / "hop.yaml").write_text(yaml.safe_dump(spec_data), encoding="utf-8")
    spec, state = hop.load(tmp_path)
    release, clients = hop.build(spec, state)

    relay = json.loads(release["relay.json"])
    assert {ib["type"] for ib in relay["inbounds"]} == {"vless", "anytls", "hysteria2"}
    assert relay["dns"]["cache_capacity"] == 4096
    marks = {o["tag"]: o["routing_mark"] for o in relay["outbounds"] if o["type"] == "direct"}
    assert marks == {
        "direct-linux": LINUX.mark,
        "direct-windows": WINDOWS.mark,
        "direct-ios": IOS.mark,
    }
    nft = release["vps-hop.nft"].decode()
    assert "62417" in nft and "udp dport 63829 accept" in nft
    assert f"{WINDOWS.mark:#x}" in nft and f"{IOS.mark:#x}" in nft
    assert f"{LINUX.mark:#x}" not in nft
    assert "@ping path /ping" in release["Caddyfile"].decode()

    for device_id, expected_first, min_idle in (
        ("pc", "Alice-Direct · Windows", 2),
        ("phone", "Alice-Direct · iOS", 0),
        ("tablet", "Alice-Direct · Linux", 0),
    ):
        token = state.devices[device_id].subscription
        profile = yaml.safe_load(release[f"public/s/{token}/mihomo.yaml"])
        groups = {g["name"]: g["proxies"] for g in profile["proxy-groups"]}
        assert groups["Alice-Transit"] == ["DIRECT"]
        assert groups["Alice-Direct"][0] == expected_first
        assert f"{expected_first} · HY2" in groups["Alice-Direct"]
        assert f"{expected_first} · VLESS" in groups["Alice-Direct"]
        first_node = next(p for p in profile["proxies"] if p["name"] == expected_first)
        assert first_node["type"] == "anytls"
        assert first_node["dialer-proxy"] == "Alice-Transit"
        assert first_node["min-idle-session"] == min_idle
        hy2_node = next(p for p in profile["proxies"] if p["name"] == f"{expected_first} · HY2")
        assert "dialer-proxy" not in hy2_node

        links = base64.b64decode(release[f"public/s/{token}/shadowrocket"]).decode().splitlines()
        assert any(link.startswith("anytls://") for link in links)
        assert any(link.startswith("hysteria2://") for link in links)
        assert any(link.startswith("vless://") for link in links)
        sr = release[f"public/s/{token}/shadowrocket.conf"].decode()
        assert f"Alice-Direct = select,{expected_first}," in sr

    override = clients["slc-airport-override.js"].decode()
    assert "https://198.51.100.10:61672/ping" in override
    assert 'proxies: ["DIRECT"]' in override
    assert '"expected-status": "204"' in override
    assert "Alice-Transit-Auto" in override
    assert "subscriptions.json" in clients
