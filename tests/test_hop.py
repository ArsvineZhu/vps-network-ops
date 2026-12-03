"""Relay hop builds expose selectable TCP appearances per device."""

import json

import yaml

from vps_ops import hop
from vps_ops.appearance import IOS, LINUX, WINDOWS


def test_hop_build_offers_selectable_tcp_appearances(tmp_path) -> None:
    spec_data = {
        "name": "slc",
        "label": "Alice",
        "address": "198.51.100.10",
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
        "transit_gateways": ["US 01"],
    }
    (tmp_path / "hop.yaml").write_text(yaml.safe_dump(spec_data), encoding="utf-8")
    spec, state = hop.load(tmp_path)
    release, clients = hop.build(spec, state)

    relay = json.loads(release["relay.json"])
    marks = {o["tag"]: o["routing_mark"] for o in relay["outbounds"] if o["type"] == "direct"}
    assert marks == {
        "direct-linux": LINUX.mark,
        "direct-windows": WINDOWS.mark,
        "direct-ios": IOS.mark,
    }
    nft = release["vps-hop.nft"].decode()
    assert f"{WINDOWS.mark:#x}" in nft
    assert f"{IOS.mark:#x}" in nft
    assert f"{LINUX.mark:#x}" not in nft

    for device_id, expected_first in (
        ("pc", "Alice-Direct · Windows"),
        ("phone", "Alice-Direct · iOS"),
        ("tablet", "Alice-Direct · Linux"),
    ):
        token = state.devices[device_id].subscription
        profile = yaml.safe_load(release[f"public/s/{token}/mihomo.yaml"])
        groups = {g["name"]: g["proxies"] for g in profile["proxy-groups"]}
        assert groups["Alice-Direct"][0] == expected_first
        assert set(groups["Alice-Direct"]) == {
            "Alice-Direct · Windows",
            "Alice-Direct · iOS",
            "Alice-Direct · Linux",
        }
        sr = release[f"public/s/{token}/shadowrocket.conf"].decode()
        assert f"Alice-Direct = select,{expected_first}," in sr

    assert "pc-clash-verge-transit.js" in clients
    assert "subscriptions.json" in clients
