"""Relay hop builds expose selectable TCP appearances, multi-protocol entries, and local transit."""

import base64
import json
import shutil
import subprocess

import pytest
import yaml

from vps_ops import appearance, hop, hop_config, subscriptions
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
    spec, state = hop_config.load(tmp_path)
    release, clients = hop.build(spec, state)

    relay = json.loads(release["relay.json"])
    assert {ib["type"] for ib in relay["inbounds"]} == {"vless", "anytls", "hysteria2"}
    vless = next(inbound for inbound in relay["inbounds"] if inbound["type"] == "vless")
    assert vless["tcp_fast_open"] is True
    assert all(user["flow"] == "xtls-rprx-vision" for user in vless["users"])
    anytls = next(inbound for inbound in relay["inbounds"] if inbound["type"] == "anytls")
    assert anytls["tcp_fast_open"] is True
    hy2 = next(inbound for inbound in relay["inbounds"] if inbound["type"] == "hysteria2")
    assert hy2["ignore_client_bandwidth"] and "down_mbps" not in hy2 and "up_mbps" not in hy2
    assert hy2["obfs"] == {"type": "salamander", "password": state.hy2_obfs}
    assert relay["dns"]["cache_capacity"] == 4096
    marks = {o["tag"]: o["routing_mark"] for o in relay["outbounds"] if o["type"] == "direct"}
    assert marks == {
        "direct-linux": LINUX.mark,
        "direct-windows": WINDOWS.mark,
        "direct-ios": IOS.mark,
    }
    for outbound in relay["outbounds"]:
        if outbound["type"] == "direct":
            assert outbound["domain_resolver"] == {"server": "host", "strategy": "prefer_ipv6"}
    assert relay["route"]["default_domain_resolver"] == {"server": "host", "strategy": "ipv4_only"}
    assert relay["route"]["rules"][0] == {"ip_version": 6, "action": "reject"}
    nft = release["vps-hop.nft"].decode()
    assert "chain output" in nft and "chain input" not in nft
    assert 'meta skuid { "vps-hop-relay", "vps-hop-sub" } ip daddr' in nft
    assert 'meta skuid { "vps-hop-relay", "vps-hop-sub" } ip6 daddr' in nft
    assert {profile["mark"] for profile in json.loads(release["syn.json"])["profiles"]} == {
        WINDOWS.mark,
        IOS.mark,
    }
    assert f"{WINDOWS.mark:#x}" in nft and f"{IOS.mark:#x}" in nft
    assert f"{LINUX.mark:#x}" not in nft
    caddy = release["Caddyfile"].decode()
    assert f"@ping path /r/{state.assets_token}/ping" in caddy
    assert f"@rules path /r/{state.assets_token}/rules/*" in caddy
    assert "header -Server" in caddy
    assert "respond 404" in caddy
    ingress = release["host-ingress.nft"].decode()
    assert "table inet vps_hop_input" in ingress
    assert "ct state invalid drop" in ingress
    assert "meter ssh_v4" in ingress and "meter ssh_v6" in ingress
    assert "tcp dport { 80, 61020, 61672, 62417 } accept" in ingress
    assert "udp dport 63829 accept" in ingress
    sshd = release["sshd-hardening.conf"].decode()
    assert "PermitRootLogin prohibit-password" in sshd
    assert "X11Forwarding no" in sshd
    sysctl = appearance.sysctl_config()
    assert "net.ipv4.tcp_rmem = 4096 262144 33554432" in sysctl
    assert "net.core.rmem_max = 16777216" in sysctl
    assert "net.ipv4.tcp_slow_start_after_idle = 0" in sysctl
    assert "net.ipv4.tcp_fastopen = 2" in sysctl
    assert "net.ipv4.conf.all.rp_filter = 2" in sysctl
    assert "kernel.kptr_restrict = 2" in sysctl

    for device_id, expected_first, min_idle in (
        ("pc", "Alice-Direct · Windows", 2),
        ("phone", "Alice-Direct · iOS", 0),
        ("tablet", "Alice-Direct · Linux", 0),
    ):
        token = state.devices[device_id].subscription
        profile = yaml.safe_load(release[f"public/s/{token}/mihomo.yaml"])
        assert profile["ipv6"] is False and profile["dns"]["ipv6"] is False
        assert profile["tcp-concurrent"] is True
        assert profile["unified-delay"] is True
        assert profile["global-client-fingerprint"] == "chrome"
        assert profile["rules"][0] == "IP-CIDR6,::/0,REJECT,no-resolve"
        assert "DOMAIN-SUFFIX,cleanip.io,Proxy" in profile["rules"]
        assert "DOMAIN,stun.l.google.com,Proxy" in profile["rules"]
        assert "IP-CIDR,153.61.224.0/22,Claude,no-resolve" in profile["rules"]
        assert "DOMAIN-SUFFIX,searchgpt.com,OpenAI" in profile["rules"]
        assert "DOMAIN-SUFFIX,qanything.ai,Domestic-AI" in profile["rules"]
        assert profile["dns"]["direct-nameserver"] == ["https://223.5.5.5/dns-query#DIRECT"]
        assert profile["dns"]["proxy-server-nameserver"] == ["https://223.5.5.5/dns-query#DIRECT"]
        assert profile["dns"]["direct-nameserver-follow-policy"] is True
        for network in ("10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16"):
            assert f"IP-CIDR,{network},LAN,no-resolve" in profile["rules"]
        for domain in (
            "localhost.ptlogin2.qq.com",
            "localhost.weixin.qq.com",
            "localhost.work.weixin.qq.com",
        ):
            assert profile["hosts"][domain] == "127.0.0.1"
            assert domain in profile["dns"]["fake-ip-filter"]
            assert f"DOMAIN,{domain},LAN" in profile["rules"]
        for domain in ("mobike.com", "work.weixin.qq.com", "wxwork.qq.com"):
            assert f"DOMAIN-SUFFIX,{domain},Domestic-Apps" in profile["rules"]
        assert "DOMAIN-SUFFIX,edge.mountaintoys.cn,Domestic-Video" in profile["rules"]
        assert (
            profile["rules"].index("RULE-SET,cn-tencent-video,Domestic-Video,no-resolve")
            < (profile["rules"].index("DOMAIN-SUFFIX,qq.com,Domestic-Apps"))
            < profile["rules"].index("RULE-SET,loyal-direct,Domestic")
            < profile["rules"].index("RULE-SET,loyal-proxy,Proxy")
            < profile["rules"].index("RULE-SET,geoip-cn,Domestic")
        )
        assert "RULE-SET,bm-iqiyi,Domestic-Video,no-resolve" in profile["rules"]
        assert "RULE-SET,cn-wechat,Domestic-Apps,no-resolve" in profile["rules"]
        assert "RULE-SET,geoip-cn,Domestic" in profile["rules"]
        assert profile["dns"]["nameserver-policy"]["+.edu.cn"] == "system"
        assert profile["rules"].index("DOMAIN,http-intake.logs.us5.datadoghq.com,Proxy") < (
            profile["rules"].index("RULE-SET,anthropic,Claude")
        )
        for domain in ("grokusercontent.com", "spacexsi.com"):
            assert f"DOMAIN-SUFFIX,{domain},X" in profile["rules"]
        groups = {g["name"]: g["proxies"] for g in profile["proxy-groups"]}
        assert groups["Alice-Transit"] == ["DIRECT"]
        assert groups["Alice-Direct"][0] == expected_first
        if device_id == "pc":
            assert groups["ISP"][0] == "US-1 · AUTO"
            assert groups["US-1 · AUTO"] == ["US-1 · HY2", "US-1", "US-1 · VLESS"]
            auto = next(g for g in profile["proxy-groups"] if g["name"] == "US-1 · AUTO")
            assert auto["type"] == "fallback" and auto["expected-status"] == "204"
        else:
            assert groups["ISP"][0] == "US-1"
        if device_id == "phone":
            probe_group = next(
                g for g in profile["proxy-groups"] if g["name"] == "Alice-Transit-Probe"
            )
            assert probe_group["proxies"] == ["DIRECT"]
            assert probe_group["include-all-providers"] is True
        for domain in ("hycdn.cn", "hypergryph.com", "mihoyo.com", "juequling.com"):
            assert profile["dns"]["nameserver-policy"][f"+.{domain}"] == (
                "https://223.5.5.5/dns-query#Domestic-Games"
            )
            assert f"DOMAIN-SUFFIX,{domain},Domestic-Games" in profile["rules"]
        assert f"{expected_first} · HY2" in groups["Alice-Direct"]
        assert f"{expected_first} · VLESS" in groups["Alice-Direct"]
        first_node = next(p for p in profile["proxies"] if p["name"] == expected_first)
        assert first_node["type"] == "anytls"
        assert first_node["dialer-proxy"] == "Alice-Transit"
        assert first_node["min-idle-session"] == min_idle
        assert first_node["idle-session-timeout"] == 60
        hy2_node = next(p for p in profile["proxies"] if p["name"] == f"{expected_first} · HY2")
        assert "dialer-proxy" not in hy2_node
        assert "up" not in hy2_node and "down" not in hy2_node
        assert hy2_node["obfs"] == "salamander"
        assert hy2_node["obfs-password"] == state.hy2_obfs
        vless_node = next(p for p in profile["proxies"] if p["name"] == f"{expected_first} · VLESS")
        assert "dialer-proxy" not in vless_node
        assert vless_node["flow"] == "xtls-rprx-vision"
        exit_vless_node = next(p for p in profile["proxies"] if p["name"] == "US-1 · VLESS")
        assert "dialer-proxy" not in exit_vless_node
        assert exit_vless_node["flow"] == "xtls-rprx-vision"

        links = base64.b64decode(release[f"public/s/{token}/shadowrocket"]).decode().splitlines()
        assert any(link.startswith("anytls://") for link in links)
        assert any(link.startswith("hysteria2://") and "obfs=salamander" in link for link in links)
        assert any(
            link.startswith("vless://") and "flow=xtls-rprx-vision" in link for link in links
        )
        sr = release[f"public/s/{token}/shadowrocket.conf"].decode()
        assert f"Alice-Direct = select,{expected_first}," in sr
        assert "DOMAIN-SUFFIX,grokusercontent.com,X" in sr
        assert "DOMAIN-SUFFIX,spacexsi.com,X" in sr
        assert "dns-direct-system = true" in sr
        assert "DOMAIN-SUFFIX,mobike.com,Domestic-Apps" in sr
        assert "IP-CIDR,100.64.0.0/10,LAN,no-resolve" in sr

    override = clients["slc-airport-override.js"].decode()
    assert f"https://198.51.100.10:61672/r/{state.assets_token}/ping" in override
    assert 'proxies: ["DIRECT"]' in override
    assert '"expected-status": "204"' in override
    assert "Alice-Transit-Auto" in override
    module = release["public/rules/slc-mobile-transit.plugin"].decode()
    script = release["public/rules/slc-mobile-transit.js"].decode()
    assert 'cron "0 * * * *"' in module
    assert "HTTPS Decryption" in module
    assert "[Panel]" in module
    assert (
        f"https://198.51.100.10:61672/r/{state.assets_token}/rules/slc-mobile-transit.js" in module
    )
    assert "?sha256=" in module
    assert "force-http-engine-hosts = alice-transit.invalid:80" in module
    assert "http-request ^http://alice-transit\\.invalid/measure$" in module
    assert 'const transit = "Alice-Transit"' in script
    assert (
        f'const probeUrl = "https://198.51.100.10:61672/r/{state.assets_token}/rules/loyal-direct.yaml"'
        in script
    )
    assert "slc-mobile-transit-module-url.txt" in clients
    assert (
        f"/r/{state.assets_token}/rules/slc-mobile-transit.plugin"
        in clients["slc-mobile-transit-module-url.txt"].decode()
    )
    assert "subscriptions.json" in clients

    # Remove a device from the active inventory while retaining its private state.
    revoked = spec.model_copy(update={"devices": spec.devices[:1]})
    revised, _ = hop.build(revoked, state)
    revoked_token = state.devices["phone"].subscription
    assert all(revoked_token not in path for path in revised)
    assert revoked_token.encode() not in revised["Caddyfile"]
    new_relay = json.loads(revised["relay.json"])
    assert all(
        user["name"].startswith("pc-")
        for inbound in new_relay["inbounds"]
        for user in inbound["users"]
    )


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed to execute the override")
def test_transit_probe_uses_the_same_alice_entry_as_user_traffic() -> None:
    spec = hop_config.Hop.model_validate(
        {
            "name": "alice",
            "label": "Alice",
            "address": "198.51.100.10",
            "anytls_port": 62417,
            "subscription_port": 61672,
            "reality": {"sni": "www.cloudflare.com", "address": "104.16.124.96"},
            "upstream": {
                "server": "isp.example.net",
                "username": "user",
                "password": "secret",
                "exits": [{"name": "US-1", "port": 10001, "udp": True}],
            },
            "devices": [{"id": "pc", "platform": "windows"}],
        }
    )
    script = (
        subscriptions.transit_override(
            spec,
            hop_config.State(private_key="k", public_key="p", short_id="s", assets_token="tok"),
        )
        .decode()
        .replace("https://替换为你的机场订阅链接", "https://example.com/sub")
    )
    config = {
        "proxies": [
            {
                "name": "Alice-Direct · Windows",
                "type": "anytls",
                "server": "198.51.100.10",
                "port": 62417,
                "password": "device-secret",
                "idle-session-timeout": 60,
                "min-idle-session": 2,
                "dialer-proxy": "Alice-Transit",
            }
        ],
        "proxy-groups": [
            {"name": "Alice-Direct", "type": "select", "proxies": ["Alice-Direct · Windows"]},
            {"name": "Alice-Transit", "type": "select", "proxies": ["DIRECT"]},
        ],
    }
    program = (
        'const fs = require("fs"), vm = require("vm");'
        'const x = JSON.parse(fs.readFileSync(0, "utf8")), c = {};'
        "vm.createContext(c); vm.runInContext(x.script, c);"
        "process.stdout.write(JSON.stringify(c.main(c.main(x.config))));"
    )
    result = subprocess.run(
        ["node", "-e", program],
        input=json.dumps({"script": script, "config": config}),
        text=True,
        capture_output=True,
        check=True,
    )
    updated = json.loads(result.stdout)
    endpoint = next(p for p in updated["proxies"] if p["name"] == "Alice-Transit-Probe-Endpoint")
    assert (endpoint["server"], endpoint["port"]) == ("198.51.100.10", 62417)
    assert endpoint["dialer-proxy"] == "Alice-Transit-Probe"
    assert endpoint["disable-reuse"] is True
    assert updated["listeners"][0]["proxy"] == endpoint["name"]
    assert updated["proxies"][0]["dialer-proxy"] == "Alice-Transit"
    assert updated["proxies"][0]["min-idle-session"] == 2
    assert updated["proxies"][0]["idle-session-timeout"] == 60
    assert len([p for p in updated["proxies"] if p["name"] == endpoint["name"]]) == 1
