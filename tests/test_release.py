"""Release invariants that a protocol handshake alone cannot catch."""

import json

import pytest
import yaml

from vps_ops.appearance import APPEARANCES, IOS, LINUX, WINDOWS
from vps_ops.bundle import compile_bundle, write_bundle
from vps_ops.clients import mihomo_profile
from vps_ops.fleet import Fleet, Material, Registry, allocate_ports, new_device
from vps_ops.manifest import load_bundle
from vps_ops.panel import merge_template
from vps_ops.rules import bundled, local_catalog
from vps_ops.shadowrocket import profile as shadowrocket_profile


def test_release_switch_and_device_revocation(tmp_path):
    spec = Fleet.model_validate(
        {
            "name": "lab",
            "address": "192.0.2.7",
            "domain": "sub.lab.test",
            "ssh_port": 23899,
            "ports": {
                "hy2": [61379, 61380],
                "raw": [61702],
                "xhttp": [61951],
                "subscription": 62247,
                "xhttp_internal": 62337,
            },
            "reality": {
                "target": "192.0.2.12:443",
                "sni": "reality.lab.test",
                "public_key": "a" * 43,
                "short_id": "aa",
            },
        }
    )
    active = new_device("active", "windows", spec.service_ports, 25000)
    used = spec.service_ports | {e.socks_port for e in active.egress.values()}
    revoked = new_device("revoked", "ios", used, 25001).model_copy(update={"revoked": True})
    registry = Registry.model_validate(
        {"reality_private_key": "b" * 43, "devices": (active, revoked)}
    )
    cert, key = tmp_path / "leaf.pem", tmp_path / "leaf.key"
    cert.write_text("test certificate")
    key.write_text("test key")
    material = Material(certificate=cert, private_key=key)
    output = compile_bundle(spec, registry, material, "/etc/vps-ops/current")
    bundle = tmp_path / "release"
    write_bundle(bundle, output)
    expected_revoked = sorted(
        {revoked.mark, *(revoked.egress_mark(a) for a in APPEARANCES.values())}
    )
    assert load_bundle(bundle)[1]["revoked_marks"] == expected_revoked
    assert revoked.subscription.get_secret_value() not in str(output.keys())
    server_rules = yaml.safe_load(output["mihomo.yaml"])["rules"]
    for appearance in (WINDOWS, LINUX, IOS):
        assert f"IN-USER,{active.user(appearance)},{active.egress_tag(appearance)}" in server_rules
    assert "IN-USER,revoked" not in output["mihomo.yaml"].decode()

    official = spec.model_copy(update={"hy2_variant": "official", "hy2_local_auth": 62850})
    replacement = compile_bundle(official, registry, material, "/etc/vps-ops/current")
    profile = f"public/s/{active.subscription.get_secret_value()}/mihomo.yaml"
    assert replacement[profile] == output[profile]
    client = yaml.safe_load(output[profile])
    assert {group["name"] for group in client["proxy-groups"]} >= {
        "OpenAI",
        "Claude",
        "Gemini",
        "Google",
    }
    for rule in (
        "DOMAIN-SUFFIX,claude.com,Claude",
        "DOMAIN-SUFFIX,claudeusercontent.com,Claude",
        "DOMAIN-SUFFIX,claudemcpcontent.com,Claude",
        "DOMAIN-SUFFIX,chatgpt.livekit.cloud,OpenAI",
        "DOMAIN-SUFFIX,generativelanguage.googleapis.com,Gemini",
        "DOMAIN,openai-api.arkoselabs.com,OpenAI",
        "DOMAIN,challenges.cloudflare.com,Verification",
        "DOMAIN,setup.workos.com,Verification",
        "DOMAIN,ssl.gstatic.com,Verification",
        "DOMAIN,anthropic.auth0.com,Claude",
        "DOMAIN,geminiweb-pa.clients6.google.com,Gemini",
        "DOMAIN,content-us-central1-aiplatform.googleapis.com,Gemini",
        "DOMAIN,youtubei.googleapis.com,Video",
        "DOMAIN-SUFFIX,stripe.com,Payments",
        "DOMAIN-SUFFIX,china-qzxy.cn,Education",
        "DOMAIN-SUFFIX,work.weixin.qq.com,Education",
        "DOMAIN-SUFFIX,abchina.com.cn,Domestic-Life",
        "DOMAIN-SUFFIX,skland.com,Domestic-Games",
        "DOMAIN-SUFFIX,uuyc.163.com,Remote",
        "DOMAIN-SUFFIX,pximg.net,Pixiv",
        "DOMAIN-SUFFIX,comic18j-fufi.com,JMComic",
        "DOMAIN-SUFFIX,cdngwc.cc,JMComic",
        "DOMAIN,rup4a04-c02.tos-cn-hongkong.bytepluses.com,JMComic",
    ):
        assert client["rules"].index(rule) < client["rules"].index(
            "AND,((NETWORK,UDP),(DST-PORT,443)),Realtime-UDP"
        )
        native = f"public/s/{active.subscription.get_secret_value()}/shadowrocket.conf"
        assert rule in output[native].decode().splitlines()
    assert client["rules"].index("RULE-SET,youtube,Video") < client["rules"].index(
        "RULE-SET,google,Google"
    )
    native_rules = output[native].decode().splitlines()
    assert next(i for i, r in enumerate(native_rules) if "sr-YouTube.list,Video" in r) < next(
        i for i, r in enumerate(native_rules) if "sr-Google.list,Google" in r
    )
    assert "RULE-SET,cn-wechat,Domestic-Apps" in client["rules"]
    assert any("sr-WeChat.list,Domestic-Apps" in r for r in native_rules)
    assert any("sr-XiaoHongShu.list,Domestic-Apps" in r for r in native_rules)
    assert "RULE-SET,cn-meituan,Domestic-Apps" in client["rules"]
    assert "RULE-SET,q-primevideo,Video" in client["rules"]
    assert "RULE-SET,dlc-amap,Travel" in client["rules"]
    assert "RULE-SET,v-cn,Domestic-AI" in client["rules"]
    assert client["rules"].index("RULE-SET,v-cn,Domestic-AI") < client["rules"].index(
        "RULE-SET,ai-other,AI"
    )
    assert any("sr-dlc-feishu.list,Domestic-Office" in r for r in native_rules)
    assert any("sr-v-perplexity.list,AI" in r for r in native_rules)
    assert any("sr-q-onedrive.list,Storage" in r for r in native_rules)
    assert output["public/rules/dlc-amap.text"] == output["public/rules/sr-dlc-amap.list"]
    assert b"DOMAIN-SUFFIX,amap.com\n" in output["public/rules/dlc-amap.text"]
    assert b"adashx.ut.amap.com" not in output["public/rules/dlc-amap.text"]

    custom = Fleet.model_validate(
        spec.model_dump()
        | {
            "isp_exit": {
                "server": "198.51.100.8",
                "port": 19081,
                "username": "fake",
                "password": "fake",
            },
            "campus_domains": ["portal.example.edu"],
            "campus_use_system_dns": True,
            "domain_overrides": {"JMComic": {"exact": ["cdn.example.net"]}},
        }
    )
    sources = local_catalog(bundled())
    optional = mihomo_profile(custom, active, sources.mihomo)
    by_name = {
        group["name"]: members
        for group in optional["proxy-groups"]
        if isinstance(members := group["proxies"], list)
    }
    assert by_name["Account-Exit"] == ["Proxy", "UK-ISP", "REJECT"]
    assert by_name["OpenAI"][:2] == ["Account-Exit", "UK-ISP"]
    assert by_name["JMComic"][:2] == ["DIRECT", "Proxy"]
    assert by_name["Education"][:2] == ["Proxy", "DIRECT"]
    assert by_name["Domestic-Life"][:2] == ["Proxy", "DIRECT"]
    for group in (
        "Campus",
        "Proxy",
        "VPS · Windows",
        "VPS · Linux",
        "VPS · iOS",
        "DNS",
        "Updates",
        "Realtime-UDP",
        "Video",
    ):
        assert "UK-ISP" not in by_name[group]
    assert by_name["Proxy"][:3] == ["VPS · Windows", "VPS · Linux", "VPS · iOS"]
    (isp,) = (n for n in optional["proxies"] if n["type"] == "socks5")
    assert isp["dialer-proxy"] == "Proxy" and isp["udp"] is False
    assert optional["dns"]["nameserver-policy"] == {"+.portal.example.edu": "system"}
    assert optional["sniffer"]["parse-pure-ip"] is True
    assert optional["sniffer"]["override-destination"] is False
    risk = optional["rules"].index("DOMAIN,challenges.cloudflare.com,Verification")
    assert optional["rules"][risk + 1] == "DOMAIN,challenges.cloudflare.com,REJECT"
    youtube = optional["rules"].index("RULE-SET,youtube,Video")
    assert optional["rules"][youtube + 1] != "RULE-SET,youtube,REJECT"
    assert "DOMAIN-SUFFIX,portal.example.edu,Campus" in optional["rules"]
    assert optional["rules"].index("DOMAIN,cdn.example.net,JMComic") < optional["rules"].index(
        "DOMAIN,challenges.cloudflare.com,Verification"
    )
    native_extra = shadowrocket_profile(custom, active, sources.shadowrocket).decode()
    assert "Account-Exit = select,Proxy,UK-ISP,REJECT" in native_extra
    assert "Verification = select,Account-Exit,UK-ISP," in native_extra
    assert by_name["Campus"][0] == "DIRECT"
    assert "Campus = select,DIRECT,Proxy,REJECT" in native_extra
    assert "JMComic = select,DIRECT,Proxy," in native_extra
    assert "DOMAIN,cdn.example.net,JMComic" in native_extra
    assert "*.portal.example.edu = server:system" in native_extra
    assert "198.51.100.8" not in native_extra
    assert "IP-CIDR,::/0,REJECT,no-resolve" in native_extra
    assert json.loads(replacement["hy2-auth.json"]) == {
        egress.hy2_password.get_secret_value(): active.user(appearance)
        for appearance, egress in active.appearances()
    }

    (bundle / "server.nft").write_bytes(b"invalid")
    with pytest.raises(ValueError, match="digest"):
        load_bundle(bundle)


def test_panel_scope_preserves_api_and_guards_only_owned_listeners():
    rule = {"type": "field", "inboundTag": ["api"], "outboundTag": "api"}
    saved = {
        "api": {"tag": "api"},
        "inbounds": [{"tag": "api"}],
        "outbounds": [],
        "routing": {"rules": [rule]},
    }
    managed = {
        "inbounds": [{"tag": "vps-ops-device-a"}],
        "outbounds": [],
        "routing": {"rules": [{"type": "field", "ip": ["::/0"], "outboundTag": "vps-ops-reject"}]},
    }
    merged = merge_template(saved, managed)
    routing = merged["routing"]
    assert isinstance(routing, dict)
    assert routing["rules"][0] == rule
    assert routing["rules"][1]["inboundTag"] == ["vps-ops-device-a"]
    assert "inboundTag" not in managed["routing"]["rules"][0]
    assert merge_template(merged, managed) == merged


def test_port_allocation_avoids_used_and_ephemeral_ports():
    used = set(range(61000, 65532))
    allocated = allocate_ports(used, 3)
    assert sorted(allocated) == [65532, 65533, 65534]
    with pytest.raises(ValueError):
        allocate_ports(used | {65532}, 3)
