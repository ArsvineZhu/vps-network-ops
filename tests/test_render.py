import base64
import json
from datetime import UTC, datetime
from urllib.parse import unquote, urlsplit

import yaml

from vps_ops.compile import compile_node, endpoint_digest
from vps_ops.identity import add_device, revoke_device, set_subscription_exits
from vps_ops.models import (
    AddDeviceRequest,
    CapabilityResult,
    CommercialEgress,
    Endpoint,
    ExitIdentity,
    ProxyAuthentication,
)
from vps_ops.node.release import sanitize_payload
from vps_ops.render import render_bundle, render_subscription_set


def test_bundle_contains_only_the_node_runtime_credentials(snapshot, facts):
    compiled = compile_node(snapshot, "edge", facts)
    bundle = render_bundle(compiled)
    payload = {file.relative_path: file.content for file in bundle.files}
    public = json.loads(payload["singbox/public.json"])
    principal = compiled.devices[0]
    auth = principal.variants[0].auth_name
    assert {user["name"] for inbound in public["inbounds"] for user in inbound["users"]} == {auth}
    assert public["route"]["rules"][0] == {
        "action": "reject",
        "auth_user": [auth],
        "invert": True,
        "no_drop": True,
    }
    assert public["route"]["rules"][-1] == {"action": "reject", "no_drop": True}
    assert compiled.upstream_secrets == {}
    assert principal.subscription is not None
    token = principal.subscription.token.get_secret_value().encode()
    assert {name for name, content in payload.items() if token in content} == {"caddy/sub.json"}
    assert all(token.decode() not in str(file.target) for file in bundle.files)


def test_native_direct_only_captures_dns_and_blocks_raw_53(snapshot, facts):
    bundle = render_bundle(compile_node(snapshot, "edge", facts))
    files = {file.relative_path: file.content for file in bundle.files}
    rules = json.loads(files["singbox/transit.json"])["route"]["rules"]
    assert rules[0]["source_ip_cidr"] == ["10.88.0.2/32"]
    assert rules[0]["action"] == "hijack-dns"
    assert not any(rule["action"] == "route" for rule in rules)
    assert b'iifname "wg-clients" ip saddr 10.88.0.2/32' in files["network/tproxy.nft"]
    assert b"th dport 53 drop" in files["network/guard.nft"]


def test_network_release_limits_ingress_to_its_owned_scope(snapshot, facts):
    bundle = render_bundle(compile_node(snapshot, "edge", facts))
    files = {file.relative_path: file.content for file in bundle.files}
    guard = files["network/guard.nft"]
    assert b"hook input priority 10; policy accept" in guard
    assert b'iifname { "wg-clients", "tailscale0" } drop' in guard
    assert "network/sysctl.conf" not in files
    assert not any("cloudflared" in filename or "vps-web" in filename for filename in files)


def test_subscription_uri_authentication_and_shared_mihomo_rules(snapshot, facts):
    compiled = compile_node(snapshot, "edge", facts)
    device = compiled.devices[0]
    content = {
        item.format: item.content
        for item in render_subscription_set(compiled, device.id)
        if item.client_hint == "neutral" and item.profile == "native"
    }
    profile = yaml.safe_load(content["mihomo"])
    assert profile["tun"] == {"enable": False}
    assert {proxy["type"] for proxy in profile["proxies"]} == {"vless", "hysteria2", "anytls"}
    assert len(profile["proxy-groups"]) == 26
    assert profile["rule-providers"]["openai-custom"]["type"] == "inline"
    files = {file.relative_path for file in render_bundle(compiled).files}
    for rule in profile["rule-providers"].values():
        if rule["type"] == "http":
            filename = rule["url"].rsplit("/", 1)[-1]
            assert rule["url"].startswith("https://sub.example.net:8443/rules/")
            assert "subscriptions/_rules/" + filename in files
    vless, hy2, anytls = (
        urlsplit(line.decode()) for line in base64.b64decode(content["shadowrocket"]).splitlines()
    )
    assert vless.scheme == "vless"
    assert unquote(hy2.username or "") == device.variants[0].hy2_password.get_secret_value()
    assert unquote(anytls.username or "") == device.variants[0].anytls_password.get_secret_value()


def test_independent_group_exits_and_revoked_alternate_credentials(snapshot, facts):
    node = snapshot.fleet.nodes["edge"]
    direct = next(iter(snapshot.secrets.devices.values()))
    policy = node.policies[direct.policy_id]
    relay = CommercialEgress(
        protocol="socks5",
        endpoint=Endpoint(host="203.0.113.12", port=1080),
        authentication=ProxyAuthentication(kind="source-ip"),
        identity=ExitIdentity(mode="fixed", expected_ipv4="203.0.113.12"),
        label="Example ISP",
    )
    capability = CapabilityResult(
        endpoint_digest=endpoint_digest(relay),
        tested_at=datetime.now(UTC),
        probe_version="test",
        tcp="verified",
        udp="unverified",
        ipv6="unverified",
        tls="unverified",
        observed_exit=(relay.endpoint.host,),
        endpoint_addresses=(relay.endpoint.host,),
        reason="verified",
    )
    node = node.model_copy(
        update={
            "egresses": node.egresses | {"relay": relay},
            "policies": node.policies
            | {
                "relay": policy.model_copy(
                    update={"egress": "relay", "ipv6": False, "udp": False},
                )
            },
            "client_rule_groups": {
                key: group.model_copy(update={"tun_enabled": True})
                for key, group in node.client_rule_groups.items()
            },
        }
    )
    snapshot = snapshot.model_copy(
        update={
            "fleet": snapshot.fleet.model_copy(update={"nodes": {"edge": node}}),
            "capabilities": (capability,),
        }
    )
    added = add_device(
        snapshot,
        AddDeviceRequest(
            node_id="edge",
            principal_id=direct.principal_id,
            name="Relay client",
            policy_id="relay",
        ),
    )
    snapshot = snapshot.model_copy(update={"secrets": added.catalog})
    alternate = next(d for d in snapshot.secrets.devices.values() if d.name == "Relay client")
    linked = set_subscription_exits(snapshot, direct.id, (alternate.id,))
    snapshot = snapshot.model_copy(update={"secrets": linked.catalog})
    compiled = compile_node(snapshot, "edge", facts)
    rendered = render_subscription_set(compiled, direct.id)
    config = yaml.safe_load(
        next(
            item.content
            for item in rendered
            if (item.format, item.profile, item.client_hint) == ("mihomo", "auto", "neutral")
        )
    )
    groups = {group["name"]: group for group in config["proxy-groups"]}
    assert groups["VPS"]["proxies"] == ["Default · VLESS", "Default · HY2", "Default · AnyTLS"]
    assert groups["Chain · Example ISP"]["disable-udp"]
    for group in ("GitHub", "YouTube", "Google", "Telegram", "Anthropic", "Linux", "China"):
        assert {"VPS", "Chain · Example ISP"} <= set(groups[group]["proxies"])
    assert "RULE-SET,github,GitHub" in config["rules"]
    assert "RULE-SET,youtube,YouTube" in config["rules"]
    relay_config = yaml.safe_load(
        next(
            item.content
            for item in render_subscription_set(compiled, alternate.id)
            if (item.format, item.profile, item.client_hint) == ("mihomo", "auto", "neutral")
        )
    )
    assert relay_config["ipv6"] and relay_config["tun"]["strict-route"]
    assert not relay_config["dns"]["ipv6"]
    assert relay_config["rules"][0] == "IP-CIDR6,::/0,REJECT,no-resolve"
    assert relay_config["rules"][-1] == "MATCH,REJECT"
    bundle = render_bundle(compiled)
    revoked = revoke_device(snapshot, alternate.id)
    _, index, files = sanitize_payload(
        bundle.manifest.model_dump(mode="json"),
        bundle.device_index.model_dump(mode="json"),
        {file.relative_path: file.content for file in bundle.files},
        {
            "security_epoch": 1,
            "events": [event.model_dump(mode="json") for event in revoked.revocations],
        },
    )
    assert index["entries"][str(direct.id)]["auth_names"] == [direct.variants[0].auth_name]
    assert not index["entries"][str(direct.id)]["caddy_routes"]
    assert not any(path.startswith(f"subscriptions/{direct.id}/") for path in files)
