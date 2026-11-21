import base64
import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest
import yaml

from vps_ops.compile import compile_node
from vps_ops.models import Fleet, SecretsCatalog
from vps_ops.render import render_bundle, render_subscription_set

FIXTURES = Path(__file__).parent / "fixtures/platform"


def test_dual_stack_subscription_keeps_ipv4_appearance_and_routes_native_ipv6(snapshot, facts):
    fleet = yaml.safe_load((FIXTURES / "three-profiles.yaml").read_bytes())
    node = fleet["nodes"]["edge"]
    node["public"]["ipv6"] = "2001:db8:1::10"
    for policy in node["policies"].values():
        policy["ipv6"] = True
        node["egresses"][policy["egress"]]["ipv6"] = True
        node["client_rule_groups"][policy["client_rule_group"]].update(
            tun_enabled=True, domestic_direct=False, preferred_protocol="hysteria2"
        )
    workspace = snapshot.model_copy(
        update={
            "fleet": Fleet.model_validate(fleet),
            "secrets": SecretsCatalog.model_validate(
                yaml.safe_load((FIXTURES / "secrets-three-profiles.yaml").read_bytes())
            ),
        },
    )
    compiled = compile_node(
        workspace,
        "edge",
        facts.model_copy(
            update={
                "public_ipv6": "2001:db8:1::10/64",
                "default_gateway_v6": "2001:db8:1::1",
                "wan_route_mtu_v6": 1500,
            }
        ),
    )
    device = compiled.devices[0]
    profile = yaml.safe_load(
        next(
            item.content
            for item in render_subscription_set(compiled, device.id)
            if (item.format, item.client_hint, item.profile) == ("mihomo", "Windows", "auto")
        )
    )
    assert profile["ipv6"] and profile["dns"]["ipv6"] and profile["tun"]["strict-route"]
    assert profile["dns"]["fake-ip-range6"] == "fdfe:dcba:9876::1/64"
    assert {proxy["server"] for proxy in profile["proxies"]} == {node["public"]["ipv4"]}
    assert profile["proxy-groups"][0]["default-selected"] == "Windows · HY2"
    assert profile["dns"]["nameserver"][0].endswith("#Nodes")
    github = profile["rules"].index("RULE-SET,github,GitHub")
    assert profile["rules"][github + 1] == "RULE-SET,github,REJECT"
    assert profile["rules"][-2:] == ["MATCH,Nodes", "MATCH,REJECT"]
    routes = json.loads(
        next(
            f.content
            for f in render_bundle(compiled).files
            if f.relative_path == "singbox/public.json"
        )
    )["route"]["rules"]
    windows = next(v.auth_name for v in device.variants if v.profile == "Windows")
    matching = [
        r for r in routes if windows in r.get("auth_user", ()) and r.get("network") == "tcp"
    ]
    assert matching[0]["outbound"] == "helper_Windows"
    assert matching[0]["ip_cidr"] == ["0.0.0.0/0"]
    assert matching[1]["ip_cidr"] == ["::/0"]
    assert matching[1]["outbound"].startswith("out_")


def test_static_caddy_route_preserves_format_and_profile_authorization(snapshot, facts, tmp_path):
    executable = os.environ.get("VPS_TEST_CADDY") or shutil.which("caddy")
    if (
        not executable
        or os.name != "posix"
        or not shutil.which("openssl")
        or not shutil.which("curl")
    ):
        pytest.skip("Set VPS_TEST_CADDY to the locked Caddy binary on Linux with openssl and curl")
    catalog = SecretsCatalog.model_validate(
        yaml.safe_load((FIXTURES / "secrets-three-profiles.yaml").read_bytes())
    )
    fleet = Fleet.model_validate(yaml.safe_load((FIXTURES / "three-profiles.yaml").read_bytes()))
    workspace = snapshot.model_copy(update={"fleet": fleet, "secrets": catalog})
    compiled = compile_node(workspace, "edge", facts)
    bundle = render_bundle(compiled)
    device = compiled.devices[0]
    assert device.subscription is not None
    token = device.subscription.token.get_secret_value()
    variants = {
        variant.profile: variant.vless_uuid.get_secret_value() for variant in device.variants
    }
    certificate, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=sub.example.net",
            "-addext",
            "subjectAltName=DNS:sub.example.net",
            "-out",
            str(certificate),
            "-keyout",
            str(key),
        ],
        check=True,
        capture_output=True,
    )
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    config = {}
    for file in bundle.files:
        if file.relative_path == "caddy/sub.json":
            config = json.loads(file.content)
        if file.relative_path.startswith("subscriptions/"):
            path = tmp_path / file.relative_path
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(file.content)

    config["admin"]["listen"] = f"unix/{tmp_path}/sub.sock"
    config["apps"]["tls"]["certificates"]["load_files"] = [
        {"certificate": str(certificate), "key": str(key)}
    ]
    server = config["apps"]["http"]["servers"]["sub"]
    server["listen"] = [f"127.0.0.1:{port}"]
    for route in server["routes"]:
        for handler in route["handle"][0].get("routes", [route]):
            for item in handler["handle"]:
                if item["handler"] == "file_server":
                    item["root"] = str(tmp_path / "subscriptions")
    config_file = tmp_path / "sub.json"
    config_file.write_text(json.dumps(config))
    prefix = f"https://sub.example.net:{port}"
    token_path = f"/s/{token}.yaml"

    def request(path, *, status=200, ua="Mihomo/1.19.34", extra=()):
        payload = subprocess.run(
            [
                "curl",
                "--max-time",
                "3",
                "--silent",
                "--show-error",
                "--noproxy",
                "*",
                "--user-agent",
                ua,
                "--cacert",
                str(certificate),
                "--resolve",
                f"sub.example.net:{port}:127.0.0.1",
                "--write-out",
                "\n%{http_code}",
                *extra,
                prefix + path,
            ],
            check=True,
            capture_output=True,
        ).stdout
        content, response_status = payload.rsplit(b"\n", 1)
        assert int(response_status) == status
        return content

    with (tmp_path / "caddy.log").open("wb") as log:
        process = subprocess.Popen(
            [executable, "run", "--config", str(config_file)],
            stdout=log,
            stderr=log,
            env=os.environ | {"HOME": str(tmp_path)},
        )
        try:
            for _ in range(60):
                if process.poll() is not None:
                    pytest.fail((tmp_path / "caddy.log").read_text())
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.05)
            neutral = yaml.safe_load(request(token_path))
            assert len(neutral["proxies"]) == 9
            assert len(neutral["proxy-groups"]) == 26
            assert {"Grok", "Netflix", "Development", "Linux", "China"} <= {
                g["name"] for g in neutral["proxy-groups"]
            }
            assert (
                request("/rules/github.mrs")
                == (tmp_path / "subscriptions/_rules/github.mrs").read_bytes()
            )
            request("/rules/private-token.yaml", status=404)
            assert neutral["proxy-groups"][0]["default-selected"] == "Default · VLESS"
            assert neutral["proxies"][0]["uuid"] == variants["native"]
            win = yaml.safe_load(request(token_path, ua="Windows Win64"))
            assert win["proxy-groups"][0]["default-selected"] == "Windows · VLESS"
            assert win["proxies"][0]["uuid"] == variants["Windows"]
            apple = base64.b64decode(request(token_path, ua="Shadowrocket Darwin"))
            assert variants["Apple"].encode() in apple and len(apple.splitlines()) == 3
            explicit = yaml.safe_load(
                request(token_path + "?profile=native&format=mihomo", ua="Shadowrocket Darwin")
            )
            assert explicit["proxies"][0]["uuid"] == variants["native"]
            assert len(explicit["proxies"]) == 3
            assert explicit["proxies"][0]["client-fingerprint"] == "ios"
            request(token_path + "?profile=auto&profile=native", status=400)
            request(token_path, status=405, extra=("-X", "POST"))
            request(token_path.replace(token, token.swapcase()), status=404)
            request("/outside/.." + token_path, status=404, extra=("--path-as-is",))
            request(f"/{device.id}/mihomo/neutral/native.txt", status=404)
            head = request(token_path, extra=("--head",))
            assert b"cache-control: no-store" in head.lower()
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
