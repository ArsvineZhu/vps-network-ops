#!/usr/bin/env python3
"""Check the audited sing-box 1.14.4 configuration surfaces, without starting listeners.

All credentials and the certificate are disposable and remain in TemporaryDirectory.
Usage: python3 check-core-configs.py /absolute/path/to/sing-box
"""

from __future__ import annotations

import base64
import copy
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SING_BOX = Path(sys.argv[1]).resolve()
AUTH = "p_fixture__v_native"
OUT = "out_commercial_c1"
DNS = "dns_c1_cf"
results: list[dict[str, object]] = []


def check(directory: Path, name: str, config: dict, expected_ok: bool = True) -> None:
    path = directory / f"{name}.json"
    path.write_text(json.dumps(config, indent=2) + "\n")
    os.chmod(path, 0o600)
    checked = subprocess.run(
        [str(SING_BOX), "check", "-c", str(path)], capture_output=True, text=True
    )
    ok = checked.returncode == 0
    results.append(
        {
            "case": name,
            "returncode": checked.returncode,
            "expected_ok": expected_ok,
            "passed": ok == expected_ok,
            "diagnostic": checked.stderr.strip() if not ok else "",
        }
    )


with tempfile.TemporaryDirectory(prefix="vps-core-audit-") as td:
    root = Path(td)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=fixture.invalid",
            "-keyout",
            str(root / "key.pem"),
            "-out",
            str(root / "cert.pem"),
        ],
        check=True,
        capture_output=True,
    )
    tls = {
        "enabled": True,
        "server_name": "fixture.invalid",
        "certificate_path": str(root / "cert.pem"),
        "key_path": str(root / "key.pem"),
    }
    base = {
        "log": {"level": "error"},
        "inbounds": [
            {
                "type": "vless",
                "tag": "in_reality",
                "listen": "127.0.0.1",
                "listen_port": 18443,
                "users": [
                    {
                        "name": AUTH,
                        "uuid": "e2e0a236-5042-4cf1-98ab-e9c5ef9f062b",
                        "flow": "xtls-rprx-vision",
                    }
                ],
                "tls": {
                    "enabled": True,
                    "server_name": "fixture.invalid",
                    "reality": {
                        "enabled": True,
                        "handshake": {"server": "127.0.0.1", "server_port": 19443},
                        "private_key": base64.urlsafe_b64encode(os.urandom(32))
                        .decode()
                        .rstrip("="),
                        "short_id": ["1a2b3c4d5e6f7788"],
                        "max_time_difference": "1m",
                    },
                },
            },
            {
                "type": "hysteria2",
                "tag": "in_hy2",
                "listen": "127.0.0.1",
                "listen_port": 18443,
                "users": [{"name": AUTH, "password": "fixture-hy2-password-never-deploy"}],
                "tls": copy.deepcopy(tls),
                "ignore_client_bandwidth": True,
            },
            {
                "type": "anytls",
                "tag": "in_anytls",
                "listen": "127.0.0.1",
                "listen_port": 19443,
                "users": [{"name": AUTH, "password": "fixture-anytls-password-never-deploy"}],
                "tls": copy.deepcopy(tls),
            },
        ],
        "outbounds": [
            {
                "type": "socks",
                "tag": OUT,
                "server": "192.0.2.10",
                "server_port": 12324,
                "version": "5",
                "network": "tcp",
            }
        ],
        "dns": {
            "servers": [
                {
                    "type": "https",
                    "tag": DNS,
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
                    "detour": OUT,
                }
            ],
            "rules": [
                {"action": "route-options", "remove_client_subnet": True},
                {
                    "auth_user": [AUTH],
                    "query_type": ["AAAA"],
                    "action": "predefined",
                    "rcode": "NOERROR",
                },
                {"auth_user": [AUTH], "action": "route", "server": DNS},
                {"action": "reject", "method": "default", "no_drop": True},
            ],
        },
        "route": {
            "rules": [
                {"auth_user": [AUTH], "invert": True, "action": "reject", "no_drop": True},
                {"auth_user": [AUTH], "port": [53], "action": "hijack-dns"},
                {"auth_user": [AUTH], "network": "udp", "action": "reject", "no_drop": True},
                {"auth_user": [AUTH], "ip_version": 6, "action": "reject", "no_drop": True},
                {"auth_user": [AUTH], "action": "resolve", "server": DNS, "strategy": "ipv4_only"},
                {"ip_is_private": True, "action": "reject", "no_drop": True},
                {
                    "ip_cidr": ["192.0.2.10/32", "203.0.113.10/32"],
                    "action": "reject",
                    "no_drop": True,
                },
                {"auth_user": [AUTH], "network": "tcp", "action": "route", "outbound": OUT},
                {"action": "reject", "no_drop": True},
            ]
        },
    }
    check(root, "public-three-protocols-commercial-tcp", base)

    https_proxy = copy.deepcopy(base)
    https_proxy["outbounds"] = [
        {
            "type": "http",
            "tag": OUT,
            "server": "192.0.2.10",
            "server_port": 443,
            "tls": {"enabled": True, "server_name": "proxy.fixture.invalid"},
        }
    ]
    check(root, "https-connect-with-tls", https_proxy)

    invalid_socks_tls = copy.deepcopy(base)
    invalid_socks_tls["outbounds"][0]["tls"] = {"enabled": True}
    check(root, "reject-unsupported-socks-tls", invalid_socks_tls, expected_ok=False)

    wg = copy.deepcopy(base)
    wg["outbounds"] = [
        {
            "type": "direct",
            "tag": OUT,
            "inet4_bind_address": "10.88.1.2",
            "inet6_bind_address": "fd88:1::2",
        }
    ]
    check(root, "wg-source-bind-both-families", wg)

    transit = copy.deepcopy(base)
    transit["inbounds"] = [
        {
            "type": "tproxy",
            "tag": "in_tproxy4",
            "listen": "0.0.0.0",
            "listen_port": 15080,
            "network": ["tcp", "udp"],
            "udp_mapping": "address_and_port_dependent",
            "udp_filtering": "address_and_port_dependent",
            "udp_timeout": "2m",
            "udp_nat_max": 4096,
        }
    ]
    transit["outbounds"][0]["network"] = ["tcp", "udp"]
    source_match = {"inbound": ["in_tproxy4"], "source_ip_cidr": ["10.70.0.2/32"]}
    transit["dns"]["rules"] = [
        {"action": "route-options", "remove_client_subnet": True},
        {**source_match, "query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR"},
        {**source_match, "action": "route", "server": DNS},
        {"action": "reject", "no_drop": True},
    ]
    transit["route"]["rules"] = [
        {**source_match, "port": [53], "action": "hijack-dns"},
        {"ip_is_private": True, "action": "reject", "no_drop": True},
        {"ip_cidr": ["192.0.2.10/32", "203.0.113.10/32"], "action": "reject", "no_drop": True},
        {**source_match, "network": "udp", "action": "route", "outbound": OUT, "udp_connect": True},
        {**source_match, "network": "tcp", "action": "route", "outbound": OUT},
        {"action": "reject", "no_drop": True},
    ]
    check(root, "private-tproxy-five-tuple-udp", transit)

    transit_dual = copy.deepcopy(transit)
    inbound6 = copy.deepcopy(transit_dual["inbounds"][0])
    inbound6.update({"tag": "in_tproxy6", "listen": "::", "listen_port": 15081})
    transit_dual["inbounds"].append(inbound6)
    source6 = {"inbound": ["in_tproxy6"], "source_ip_cidr": ["fd70::2/128"]}
    transit_dual["route"]["rules"].insert(0, {**source6, "port": [53], "action": "hijack-dns"})
    transit_dual["route"]["rules"].insert(
        -1, {**source6, "network": "udp", "action": "route", "outbound": OUT, "udp_connect": True}
    )
    transit_dual["route"]["rules"].insert(
        -1, {**source6, "network": "tcp", "action": "route", "outbound": OUT}
    )
    transit_dual["dns"]["rules"].insert(-1, {**source6, "action": "route", "server": DNS})
    check(root, "private-tproxy-dual-family-separate-ports", transit_dual)

print(json.dumps(results, ensure_ascii=False, indent=2))
sys.exit(0 if all(item["passed"] for item in results) else 1)
