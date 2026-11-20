import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path

import pytest
import yaml
from conftest import load_snapshot

from vps_ops.compile import compile_node
from vps_ops.models import NodeFacts
from vps_ops.render import render_bundle

project = Path(__file__).resolve().parents[2]
tools = project / "build/platform-tools"
core = os.environ.get("VPS_TEST_SING_BOX", str(tools / "sing-box/sing-box"))
caddy = os.environ.get("VPS_TEST_CADDY", str(tools / "caddy/caddy"))
facts = NodeFacts.model_validate_json(
    (project / "tests/fixtures/platform/node-facts.json").read_bytes()
)
test_ip = "9.9.9.9"


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"relay-path-ok")

    def log_message(self, format, *args):
        pass


def test_real_public_protocols_use_authenticated_paths():
    if os.environ.get("VPS_TEST_NETNS") != "1" or os.name != "posix" or os.geteuid() != 0:
        pytest.skip("Set VPS_TEST_NETNS=1 and run as root in a disposable Linux test environment")
    if not Path(core).is_file() or not Path(caddy).is_file():
        pytest.skip("Supply locked sing-box and Caddy using VPS_TEST_SING_BOX and VPS_TEST_CADDY")
    subprocess.run(
        ["unshare", "--net", sys.executable, __file__],
        env=os.environ
        | {"PYTHONPATH": os.pathsep.join((str(project / "src"), str(project / "tests")))},
        check=True,
        timeout=90,
    )


def run_protocols():
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "address", "add", facts.public_ipv4 + "/32", "dev", "lo"], check=True)
    subprocess.run(["ip", "address", "add", test_ip + "/32", "dev", "lo"], check=True)
    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        directory = Path(temp)
        origin = http.server.ThreadingHTTPServer((test_ip, 18080), Origin)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        stack.callback(origin.server_close)
        node = compile_node(load_snapshot(directory), "edge", facts)
        bundle = render_bundle(node)
        device = node.devices[0]
        credential = device.variants[0]
        cert = directory / "fullchain.pem"
        key = directory / "key.pem"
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
                "/CN=cover.example.net",
                "-addext",
                "subjectAltName=DNS:cover.example.net,DNS:sub.example.net",
                "-out",
                str(cert),
                "-keyout",
                str(key),
            ],
            check=True,
            capture_output=True,
        )

        def material(relative, replacements=()):
            data = next(file.content for file in bundle.files if file.relative_path == relative)
            for before, after in replacements:
                data = data.replace(before.encode(), after.encode())
            path = directory / relative
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(data)
            return path

        def run_service(arguments, tag):
            logfile = directory / (tag + ".log")
            with logfile.open("wb") as output:
                process = subprocess.Popen(
                    arguments,
                    stdout=output,
                    stderr=output,
                    env=os.environ | {"HOME": str(directory), "SSL_CERT_FILE": str(cert)},
                )

            def stop():
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()

            stack.callback(stop)
            return process, logfile

        def wait_port(process_info, port):
            process, logfile = process_info
            for _ in range(60):
                if process.poll() is not None:
                    raise ValueError(logfile.read_text())
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        return
                except OSError:
                    time.sleep(0.05)
            raise TimeoutError(logfile.read_text())

        def curl(url, extra=(), *, status=200):
            command = [
                "curl",
                "--noproxy",
                "",
                "-sS",
                "--max-time",
                "5",
                "--cacert",
                str(cert),
                "-w",
                "\n%{http_code}",
                *extra,
                url,
            ]
            result = subprocess.run(command, check=True, capture_output=True)
            content, observed = result.stdout.rsplit(b"\n", 1)
            assert int(observed) == status, (status, int(observed), content[:100])
            return content

        cover = material("cover/index.html")
        cover_config = material(
            "caddy/cover.json",
            (
                ("/etc/vps-ops/tls/cover", str(directory)),
                ("/srv/vps-cover", str(cover.parent)),
                ("unix//run/vps-cover/admin.sock", "unix/" + str(directory / "cover.sock")),
            ),
        )
        wait_port(run_service([caddy, "run", "--config", str(cover_config)], "cover"), 10443)
        body = curl(
            "https://cover.example.net:10443/",
            ("--resolve", "cover.example.net:10443:127.0.0.1", "--tlsv1.3", "--http2"),
        )
        assert b"Welcome" in body
        assert body == curl("http://127.0.0.1:10480/")
        print("Cover TLS 1.3/H2 and HTTP share the static body", flush=True)
        public_path = material("singbox/public.json", (("/etc/vps-ops/tls/cover", str(directory)),))
        public = run_service([core, "run", "-c", str(public_path)], "public")
        wait_port(public, 443)
        h3_configuration = directory / "h3-client.json"
        h3_configuration.write_text(
            json.dumps(
                {
                    "admin": {"disabled": True},
                    "apps": {
                        "http": {
                            "servers": {
                                "h3-check": {
                                    "listen": ["127.0.0.1:10481"],
                                    "automatic_https": {"disable": True},
                                    "routes": [
                                        {
                                            "handle": [
                                                {
                                                    "handler": "reverse_proxy",
                                                    "upstreams": [{"dial": "127.0.0.1:443"}],
                                                    "transport": {
                                                        "protocol": "http",
                                                        "versions": ["3"],
                                                        "tls": {"server_name": "cover.example.net"},
                                                    },
                                                }
                                            ]
                                        }
                                    ],
                                }
                            }
                        }
                    },
                }
            )
        )
        wait_port(
            run_service([caddy, "run", "--config", str(h3_configuration)], "h3-client"),
            10481,
        )
        assert body == curl("http://127.0.0.1:10481/")
        print("HY2 HTTP/3 masquerade returned the same cover body", flush=True)
        for mapping in (
            {
                "type": "vless",
                "server_port": 443,
                "uuid": credential.vless_uuid.get_secret_value(),
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": True,
                    "server_name": "cover.example.net",
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {
                        "enabled": True,
                        "public_key": node.node_secrets.reality_public_key,
                        "short_id": node.node_secrets.reality_short_id,
                    },
                },
            },
            {
                "type": "hysteria2",
                "server_port": 443,
                "password": credential.hy2_password.get_secret_value(),
                "tls": {
                    "enabled": True,
                    "server_name": "cover.example.net",
                    "certificate_path": str(cert),
                },
            },
            {
                "type": "anytls",
                "server_port": 9443,
                "password": credential.anytls_password.get_secret_value(),
                "tls": {
                    "enabled": True,
                    "server_name": "cover.example.net",
                    "certificate_path": str(cert),
                },
            },
        ):
            kind = mapping["type"]
            for good in (True, False):
                outbound = dict(mapping, tag="server", server="127.0.0.1")
                if not good:
                    if kind == "vless":
                        outbound["uuid"] = "00000000-0000-0000-0000-000000000001"
                    else:
                        outbound["password"] = "incorrect"
                with socket.socket() as ephemeral:
                    ephemeral.bind(("127.0.0.1", 0))
                    socks_port = ephemeral.getsockname()[1]
                config = directory / f"client-{kind}-{good}.json"
                config.write_text(
                    json.dumps(
                        {
                            "log": {"level": "error"},
                            "inbounds": [
                                {
                                    "type": "socks",
                                    "tag": "test",
                                    "listen": "127.0.0.1",
                                    "listen_port": socks_port,
                                }
                            ],
                            "outbounds": [outbound],
                            "route": {"final": "server"},
                        }
                    )
                )
                client = run_service([core, "run", "-c", str(config)], f"{kind}-{good}")
                wait_port(client, socks_port)
                result = subprocess.run(
                    [
                        "curl",
                        "--noproxy",
                        "",
                        "-fsS",
                        "--max-time",
                        "4",
                        "--socks5-hostname",
                        f"127.0.0.1:{socks_port}",
                        f"http://{test_ip}:18080/",
                    ],
                    capture_output=True,
                )
                if good:
                    assert result.returncode == 0 and result.stdout == b"relay-path-ok", (
                        kind,
                        result.stderr,
                        client[1].read_text(),
                    )
                    private = subprocess.run(
                        [
                            "curl",
                            "--noproxy",
                            "",
                            "-fsS",
                            "--max-time",
                            "4",
                            "--socks5-hostname",
                            f"127.0.0.1:{socks_port}",
                            "http://127.0.0.1:10480/",
                        ],
                        capture_output=True,
                    )
                    assert private.returncode, kind
                else:
                    assert result.returncode, kind
            print(
                kind,
                "authenticated round trip, wrong credential and private destination tests passed",
                flush=True,
            )
        mihomo = os.environ.get("VPS_TEST_MIHOMO")
        if mihomo:
            artifact = material(f"subscriptions/{device.id}/mihomo/neutral/native.txt")
            for protocol in ("VLESS", "HY2", "AnyTLS"):
                profile = yaml.safe_load(artifact.read_bytes())
                with socket.socket() as listener:
                    listener.bind(("127.0.0.1", 0))
                    port = listener.getsockname()[1]
                profile["mixed-port"] = port
                profile["log-level"] = "debug"
                profile["proxy-groups"][0]["proxies"] = [protocol]
                profile["profile"] = {"store-selected": False}
                path = directory / f"mihomo-{protocol}.yaml"
                path.write_text(yaml.safe_dump(profile))
                state = directory / f"state-{protocol}"
                state.mkdir()
                client = run_service(
                    [mihomo, "-d", str(state), "-f", str(path)], f"mihomo-{protocol}"
                )
                wait_port(client, port)
                try:
                    reply = curl(
                        f"http://{test_ip}:18080/",
                        (
                            "--socks5-hostname",
                            f"127.0.0.1:{port}",
                        ),
                    )
                except subprocess.CalledProcessError as error:
                    raise AssertionError(client[1].read_text() + str(error.stderr)) from error
                assert reply == b"relay-path-ok", protocol
                print("Mihomo subscription connected using", protocol, flush=True)


if __name__ == "__main__":
    run_protocols()
