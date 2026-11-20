import base64
import http.server
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
from conftest import load_snapshot

from vps_ops.compile import compile_node
from vps_ops.identity import public_key
from vps_ops.models import CommercialEgress, NodeFacts
from vps_ops.render import render_bundle
from vps_ops.render.network import render_wireguard_client

HERE = Path(__file__).resolve().parents[2]
SING_BOX = Path(
    os.environ.get("VPS_TEST_SING_BOX", HERE / "build/platform-tools/sing-box/sing-box")
)
FACTS = HERE / "tests/fixtures/platform/node-facts.json"
TRANSIT = "10.88.0.1"
CLIENT = "10.88.0.2"
ORIGIN = "9.9.9.9"
RESOLVER = "1.1.1.1"
PROVIDER = "8.8.4.4"
OTHER_ORIGIN = "9.9.9.10"


def serve_provider():
    import selectors
    import socketserver
    import threading

    class TCP(socketserver.BaseRequestHandler):
        def handle(self):
            conn = self.request
            stream = conn.makefile("rb")
            methods = stream.read(2)
            if not methods:
                return
            assert methods[0] == 5 and 0 in stream.read(methods[1])
            conn.sendall(b"\x05\x00")
            head = stream.read(4)
            assert head[0] == 5 and head[2] == 0 and head[3] == 1, head.hex()
            address = socket.inet_ntoa(stream.read(4))
            port = int.from_bytes(stream.read(2), "big")
            if head[1] == 3:
                conn.sendall(
                    b"\x05\x00\x00\x01" + socket.inet_aton(PROVIDER) + struct.pack("!H", 14500)
                )
                print("associate", flush=True)
                stream.read()
                return
            assert head[1] == 1 and address in (ORIGIN, RESOLVER), (address, port)
            print("connect", address, port, flush=True)
            with socket.socket() as server, selectors.DefaultSelector() as multiplex:
                server.bind((PROVIDER, 0))
                server.connect((address, port))
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(PROVIDER) + b"\x00\x00")
                multiplex.register(conn, selectors.EVENT_READ, (conn, server))
                multiplex.register(server, selectors.EVENT_READ, (server, conn))
                while True:
                    for event, _ in multiplex.select(5):
                        sender, receiver = event.data
                        payload = sender.recv(16384)
                        if not payload:
                            return
                        receiver.sendall(payload)

    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            payload, listener = self.request
            assert payload[:4] == b"\x00\x00\x00\x01"
            address = socket.inet_ntoa(payload[4:8])
            assert address in (ORIGIN, OTHER_ORIGIN)
            print("datagram", address, self.client_address[1], flush=True)
            listener.sendto(
                payload[:10] + address.encode() + b":" + payload[10:], self.client_address
            )

    tcp = socketserver.ThreadingTCPServer((PROVIDER, 12324), TCP)
    udp = socketserver.ThreadingUDPServer((PROVIDER, 14500), UDP)
    for server in (tcp, udp):
        threading.Thread(target=server.serve_forever, daemon=True).start()


def client_datagrams():
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.bind((CLIENT, 0))
        sock.settimeout(4)
        for target in (ORIGIN, OTHER_ORIGIN):
            sock.sendto(b"request", (target, 10555))
        responses = {sock.recvfrom(2048) for _ in range(2)}
    expected = {
        (target.encode() + b":request", (target, 10555)) for target in (ORIGIN, OTHER_ORIGIN)
    }
    assert responses == expected, responses


@pytest.mark.parametrize("scenario", ("direct", "relay", "commercial"))
def test_native_wireguard_preserves_route_and_dns_policy(scenario):
    if os.environ.get("VPS_TEST_NETNS") != "1" or os.name != "posix" or os.geteuid() != 0:
        pytest.skip("Set VPS_TEST_NETNS=1 and run as root in a disposable Linux test environment")
    if not SING_BOX.is_file():
        pytest.skip("Supply the locked sing-box binary using VPS_TEST_SING_BOX")
    subprocess.run(
        [
            "unshare",
            "--mount",
            "--net",
            "--propagation",
            "private",
            sys.executable,
            __file__,
            *([] if scenario == "direct" else [scenario]),
        ],
        env=os.environ | {"PYTHONPATH": os.pathsep.join((str(HERE / "src"), str(HERE / "tests")))},
        check=True,
        timeout=90,
    )


def command(*arguments, **kw):
    return subprocess.run(arguments, check=True, capture_output=True, **kw)


def ip(*args):
    command("ip", *args)


def serve_wan(directory):
    class DNS(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            data = self.rfile.read(int(self.headers["Content-Length"]))
            question_end = 12
            while data[question_end]:
                question_end += data[question_end] + 1
            question_end += 5
            reply = data[:2] + bytes.fromhex("81800001000100000000") + data[12:question_end]
            reply += bytes.fromhex("c00c000100010000003c0004") + socket.inet_aton(ORIGIN)
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

    class App(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(("source=" + self.client_address[0]).encode())

    import threading

    serve_provider()
    app = http.server.ThreadingHTTPServer((ORIGIN, 18080), App)
    threading.Thread(target=app.serve_forever, daemon=True).start()
    resolver = http.server.ThreadingHTTPServer((RESOLVER, 443), DNS)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / "cert.pem", directory / "key.pem")
    resolver.socket = context.wrap_socket(resolver.socket, server_side=True)
    resolver.serve_forever()


def client_query(host, tcp):
    query = bytes.fromhex("cccc01000001000000000000076578616d706c6504746573740000010001")
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.connect((host, 53))
        if tcp:
            sock.sendall(struct.pack("!H", len(query)) + query)
            response = sock.makefile("rb")
            size = int.from_bytes(response.read(2), byteorder="big")
            data = response.read(size)
        else:
            sock.send(query)
            data = sock.recv(2048)
    assert data[:2] == query[:2] and data[-4:] == socket.inet_aton(ORIGIN), data.hex()
    print("TCP" if tcp else "UDP", host, "resolved through the scoped DoH transport", flush=True)


def main(commercial=False, relay=False):
    from pydantic import SecretStr

    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
    Path("/run/netns").mkdir()
    ip("netns", "add", "origin")
    ip("netns", "add", "client")
    ip("link", "set", "lo", "up")
    ip("link", "add", "ens3", "type", "veth", "peer", "name", "wan0", "netns", "origin")
    ip("address", "add", "9.8.7.1/30", "dev", "ens3")
    ip("link", "set", "ens3", "up")
    ip("-n", "origin", "address", "add", "9.8.7.2/30", "dev", "wan0")
    ip("-n", "origin", "link", "set", "wan0", "up")
    ip("-n", "origin", "link", "set", "lo", "up")
    for address in (ORIGIN, RESOLVER, PROVIDER, OTHER_ORIGIN):
        ip("-n", "origin", "addr", "add", address + "/32", "dev", "lo")
    ip("route", "add", "default", "via", "9.8.7.2")
    ip(
        "-n",
        "origin",
        "link",
        "add",
        "access0",
        "type",
        "veth",
        "peer",
        "name",
        "cli0",
        "netns",
        "client",
    )
    ip("-n", "origin", "address", "add", "9.7.6.1/30", "dev", "access0")
    ip("-n", "origin", "link", "set", "access0", "up")
    ip("-n", "client", "address", "add", "9.7.6.2/30", "dev", "cli0")
    ip("-n", "client", "link", "set", "cli0", "up")
    ip("-n", "client", "link", "set", "lo", "up")
    ip("-n", "client", "route", "add", "default", "via", "9.7.6.1")
    command("sysctl", "-qw", "net.ipv4.ip_forward=1")
    command("ip", "netns", "exec", "origin", "sysctl", "-qw", "net.ipv4.ip_forward=1")
    if relay:
        ip("netns", "add", "relay")
        ip(
            "-n",
            "origin",
            "link",
            "add",
            "relay0",
            "type",
            "veth",
            "peer",
            "name",
            "ens3",
            "netns",
            "relay",
        )
        ip("-n", "origin", "addr", "add", "9.10.11.1/30", "dev", "relay0")
        ip("-n", "origin", "link", "set", "relay0", "up")
        ip("-n", "relay", "addr", "add", "9.10.11.2/30", "dev", "ens3")
        ip("-n", "relay", "link", "set", "ens3", "up")
        ip("-n", "relay", "link", "set", "lo", "up")
        ip("-n", "relay", "route", "add", "default", "via", "9.10.11.1")
        command("ip", "netns", "exec", "relay", "sysctl", "-qw", "net.ipv4.ip_forward=1")

    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        directory.chmod(0o755)
        facts = NodeFacts.model_validate_json(FACTS.read_bytes()).model_copy(
            update={
                "public_ipv4": "9.8.7.1",
                "local_route_cidrs": ("9.8.7.0/30",),
            }
        )
        snapshot = load_snapshot(
            directory,
            "commercial-relay" if commercial else "wg-relay" if relay else "direct-egress",
        )
        node = snapshot.fleet.nodes["edge"]
        resolver = node.dns.resolvers["default"].model_copy(
            update={
                "url": "https://resolver.example.net/dns-query",
                "bootstrap_ipv4": (RESOLVER,),
            }
        )
        node = node.model_copy(
            update={"dns": node.dns.model_copy(update={"resolvers": {"default": resolver}})}
        )
        snapshot = snapshot.model_copy(
            update={
                "fleet": snapshot.fleet.model_copy(
                    update={"nodes": snapshot.fleet.nodes | {"edge": node}}
                )
            }
        )
        if commercial:
            from datetime import UTC, datetime

            from vps_ops.compile import endpoint_digest
            from vps_ops.models import CapabilityResult, Endpoint

            stable = node.egresses["stable"]
            assert isinstance(stable, CommercialEgress)
            stable = stable.model_copy(
                update={
                    "endpoint": Endpoint(host=PROVIDER, port=12324),
                    "udp": True,
                    "identity": stable.identity.model_copy(update={"expected_ipv4": PROVIDER}),
                    "udp_relay_cidrs": (PROVIDER + "/32",),
                    "udp_relay_ports": (14500,),
                }
            )
            daily = node.policies["daily"].model_copy(update={"udp": True})
            node = node.model_copy(
                update={"egresses": {"stable": stable}, "policies": {"daily": daily}}
            )
            snapshot = snapshot.model_copy(
                update={
                    "fleet": snapshot.fleet.model_copy(update={"nodes": {"edge": node}}),
                    "capabilities": (
                        CapabilityResult(
                            endpoint_digest=endpoint_digest(stable),
                            tested_at=datetime.now(UTC),
                            probe_version="test",
                            tcp="verified",
                            udp="verified",
                            ipv6="unverified",
                            tls="unverified",
                            observed_exit=(PROVIDER,),
                            udp_relays=(Endpoint(host=PROVIDER, port=14500),),
                            reason="Controlled fixture with fixed UDP relay",
                        ),
                    ),
                }
            )
        if relay:
            exit = snapshot.fleet.nodes["exit"]
            exit_node = exit.model_copy(
                update={"public": exit.public.model_copy(update={"ipv4": "9.10.11.2"})}
            )
            snapshot = snapshot.model_copy(
                update={
                    "fleet": snapshot.fleet.model_copy(
                        update={"nodes": snapshot.fleet.nodes | {"exit": exit_node}}
                    )
                }
            )
            exit_facts = facts.model_copy(
                update={"public_ipv4": "9.10.11.2", "local_route_cidrs": ("9.10.11.0/30",)}
            )
            exit_bundle = render_bundle(compile_node(snapshot, "exit", exit_facts))
            exit_files = {
                f.relative_path: f.content.decode().replace(
                    'meta skuid "vps-transit"', "meta skuid 65534"
                )
                for f in exit_bundle.files
                if f.relative_path.startswith(("network/", "wireguard/"))
            }
            exit_payload = directory / "relay.files.json"
            exit_payload.write_text(json.dumps(exit_files))
            command(
                "ip", "netns", "exec", "relay", sys.executable, __file__, "apply", str(exit_payload)
            )
        device = next(
            device for device in snapshot.secrets.devices.values() if device.node_id == "edge"
        )
        assert device.wireguard is not None
        private_key = SecretStr(base64.b64encode(os.urandom(32)).decode())
        device = device.model_copy(
            update={
                "wireguard": device.wireguard.model_copy(
                    update={
                        "public_key": public_key(private_key),
                        "private_key": private_key,
                    }
                )
            }
        )
        snapshot = snapshot.model_copy(
            update={
                "secrets": snapshot.secrets.model_copy(
                    update={"devices": snapshot.secrets.devices | {device.id: device}}
                )
            }
        )
        compiled = compile_node(snapshot, "edge", facts)
        artifacts = {item.relative_path: item.content for item in render_bundle(compiled).files}
        exported = render_wireguard_client(compiled, device.id)
        assert b"DNS = 10.88.0.1" in exported and b"AllowedIPs = 0.0.0.0/0" in exported
        assert b"PrivateKey = " + private_key.get_secret_value().encode() in exported
        server = json.loads(artifacts["wireguard/clients-model.json"])
        assert server["Peer"] == [
            {"AllowedIPs": [CLIENT + "/32"], "PublicKey": public_key(private_key)}
        ]
        (directory / "server-key").write_text(server["Interface"]["PrivateKey"])
        (directory / "client-key").write_text(private_key.get_secret_value())
        command(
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
            "/CN=resolver.example.net",
            "-addext",
            "subjectAltName=DNS:resolver.example.net",
            "-out",
            str(directory / "cert.pem"),
            "-keyout",
            str(directory / "key.pem"),
        )
        wan_log = (directory / "wan.log").open("wb")
        wan = subprocess.Popen(
            ("ip", "netns", "exec", "origin", sys.executable, __file__, "wan", str(directory)),
            stdout=wan_log,
            stderr=wan_log,
        )
        transit = None
        try:
            ip("link", "add", "wg-clients", "type", "wireguard")
            ip("address", "add", TRANSIT + "/24", "dev", "wg-clients")
            command(
                "wg",
                "set",
                "wg-clients",
                "listen-port",
                "51820",
                "private-key",
                str(directory / "server-key"),
                "peer",
                public_key(private_key),
                "allowed-ips",
                CLIENT + "/32",
            )
            ip("link", "set", "wg-clients", "up")
            ip("-n", "client", "link", "add", "wg0", "type", "wireguard")
            ip("-n", "client", "address", "add", CLIENT + "/32", "dev", "wg0")
            command(
                "ip",
                "netns",
                "exec",
                "client",
                "wg",
                "set",
                "wg0",
                "private-key",
                str(directory / "client-key"),
                "peer",
                compiled.node_secrets.wireguard_public_key,
                "endpoint",
                "9.8.7.1:51820",
                "allowed-ips",
                "0.0.0.0/0",
            )
            ip("-n", "client", "link", "set", "wg0", "up")
            for address in (ORIGIN, OTHER_ORIGIN, TRANSIT, "4.2.2.2"):
                ip("-n", "client", "route", "add", address + "/32", "dev", "wg0")
            ip("route", "add", "local", "default", "dev", "lo", "table", "10000")
            ip(
                "rule",
                "add",
                "priority",
                "1000",
                "fwmark",
                "0x01000000/0xff000000",
                "table",
                "10000",
            )
            for name in ("guard", "nat4", "tproxy"):
                text = artifacts[f"network/{name}.nft"]
                # Synthetic service UIDs in this isolated network namespace.
                text = text.replace(b'meta skuid "vps-transit"', b"meta skuid 65534")
                text = text.replace(b'meta skuid "vps-proxy"', b"meta skuid 31337")
                command("nft", "-f", "-", input=text)
            if relay:
                from vps_ops.node.kernel import apply_network

                subset = {
                    name: content.replace(b'meta skuid "vps-proxy"', b"meta skuid 31337").replace(
                        b'meta skuid "vps-transit"', b"meta skuid 65534"
                    )
                    for name, content in artifacts.items()
                    if name.startswith(("network/", "wireguard/"))
                }
                apply_network(subset, {})
            config = directory / "transit.json"
            data = json.loads(artifacts["singbox/transit.json"])
            data["log"] = {"level": "debug"}
            config.write_text(json.dumps(data))
            config.chmod(0o644)
            transit_log = (directory / "transit.log").open("wb")
            transit = subprocess.Popen(
                (
                    "setpriv",
                    "--reuid=65534",
                    "--regid=65534",
                    "--clear-groups",
                    "--inh-caps=+net_raw,+net_bind_service",
                    "--ambient-caps=+net_raw,+net_bind_service",
                    str(SING_BOX),
                    "run",
                    "-c",
                    str(config),
                ),
                env=os.environ | {"SSL_CERT_FILE": str(directory / "cert.pem")},
                stdout=transit_log,
                stderr=transit_log,
            )
            for attempt in range(40):
                try:
                    with socket.create_connection((ORIGIN, 18080), 0.2):
                        break
                except OSError as error:
                    if wan.poll() is not None or transit.poll() is not None or attempt == 39:
                        raise RuntimeError(
                            (directory / "wan.log").read_text()
                            + (directory / "transit.log").read_text()
                        ) from error
                    time.sleep(0.05)

            def client(*args):
                return subprocess.run(
                    ("ip", "netns", "exec", "client", *args),
                    capture_output=True,
                    text=True,
                    timeout=8,
                )

            result = client(
                "curl", "-fSs", "--max-time", "5", "--noproxy", "*", f"http://{ORIGIN}:18080/"
            )
            source = "source=" + (PROVIDER if commercial else "9.10.11.2" if relay else "9.8.7.1")
            assert result.returncode == 0 and result.stdout == source, (
                result.stderr
                + (directory / "wan.log").read_text()
                + (directory / "transit.log").read_text()
                + command("wg", "show").stdout.decode()
            )
            print(
                "Native kernel WireGuard TCP completed through "
                + ("SOCKS5 source" if commercial else "generated source NAT"),
                flush=True,
            )
            for host, mode in ((TRANSIT, "udp"), ("4.2.2.2", "tcp")):
                result = client(sys.executable, __file__, "query", host, mode)
                assert result.returncode == 0, (
                    result.stderr + (directory / "transit.log").read_text()
                )
                print(result.stdout.strip(), flush=True)
            if commercial:
                datagrams = client(sys.executable, __file__, "datagrams")
                assert datagrams.returncode == 0, (
                    datagrams.stderr + (directory / "transit.log").read_text()
                )
                logs = (directory / "wan.log").read_text().splitlines()
                assert any(line == f"connect {RESOLVER} 443" for line in logs)
                ports = {line.rsplit(" ", 1)[1] for line in logs if line.startswith("datagram ")}
                assert len(ports) == 2, logs
                print(
                    "Commercial TProxy preserved per-destination association, and DNS used the same SOCKS5 exit",
                    flush=True,
                )
            if relay:

                def direct_request():
                    return client(
                        "curl",
                        "-fSs",
                        "--max-time",
                        "2",
                        "--noproxy",
                        "*",
                        f"http://{ORIGIN}:18080/",
                    )

                ip("rule", "del", "pref", "2002")
                assert direct_request().returncode
                ip("rule", "add", "from", CLIENT + "/32", "pref", "2002", "table", "10101")
                ip("route", "del", "default", "table", "10101", "dev", "wg-eg1", "metric", "100")
                assert direct_request().returncode
                ip(
                    "route",
                    "add",
                    "default",
                    "table",
                    "10101",
                    "dev",
                    "wg-eg1",
                    "src",
                    "10.90.1.2",
                    "metric",
                    "100",
                )
                assert direct_request().stdout == source
                ip("addr", "del", "10.90.1.2/32", "dev", "wg-eg1")
                assert direct_request().returncode
                assert (
                    "unreachable default"
                    in command("ip", "route", "show", "table", "10101").stdout.decode()
                )
                print(
                    "Controlled WireGuard relay reached the WAN only from its remote exit and closed after lost rule, route, or address",
                    flush=True,
                )
            transit.terminate()
            transit.wait(timeout=4)
            failed = client(sys.executable, __file__, "query", "4.2.2.2", "udp")
            assert failed.returncode, failed.stdout
            ip("rule", "del", "priority", "1000")
            failed = client(sys.executable, __file__, "query", "4.2.2.2", "tcp")
            assert failed.returncode, failed.stdout
            print(
                "Native DNS failed closed when transit stopped and the TProxy rule was removed",
                flush=True,
            )
        finally:
            if transit and transit.poll() is None:
                transit.terminate()
                transit.wait(timeout=4)
            if wan.poll() is None:
                wan.terminate()
                wan.wait(timeout=4)
            wan_log.close()


if __name__ == "__main__":
    try:
        if len(sys.argv) == 1:
            main()
        elif sys.argv[1] == "relay":
            main(relay=True)
        elif sys.argv[1] == "apply":
            from vps_ops.node.kernel import apply_network

            apply_network(
                {
                    name: content.encode()
                    for name, content in json.loads(Path(sys.argv[2]).read_text()).items()
                },
                {},
            )
        elif sys.argv[1] == "commercial":
            main(commercial=True)
        elif sys.argv[1] == "datagrams":
            client_datagrams()
        elif sys.argv[1] == "wan":
            serve_wan(Path(sys.argv[2]))
        elif sys.argv[1] == "query":
            client_query(sys.argv[2], sys.argv[3] == "tcp")
    except subprocess.CalledProcessError as error:
        print(error.cmd, error.stderr, file=sys.stderr)
        raise
