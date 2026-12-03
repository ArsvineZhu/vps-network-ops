"""Exercise the emitted data-plane configuration in two isolated Linux namespaces."""

import argparse
import base64
import contextlib
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from probes import V4, V6

from vps_ops.bundle import compile_bundle, dump_yaml, write_bundle
from vps_ops.clients import mihomo_profile
from vps_ops.fleet import Fleet, Material, Registry, new_device

ENTRY = "10.231.59.1"
GATEWAY6 = "fd45:bb28:91c7::1"
PROBES = Path(__file__).with_name("probes.py")
PYTHON = sys.executable


def run(*argv, check=True, env=None):
    command = [str(arg) for arg in argv]
    result = subprocess.run(command, capture_output=True, text=True, timeout=24, env=env)
    if check and result.returncode:
        raise RuntimeError(f"{' '.join(command[:6])}: {result.stderr or result.stdout}")
    return result


def ns(namespace, *args, **kwargs):
    return run("ip", "netns", "exec", namespace, *args, **kwargs)


def start(stack, namespace, args, path, env=None):
    with path.open("wb") as logfile:
        proc = subprocess.Popen(
            ["ip", "netns", "exec", namespace, *map(str, args)],
            stdout=logfile,
            stderr=subprocess.STDOUT,
            env=env,
        )

    def stop():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(4)

    stack.callback(stop)
    return proc


def await_ready(namespace, port, process):
    for _ in range(50):
        if process.poll() is not None:
            raise RuntimeError("service stopped before it started listening")
        if ns(namespace, "ss", "-H", "-ltn", "sport", "=", f":{port}").stdout:
            return
        time.sleep(0.15)
    raise RuntimeError(f"port {port} did not start")


def make_assets(path, address=ENTRY, install_root=None, add_reality_target=True, official=False):
    cert = path / "leaf.pem"
    key = path / "leaf.key"
    run(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "2",
        "-subj",
        "/CN=sub.lab.test",
        "-addext",
        f"subjectAltName=DNS:sub.lab.test,DNS:reality.lab.test,IP:{V4}",
        "-out",
        cert,
        "-keyout",
        key,
    )
    private = X25519PrivateKey.generate()

    def as_key(value):
        return base64.urlsafe_b64encode(value).decode().rstrip("=")

    fleet = Fleet.model_validate(
        {
            "name": "isolation",
            "address": address,
            "domain": "sub.lab.test",
            "ssh_port": 23899,
            "hy2_variant": "official" if official else "mihomo",
            "hy2_local_auth": 62850 if official else None,
            "ports": {
                "hy2": [61379, 61380],
                "raw": [61702],
                "xhttp": [61951],
                "subscription": 62247,
                "xhttp_internal": 62337,
            },
            "reality": {
                "target": "127.0.0.1:62407",
                "sni": "reality.lab.test",
                "public_key": as_key(private.public_key().public_bytes_raw()),
                "short_id": "87c31c54f4a246be",
            },
        }
    )
    device = new_device("lab-device", "windows", fleet.service_ports, 24981)
    registry = Registry.model_validate(
        {
            "reality_private_key": as_key(private.private_bytes_raw()),
            "devices": [device],
        }
    )
    release = path / "release"
    write_bundle(
        release,
        compile_bundle(
            fleet,
            registry,
            Material(certificate=cert, private_key=key),
            install_root or str(release),
        ),
    )
    if not add_reality_target:
        return fleet, device, release, cert
    with (release / "Caddyfile").open("a") as config:
        config.write(
            f'\nhttps://reality.lab.test:62407 {{\n  tls "{cert}" "{key}"\n'
            '  respond "isolated TLS target" 200\n}\n'
        )
    return fleet, device, release, cert


def topology(stack, server, client):
    for name in (server, client):
        run("ip", "netns", "add", name)
        stack.callback(run, "ip", "netns", "del", name)
        run("ip", "-n", name, "link", "set", "lo", "up")
    run("ip", "link", "add", server, "type", "veth", "peer", "name", client)
    for name, ip4, ip6 in (
        (server, ENTRY, GATEWAY6),
        (client, "10.231.59.2", "fd45:bb28:91c7::2"),
    ):
        run("ip", "link", "set", name, "netns", name)
        run("ip", "-n", name, "link", "set", name, "name", "wire")
        run("ip", "-n", name, "addr", "add", f"{ip4}/24", "dev", "wire")
        run("ip", "-n", name, "-6", "addr", "add", f"{ip6}/64", "dev", "wire", "nodad")
        run("ip", "-n", name, "link", "set", "wire", "up")
    run("ip", "-n", server, "addr", "add", f"{V4}/32", "dev", "lo")
    run("ip", "-n", server, "-6", "addr", "add", f"{V6}/128", "dev", "lo", "nodad")
    run("ip", "-n", client, "route", "add", "default", "via", ENTRY)
    run("ip", "-n", client, "-6", "route", "add", "default", "via", GATEWAY6)


def application_probes(stack, server, client, caddy, folder, cert, key, env):
    applications = PROBES.with_name("applications.py")
    resolver = start(stack, server, [PYTHON, applications, "doh", folder], folder / "doh.log", env)
    await_ready(server, 61401, resolver)
    ns(client, PYTHON, applications, "dns", folder, env=env)
    print(
        "Physical-network DNS destination was intercepted and answered over proxied DoH", flush=True
    )
    config = folder / "http3.Caddyfile"
    config.write_text(
        "{\n  admin off\n  auto_https disable_redirects\n}\n"
        "https://sub.lab.test:62871 {\n"
        f'  bind {V4}\n  tls "{cert}" "{key}"\n'
        '  respond "isolated HTTP/3 response" 200\n}\n'
    )
    h3 = start(
        stack,
        server,
        [caddy, "run", "--adapter", "caddyfile", "--config", config],
        folder / "http3-server.log",
        env,
    )
    await_ready(server, 62871, h3)
    ns(client, PYTHON, applications, "http3", cert, env=env)
    print("HTTP/3 completed a verified request over TUN", flush=True)
    peer = start(
        stack, server, [PYTHON, applications, "receive", folder], folder / "webrtc.log", env
    )
    ns(client, PYTHON, applications, "send", folder, env=env)
    if peer.wait(timeout=10):
        raise RuntimeError("WebRTC receiver failed; inspect webrtc.log")
    print((folder / "webrtc.log").read_text().strip(), flush=True)


def run_scenario(args, folder):
    marker = secrets.token_hex(3)
    server, client = "vs" + marker, "vc" + marker
    fleet, device, release, cert = make_assets(folder, official=args.hysteria is not None)
    environment = os.environ | {
        "SSL_CERT_FILE": str(cert),
        "XDG_CONFIG_HOME": str(folder / "xdg"),
        "XDG_DATA_HOME": str(folder / "data"),
    }
    server_config = release / "mihomo.yaml"
    server_config.write_text(
        server_config.read_text().replace("log-level: warning", "log-level: debug")
    )
    problems = []
    with contextlib.ExitStack() as stack:
        topology(stack, server, client)
        echo = start(stack, server, [PYTHON, PROBES, "serve"], folder / "echo.log")
        await_ready(server, 51286, echo)
        ns(client, PYTHON, PROBES, "direct", "tcp", V4)
        ns(client, PYTHON, PROBES, "direct", "udp", V6)
        print("Physical IPv4/TCP and IPv6/UDP control paths are reachable", flush=True)
        if not args.transport_only:
            ns(server, "nft", "-c", "-f", release / "server.nft")
            ns(server, "nft", "-f", release / "server.nft")
        ns(server, args.xray, "run", "-test", "-config", release / "xray.json")
        if args.panel:
            panel_root = folder / "panel"
            shutil.copytree(args.panel, panel_root)
            panel_data = folder / "panel-data"
            panel_data.mkdir()
            panel_bin = panel_root / "x-ui"
            panel_port = 64924
            panel_env = environment | {
                "XUI_DB_FOLDER": str(panel_data),
                "XUI_BIN_FOLDER": str(panel_root / "bin"),
            }
            ns(
                server,
                panel_bin,
                "setting",
                "-listenIP",
                "127.0.0.1",
                "-port",
                panel_port,
                env=panel_env,
            )
            output = ns(server, panel_bin, "setting", "-getApiToken", env=panel_env).stdout
            token = output.strip().splitlines()[-1].split()[-1]
            token_file = folder / "panel-token"
            token_file.write_text(token)
            token_file.chmod(0o600)
            process = start(stack, server, [panel_bin], folder / "panel.log", panel_env)
            await_ready(server, panel_port, process)
            result = ns(
                server,
                PYTHON,
                PROBES.with_name("panel_bootstrap.py"),
                release / "xray.json",
                token_file,
                panel_port,
            )
            print(result.stdout.rstrip(), flush=True)
        else:
            process = start(
                stack,
                server,
                [args.xray, "run", "-config", release / "xray.json"],
                folder / "xray.log",
            )
        for egress in device.egress.values():
            await_ready(server, egress.socks_port, process)
        q = start(
            stack,
            server,
            [args.caddy, "run", "--config", release / "Caddyfile", "--adapter", "caddyfile"],
            folder / "caddy.log",
            environment,
        )
        await_ready(server, fleet.ports.xhttp[0], q)
        for port, path, status in (
            (
                fleet.ports.subscription,
                f"/s/{device.subscription.get_secret_value()}/mihomo.yaml",
                "200",
            ),
            (fleet.ports.subscription, "/s/unknown/mihomo.yaml", "404"),
            (fleet.ports.xhttp[0], "/", "404"),
        ):
            url = f"https://{fleet.domain}:{port}{path}"
            response = ns(
                client,
                "curl",
                "--silent",
                "--noproxy",
                "*",
                "--cacert",
                cert,
                "--resolve",
                f"{fleet.domain}:{port}:{ENTRY}",
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}",
                url,
            )
            assert response.stdout == status
        print(
            "Subscription TLS and the XHTTP fallback return the expected status codes", flush=True
        )
        server_data = folder / "server-core"
        server_data.mkdir()
        process = start(
            stack,
            server,
            [args.mihomo, "-d", server_data, "-f", release / "mihomo.yaml"],
            folder / "server.log",
        )
        await_ready(server, fleet.ports.raw[0], process)
        if args.hysteria:
            (folder / "current").symlink_to(release)
            auth = start(
                stack,
                server,
                [
                    PYTHON,
                    "-c",
                    "import sys; from pathlib import Path; from vps_ops.hy2_auth import serve; "
                    "serve(Path(sys.argv[1]))",
                    folder,
                ],
                folder / "hysteria-auth.log",
            )
            await_ready(server, fleet.hy2_local_auth, auth)
            hysteria = start(
                stack,
                server,
                [args.hysteria, "server", "-c", release / "hysteria.yaml"],
                folder / "hysteria.log",
            )
            for _ in range(50):
                if ns(server, "ss", "-H", "-lun", "sport", "=", f":{fleet.ports.hy2[0]}").stdout:
                    break
                if hysteria.poll() is not None:
                    raise RuntimeError("official Hysteria stopped; inspect hysteria.log")
                time.sleep(0.15)
            else:
                raise RuntimeError("official Hysteria UDP listener did not start")
            print("Official Hysteria serves the same HY2 credentials", flush=True)
        client_data = folder / "client-core"
        client_data.mkdir()
        config = client_data / "profile.yaml"
        port = 62837
        entries = ("HY2-1", "RAW-1", "XHTTP-1")
        if not args.transport_only:
            entries = ("HY2-2", *entries)
        for name in entries:
            rendered = mihomo_profile(fleet, device, {})
            profile = {key: value for key, value in rendered.items() if key not in {"tun", "dns"}}
            profile["mixed-port"] = port
            profile["log-level"] = "debug"
            profile["proxies"] = [p for p in rendered["proxies"] if p["name"] == name]
            profile["proxy-groups"] = []
            profile["rules"] = ["IP-CIDR6,::/0,REJECT,no-resolve", f"MATCH,{name}"]
            config.write_bytes(dump_yaml(profile))
            with contextlib.ExitStack() as service:
                p = start(
                    service,
                    client,
                    [args.mihomo, "-d", client_data, "-f", config],
                    folder / f"{name}.log",
                    environment,
                )
                await_ready(client, port, p)
                tcp, udp, ipv6 = (
                    ns(client, PYTHON, PROBES, "proxy", mode, port, check=False)
                    for mode in ("tcp", "udp", "ipv6")
                )
                if tcp.returncode or udp.returncode or not ipv6.returncode:
                    problems.append(name)
                    print(
                        f"{name}: failed TCP={tcp.returncode} UDP={udp.returncode} IPv6={ipv6.returncode}",
                        flush=True,
                    )
                else:
                    print(f"{name}: authenticated TCP and UDP echoes; IPv6 rejected", flush=True)
        if problems:
            raise RuntimeError("Entries failed: " + ", ".join(problems))
        if args.transport_only:
            return
        profile = mihomo_profile(fleet, device, {})
        profile["tun"]["stack"] = "gvisor"
        profile["dns"]["listen"] = "127.0.0.1:10553"
        if args.applications:
            profile["dns"]["nameserver"] = [f"https://{V4}:61401/dns-query#DNS"]
            profile["dns"]["fake-ip-filter"] = ["isolated-dns.lab.test"]
        profile["proxies"] = [node for node in profile["proxies"] if node["name"] == "HY2-1"]
        profile["proxy-groups"] = [{"name": "DNS", "type": "select", "proxies": ["HY2-1"]}]
        profile["rules"] = ["IP-CIDR6,::/0,REJECT,no-resolve", "MATCH,HY2-1"]
        config.write_bytes(dump_yaml(profile))
        with contextlib.ExitStack() as service:
            p = start(
                service,
                client,
                [args.mihomo, "-d", client_data, "-f", config],
                folder / "tun.log",
                environment,
            )
            for _ in range(45):
                if run("ip", "-n", client, "link", "show", "VPSOPS", check=False).returncode == 0:
                    break
                if p.poll() is not None:
                    raise RuntimeError("TUN process stopped")
                time.sleep(0.18)
            else:
                raise RuntimeError("TUN device missing")
            time.sleep(0.4)
            ns(client, PYTHON, PROBES, "direct", "tcp", V4)
            ns(client, PYTHON, PROBES, "direct", "udp", V4)
            assert ns(client, PYTHON, PROBES, "direct", "udp", V6, check=False).returncode
            print("TUN carries IPv4 TCP/UDP and rejects IPv6 targets", flush=True)
            if args.applications:
                application_probes(
                    service,
                    server,
                    client,
                    args.caddy,
                    folder,
                    cert,
                    folder / "leaf.key",
                    environment,
                )
            ready, revoked = folder / "flow-ready", folder / "flow-revoked"
            retained = start(
                service,
                client,
                [PYTHON, PROBES, "retained", ready, revoked],
                folder / "retained.log",
            )
            for _ in range(30):
                if ready.is_file() or retained.poll() is not None:
                    break
                time.sleep(0.1)
            assert ready.is_file(), "the pre-revocation TCP flow did not work"
            ns(server, "nft", "add", "element", "inet", "vps_ops", "revoked", "{", device.mark, "}")
            revoked.touch()
            assert retained.wait(timeout=10) == 0, "the retained TCP flow survived revocation"
            for proto in ("tcp", "udp"):
                assert ns(client, PYTHON, PROBES, "direct", proto, V4, check=False).returncode
            print("Device mark denial blocked retained TCP and new TCP/UDP flows", flush=True)


def main():
    parser = argparse.ArgumentParser()
    for binary in ("mihomo", "xray", "caddy"):
        parser.add_argument(f"--{binary}", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--panel", type=Path)
    parser.add_argument("--hysteria", type=Path)
    parser.add_argument("--applications", action="store_true")
    parser.add_argument("--transport-only", action="store_true")
    args = parser.parse_args()
    if args.transport_only and args.applications:
        parser.error("--applications requires the full TUN acceptance scenario")
    args.output.mkdir(parents=True, mode=0o700, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="acceptance-", dir=args.output))
    print(f"Isolation logs: {folder}", flush=True)
    run_scenario(args, folder)


if __name__ == "__main__":
    main()
