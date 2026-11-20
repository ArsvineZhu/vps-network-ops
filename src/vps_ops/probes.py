"""End-to-end HTTPS health checks and endpoint-bound commercial capabilities."""

import concurrent.futures
import ipaddress
import re
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from .artifacts import download_artifact, load_lock
from .compile import endpoint_digest
from .files import atomic_write, canonical_json
from .models import (
    CapabilityResult,
    CapabilityState,
    CheckResult,
    CommercialEgress,
    Endpoint,
    OperationResult,
    ProxySecret,
)

PROBE_URL = "https://1.1.1.1/cdn-cgi/trace"
IPV6_PROBE_URL = "https://[2606:4700:4700::1111]/cdn-cgi/trace"


def _trace_ip(content: str) -> str:
    fields = dict(line.split("=", 1) for line in content.splitlines() if "=" in line)
    return str(ipaddress.ip_address(fields["ip"]))


def _curl_config(value: str) -> str:
    """Use curl's quoted configuration syntax so secrets never enter argv."""
    return (
        '"'
        + value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n")
        + '"'
    )


def probe_egress(snapshot, node_id, egress_id, tests, connection) -> CapabilityResult:
    egress = snapshot.fleet.nodes[node_id].egresses[egress_id]
    if not isinstance(egress, CommercialEgress):
        raise ValueError("端点能力探测适用于商业代理")
    supported = {"tcp", "udp", "ipv6", "tls"}
    if not tests or set(tests) - supported:
        raise ValueError("探测类型须为 tcp、udp、ipv6 或 tls")
    hosts = (
        connection.run(["getent", "ahosts", egress.endpoint.host], check=False)
        .stdout.decode()
        .splitlines()
    )
    candidates = tuple(
        sorted(
            {str(ipaddress.ip_address(row.split()[0])) for row in hosts if row},
            key=lambda item: (":" in item, item),
        )
    )
    if not candidates:
        raise RuntimeError("节点无法解析代理端点")
    states: dict[str, CapabilityState] = dict.fromkeys(supported, "unverified")
    observed = []
    verified_addresses = []
    scheme = {"socks5": "socks5", "http-connect": "http", "https-connect": "https"}[egress.protocol]
    tls_hostname = egress.tls_server_name or egress.endpoint.host
    auth = ""
    udp_auth = None
    if egress.authentication.kind == "password":
        secret = snapshot.secrets.upstream_secrets[egress.authentication.secret_ref]
        if not isinstance(secret, ProxySecret):
            raise ValueError("代理账户须引用 proxy 类型的 Vault 秘密")
        udp_auth = [secret.username.get_secret_value(), secret.password.get_secret_value()]
        auth = (
            "proxy-user = "
            + _curl_config(
                secret.username.get_secret_value() + ":" + secret.password.get_secret_value()
            )
            + "\n"
        )

    def attempt(address, url):
        connect_host = f"[{address}]" if ":" in address else address
        proxy_host = tls_hostname if scheme == "https" else connect_host
        port = egress.endpoint.port
        config = "proxy = " + _curl_config(f"{scheme}://{proxy_host}:{port}") + "\n" + auth
        if scheme == "https" and tls_hostname != address:
            config += "resolve = " + _curl_config(f"{tls_hostname}:{port}:{connect_host}") + "\n"
        checked = connection.run(
            [
                "curl",
                "-q",
                "--silent",
                "--fail",
                "--connect-timeout",
                "6",
                "--max-time",
                "12",
                "--noproxy",
                "",
                "--config",
                "-",
                url,
            ],
            content=config.encode(),
            check=False,
        )
        if checked.returncode:
            return None
        try:
            return _trace_ip(checked.stdout.decode())
        except KeyError, ValueError:
            return None

    for address in candidates:
        found = attempt(address, PROBE_URL)
        if found != egress.identity.expected_ipv4:
            continue
        observed.append(found)
        verified_addresses.append(address)
        states["tcp"] = "verified"
        if scheme == "https":
            states["tls"] = "verified"
        if "ipv6" in tests and egress.ipv6_targets:
            v6 = attempt(address, IPV6_PROBE_URL)
            states["ipv6"] = (
                "verified" if v6 and v6 == egress.identity.expected_ipv6 else "rejected"
            )
            if states["ipv6"] == "verified":
                observed.append(v6)
        break
    if not verified_addresses:
        states["tcp"] = "rejected"
        if scheme == "https":
            states["tls"] = "rejected"
    udp_relays = ()
    if (
        verified_addresses
        and "udp" in tests
        and egress.udp
        and egress.udp_relay_cidrs
        and egress.udp_relay_ports
    ):
        script = (Path(__file__).parent / "node/udp_probe.py").read_text()
        sample = connection.run(
            ["/usr/bin/python3", "-c", script],
            content=canonical_json(
                {
                    "host": verified_addresses[0],
                    "port": egress.endpoint.port,
                    "authentication": udp_auth,
                    "relay_cidrs": egress.udp_relay_cidrs,
                    "relay_ports": egress.udp_relay_ports,
                }
            ),
            check=False,
            timeout=25,
        )
        if sample.returncode == 0:
            udp_relays = (Endpoint.model_validate_json(sample.stdout),)
            states["udp"] = "verified"
        else:
            states["udp"] = "rejected"
    reason = (
        "HTTPS 请求经已声明出口完成。" if observed else "HTTPS 请求失败或观察到的出口与声明不符。"
    )
    if udp_relays:
        reason += "已在授权中继上验证双目的 UDP。"
    return CapabilityResult(
        endpoint_digest=endpoint_digest(egress),
        tested_at=datetime.now(UTC),
        probe_version="https-trace-1",
        observed_exit=tuple(observed),
        endpoint_addresses=tuple(verified_addresses),
        udp_relays=udp_relays,
        reason=reason,
        tcp=states["tcp"],
        udp=states["udp"],
        ipv6=states["ipv6"],
        tls=states["tls"],
    )


def _probe_binary(directory: Path, workspace: Path) -> Path:
    import platform

    from .operations import _resources

    architecture = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if architecture is None:
        raise RuntimeError("控制端协议测试需要 amd64 或 arm64")
    locked = load_lock(_resources() / "artifacts.lock.yaml")["sing-box"]
    entry = locked["artifacts"][architecture]
    archive = download_artifact(entry, workspace / "cache" / (entry["sha256"] + ".tar.gz"))
    binary = directory / "sing-box"
    with tarfile.open(archive) as source:
        item = next(m for m in source if m.isfile() and Path(m.name).name == "sing-box")
        stream = source.extractfile(item)
        if stream is None:
            raise RuntimeError("官方制品缺少 sing-box 可执行文件")
        with stream, binary.open("wb") as output:
            shutil.copyfileobj(stream, output)
    binary.chmod(0o700)
    return binary


def _client_outbound(compiled, path, variant):
    node = compiled.node
    ingress = node.ingress
    server = node.public.endpoint_host
    if path.ingress == "reality":
        endpoint = ingress.reality
        return {
            "type": "vless",
            "tag": "test",
            "server": server,
            "server_port": endpoint.port,
            "uuid": variant.vless_uuid.get_secret_value(),
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": endpoint.cover_host,
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": compiled.node_secrets.reality_public_key,
                    "short_id": compiled.node_secrets.reality_short_id,
                },
            },
        }
    endpoint = getattr(ingress, path.ingress)
    password = variant.hy2_password if path.ingress == "hysteria2" else variant.anytls_password
    return {
        "type": path.ingress,
        "tag": "test",
        "server": server,
        "server_port": endpoint.port,
        "password": password.get_secret_value(),
        "tls": {"enabled": True, "server_name": endpoint.server_name},
    }


def verify_release(compiled, directory: Path, workspace: Path, connection):
    """Verify representative live paths with the pinned core after cover/TLS starts."""
    out = []
    sample = {}
    devices = {d.id: d for d in compiled.devices}
    for path in compiled.paths:
        if path.variant_id is not None:
            device = devices[path.device_id]
            sample.setdefault((path.ingress, device.policy_id, path.profile), (path, device))
    if sample:
        binary = _probe_binary(directory, workspace)

        def test(item):
            (protocol, policy, profile), (path, device) = item
            label = f"{protocol} / {policy} / {profile}"
            egress = compiled.node.egresses[path.egress_id]
            variant = next(v for v in device.variants if v.id == path.variant_id)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            # Use the configured public address so the TLS name remains independent of DNS.
            endpoint = _client_outbound(compiled, path, variant)
            endpoint["server"] = compiled.node.public.ipv4
            with tempfile.TemporaryDirectory(prefix="protocol-", dir=directory) as folder:
                config = Path(folder) / "client.json"
                atomic_write(
                    config,
                    canonical_json(
                        {
                            "log": {"disabled": True},
                            "inbounds": [
                                {"type": "mixed", "listen": "127.0.0.1", "listen_port": port}
                            ],
                            "outbounds": [endpoint],
                            "route": {"final": "test"},
                        }
                    ),
                )
                process = subprocess.Popen(
                    [str(binary), "run", "-c", str(config)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                try:
                    deadline = time.monotonic() + 4
                    while process.poll() is None and time.monotonic() < deadline:
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                                break
                        except OSError:
                            time.sleep(0.1)
                    expected = (
                        egress.identity.expected_ipv4
                        if isinstance(egress, CommercialEgress)
                        else compiled.node.public.ipv4
                        if egress.kind == "direct"
                        else None
                    )
                    targets = (
                        ("https://www.cloudflare.com/cdn-cgi/trace", True),
                        ("https://api.ipify.org", False),
                    )
                    for target, is_trace in targets:
                        tested = subprocess.run(
                            [
                                "curl",
                                "-q",
                                "--silent",
                                "--fail",
                                "--connect-timeout",
                                "6",
                                "--max-time",
                                "12",
                                "--noproxy",
                                "",
                                "--proxy",
                                f"http://127.0.0.1:{port}",
                                target,
                            ],
                            capture_output=True,
                            text=True,
                            timeout=15,
                        )
                        if tested.returncode:
                            continue
                        try:
                            observed = (
                                _trace_ip(tested.stdout)
                                if is_trace
                                else str(ipaddress.ip_address(tested.stdout.strip()))
                            )
                        except KeyError, ValueError:
                            continue
                        if expected and observed != expected:
                            return CheckResult(
                                name=label, status="fail", detail="实际出口与配置不一致"
                            ), None
                        return CheckResult(
                            name=label, status="pass", detail="已通过认证、DNS 和 HTTPS 请求"
                        ), None
                    check = CheckResult(
                        name=label, status="fail", detail="两个独立的 HTTPS 出口检查均失败"
                    )
                    return check, path.egress_id if isinstance(egress, CommercialEgress) else None
                finally:
                    if process.poll() is None:
                        process.terminate()
                    process.wait(timeout=5)

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = tuple(pool.map(test, sample.items()))
        unreachable = set()
        for identifier in {egress_id for _, egress_id in results if egress_id is not None}:
            egress = compiled.node.egresses[identifier]
            assert isinstance(egress, CommercialEgress)
            tested = connection.run(
                [
                    "/usr/bin/python3",
                    "-c",
                    "import socket, sys\n"
                    "try:\n"
                    "    socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close()\n"
                    "except OSError:\n"
                    "    sys.exit(10)\n",
                    compiled.commercial_servers[identifier],
                    str(egress.endpoint.port),
                ],
                check=False,
                timeout=10,
            )
            if tested.returncode == 10:
                unreachable.add(identifier)
        for check, identifier in results:
            if identifier in unreachable:
                check = check.model_copy(
                    update={
                        "status": "pending",
                        "detail": "节点无法建立到商业上游的 TCP 连接，出口等待复测",
                    }
                )
            out.append(check)
    if compiled.node.ingress.subscription.enabled:
        subscription = compiled.node.ingress.subscription
        for device in compiled.devices:
            if not device.subscription:
                continue
            url = f"https://{subscription.host}:{subscription.port}/s/{device.subscription.token.get_secret_value()}.yaml"
            curl = f"url = {_curl_config(url)}\n"
            checked = subprocess.run(
                [
                    "curl",
                    "-q",
                    "--silent",
                    "--fail",
                    "--connect-timeout",
                    "6",
                    "--max-time",
                    "12",
                    "--resolve",
                    f"{subscription.host}:{subscription.port}:{compiled.node.public.ipv4}",
                    "--noproxy",
                    "*",
                    "--config",
                    "-",
                ],
                input=curl.encode(),
                capture_output=True,
                timeout=15,
            )
            out.append(
                CheckResult(
                    name=f"订阅 / {device.name}",
                    status="pass" if checked.returncode == 0 and checked.stdout else "fail",
                    detail="已通过 TLS 与订阅读取"
                    if checked.returncode == 0 and checked.stdout
                    else "订阅读取失败",
                )
            )
    return tuple(out)


def dispatch(snapshot, args, connection):
    if args.command == "probe":
        result = probe_egress(
            snapshot, args.node, args.egress, tuple(args.tests.split(",")), connection
        )
        atomic_write(
            snapshot.workspace / "capabilities" / args.node / (args.egress + ".json"),
            canonical_json(result.model_dump(mode="json")),
        )
        return result.model_dump(mode="json")
    match = re.fullmatch(r"(\d+)m", args.duration)
    if not match or not 1 <= int(match.group(1)) <= 60:
        raise ValueError("诊断时长须为 1m 到 60m")
    duration = 60 * int(match.group(1))
    deadline = time.monotonic() + duration - 5
    result = OperationResult.model_validate(
        connection.call("diagnose", {"node_id": args.node, "duration_seconds": duration})
    )
    if result.status != "applied":
        return result
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    while True:
        sample = connection.call("diagnostic-export", {"node_id": args.node})
        atomic_write(args.output / "activity.log", sample["log"].encode())
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(20, remaining))
    return {"诊断日志": str(args.output / "activity.log"), "节点": args.node}
