"""Collect local node facts and verify established service boundaries."""

import ipaddress
import json
import platform
import re
from pathlib import Path
from urllib.parse import urlsplit

from . import kernel


def _ip_json(command):
    result = kernel.run(["ip", "-j", *command], check=False)
    return json.loads(result.stdout) if not result.returncode else []


def _route(family, address):
    result = _ip_json([f"-{family}", "route", "get", address])
    if not result:
        return {}
    route = result[0]
    links = _ip_json(["link", "show", "dev", route["dev"]])
    route["mtu"] = route.get("mtu", links[0]["mtu"] if links else None)
    return route


def tailscale_state():
    path = kernel.binary("tailscale", "current")
    if path.exists() and kernel.active("tailscaled.service"):
        result = kernel.run(
            [str(path), "--socket=/run/tailscale/tailscaled.sock", "status", "--json"], check=False
        )
        if result.stdout:
            return json.loads(result.stdout)
    return {}


def tailscale_login_url(state):
    url = state.get("AuthURL")
    if state.get("BackendState") not in {"NeedsLogin", "Starting", "NoState"} or not isinstance(
        url, str
    ):
        return None
    parsed = urlsplit(url)
    if (
        parsed.scheme == "https"
        and parsed.netloc == "login.tailscale.com"
        and re.fullmatch(r"/a/[A-Za-z0-9_-]+", parsed.path)
        and not (parsed.query or parsed.fragment)
    ):
        return parsed.geturl()
    return None


def tailscale_checks(state, *, exit_node):
    backend = state.get("BackendState")
    if backend == "NeedsMachineAuth":
        return [
            check("tailscale", "pending", "Approve this machine in the Tailscale admin console")
        ]
    if backend != "Running":
        detail = (
            "Get the private login link with node inspect --tailscale-login-output"
            if backend == "NeedsLogin" or tailscale_login_url(state)
            else "Waiting for Tailscale to connect"
        )
        return [check("tailscale", "pending", detail)]
    checks = [check("tailscale", True, "Connected to the tailnet")]
    if exit_node:
        # The control plane supplies the self node's approved default routes.
        approved = (state.get("Self") or {}).get("ExitNodeOption") is True
        checks.append(
            check(
                "tailscale_exit_approval",
                True if approved else "pending",
                "Exit routes approved by the tailnet"
                if approved
                else "Approve the advertised exit node in the Tailscale admin console",
            )
        )
    return checks


def _listening_sockets():
    wg_ports = {
        port: name
        for line in kernel.run(
            ["wg", "show", "all", "listen-port"], check=False
        ).stdout.splitlines()
        for name, port in [line.split()]
        if port.isdecimal()
    }
    listeners = []
    for line in kernel.run(["ss", "-H", "-lntup"]).stdout.splitlines():
        protocol, _, _, _, local, _, *process = line.split(maxsplit=6)
        address, _, port = local.rpartition(":")
        if protocol not in {"tcp", "udp"} or not port.isdecimal():
            continue
        address = address.strip("[]").partition("%")[0]
        details = process[0] if process else ""
        owner = "other"
        if '"sshd"' in details or '"sshd-session"' in details:
            owner = "ssh.service"
        elif (pid := re.search(r"pid=(\d+)", details)) is not None:
            try:
                cgroup = Path(f"/proc/{pid[1]}/cgroup").read_text()
                unit = re.search(r"/([^/\s]+\.service)(?:/|\s|$)", cgroup)
                if unit:
                    owner = unit[1]
            except OSError:
                pass
        elif protocol == "udp" and port in wg_ports:
            owner = wg_ports[port]
        if owner == "init.scope" or '"systemd"' in details:
            if kernel.active("ssh.socket") and protocol == "tcp":
                sockets = kernel.run(
                    ["systemctl", "show", "-p", "Listen", "--value", "ssh.socket"]
                ).stdout
                if re.search(rf":{port}\s", sockets):
                    owner = "ssh.service"
        if address == "*":
            address = "::"
        listeners.append(
            {"address": address, "protocol": protocol, "port": int(port), "owner": owner}
        )
    return listeners


def facts(current_manifest=None, security_epoch=0):
    release = platform.freedesktop_os_release()
    route = _route(4, "1.1.1.1")
    if not route or route.get("mtu") is None:
        raise RuntimeError("No IPv4 default route and interface MTU")
    route6 = _route(6, "2606:4700:4700::1111")
    fingerprint = kernel.run(
        ["ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub"]
    ).stdout.split()[1]
    priorities, occupied_tables, cidrs = {}, set(), set()
    managed = current_manifest.get("network_objects") if current_manifest else None
    managed_interfaces = set(managed["interfaces"]) if managed else set()
    managed_interfaces.update({"vp-win0", "vp-apl0"})
    for family in (4, 6):
        priorities[family] = sorted(
            {
                entry["priority"]
                for entry in _ip_json([f"-{family}", "rule", "show"])
                if "priority" in entry
            }
        )
        for entry in _ip_json([f"-{family}", "route", "show", "table", "all"]):
            table = entry.get("table")
            if table is not None and str(table).isdecimal():
                occupied_tables.add(int(table))
            destination = entry.get("dst")
            if (
                destination
                and destination != "default"
                and entry.get("table", "main") == "main"
                and entry.get("dev") not in managed_interfaces
            ):
                cidrs.add(str(ipaddress.ip_network(destination, strict=False)))
    tail_ips = tailscale_state().get("TailscaleIPs") or []
    src4 = route.get("prefsrc") or route.get("src")
    if not src4:
        raise RuntimeError("IPv4 default route lacks a source address")
    return {
        "os_id": release["ID"],
        "version_id": release["VERSION_ID"],
        "architecture": {"x86_64": "amd64", "aarch64": "arm64"}.get(
            platform.machine(), platform.machine()
        ),
        "python_version": platform.python_version(),
        "systemd_version": int(kernel.run(["systemctl", "--version"]).stdout.split()[1]),
        "ssh_host_fingerprint": fingerprint,
        "wan_interface": route["dev"],
        "wan_route_mtu_v4": route["mtu"],
        "wan_route_mtu_v6": route6.get("mtu"),
        "default_gateway_v4": route.get("gateway"),
        "default_gateway_v6": route6.get("gateway"),
        "public_ipv4": src4,
        "public_ipv6": route6.get("prefsrc") or route6.get("src"),
        "tailscale_ipv4": next((address for address in tail_ips if ":" not in address), None),
        "tailscale_ipv6": next((address for address in tail_ips if ":" in address), None),
        "occupied_rule_priorities_v4": priorities[4],
        "occupied_rule_priorities_v6": priorities[6],
        "occupied_route_tables": sorted(occupied_tables),
        "nft_tables": [" ".join(table) for table in sorted(kernel.owned_tables())],
        "local_route_cidrs": sorted(cidrs),
        "listeners": _listening_sockets(),
        "capabilities": {
            "wireguard": Path("/sys/module/wireguard").exists()
            or not kernel.run(["modprobe", "-n", "wireguard"], check=False).returncode,
            "tun": Path("/dev/net/tun").exists(),
            "nftables": True,
            "network_namespaces": Path("/proc/self/ns/net").exists(),
            "tproxy": Path("/sys/module/nft_tproxy").exists()
            or not kernel.run(["modprobe", "-n", "nft_tproxy"], check=False).returncode,
            "cgroup_v2": Path("/sys/fs/cgroup/cgroup.controllers").exists(),
        },
        "current_generation": current_manifest["generation"] if current_manifest else None,
        "security_epoch": security_epoch,
        "managed_network_objects": managed,
    }


def check(name, passed, detail):
    return {
        "name": name,
        "status": ("pass" if passed else "fail") if isinstance(passed, bool) else passed,
        "detail": detail,
    }


def release_checks(payload):
    manifest, _, files = payload
    units = sorted(kernel.services(manifest, files))
    checks = []
    observed_tables = kernel.owned_tables()
    expected_tables = set(kernel.nft_documents(files)) | {kernel.SECURITY_TABLE}
    checks.append(check("nftables", expected_tables <= observed_tables, "Owned firewall tables"))
    for unit in units:
        checks.append(check(unit, kernel.active(unit), "Active systemd unit"))
    if "tailscaled.service" in units and kernel.active("tailscaled.service"):
        settings = json.loads(files["tailscale/settings.json"])
        checks.extend(
            tailscale_checks(tailscale_state(), exit_node=settings["advertise_exit_node"])
        )
    if "wireguard/clients-model.json" in files:
        expected = {
            peer["PublicKey"] for peer in json.loads(files["wireguard/clients-model.json"])["Peer"]
        }
        observed = kernel.run(["wg", "show", "wg-clients", "peers"], check=False)
        checks.append(
            check(
                "wireguard",
                not observed.returncode and expected == set(observed.stdout.split()),
                "Configured kernel peers",
            )
        )
        if expected and not observed.returncode:
            handshakes = kernel.run(["wg", "show", "wg-clients", "latest-handshakes"], check=False)
            connected = any(
                int(line.split()[1]) > 0
                for line in handshakes.stdout.splitlines()
                if len(line.split()) == 2
            )
            checks.append(
                check(
                    "wireguard_handshake",
                    "pass" if connected else "pending",
                    "Authenticated client handshake observed"
                    if connected
                    else "Waiting for the first client handshake",
                )
            )
    for name, unit in (("cover", "vps-cover.service"), ("sub", "vps-sub.service")):
        if unit in units:
            checks.append(
                check(
                    f"{name}_admin_socket",
                    Path(f"/run/vps-{name}/admin.sock").is_socket(),
                    "Private Caddy reload socket",
                )
            )
            certificate = (
                kernel.ETC
                / "tls"
                / ("cover" if name == "cover" else "subscription")
                / "fullchain.pem"
            )
            expiry = kernel.run(
                [
                    "openssl",
                    "x509",
                    "-in",
                    str(certificate),
                    "-noout",
                    "-enddate",
                    "-checkend",
                    "3600",
                ],
                check=False,
            )
            end = next(
                (
                    line.removeprefix("notAfter=")
                    for line in expiry.stdout.splitlines()
                    if line.startswith("notAfter=")
                ),
                "Certificate missing or unreadable",
            )
            checks.append(check(f"{name}_certificate", not expiry.returncode, end))
    return checks
