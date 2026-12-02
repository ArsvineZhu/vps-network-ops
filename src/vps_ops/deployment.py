"""Apply a private release to the local node through owned systemd and nftables state."""

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping
from ctypes import CDLL
from pathlib import Path
from typing import TypedDict

from .files import atomic_write, object_fields, workspace_lock
from .manifest import PacketMode, ReleaseManifest, load_bundle, number, sequence, string
from .panel import Panel, merge_template

BUSINESS = ("vps-ops-mihomo", "vps-ops-caddy")
HYSTERIA = ("vps-ops-hysteria", "vps-ops-hy2-auth")
SYN = "vps-ops-syn"
OPENVPN = "vps-ops-openvpn"
OPTIONAL = (*HYSTERIA, SYN, OPENVPN)
NETWORK = "vps-ops-network"
TIMER = "vps-ops-rollback"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


class PendingRelease(TypedDict):
    previous: str | None
    candidate: str
    boot_id: str
    xray_old: dict[str, object]
    test_url: str


class ValidationStatus(TypedDict):
    release: str
    local_validation: str
    ipv6_egress: str


def pending_release(path: Path) -> PendingRelease:
    saved = object_fields(json.loads(path.read_bytes()), "pending release")
    previous = saved.get("previous")
    return {
        "previous": None if previous is None else string(previous, "previous release"),
        "candidate": string(saved.get("candidate"), "candidate release"),
        "boot_id": string(saved.get("boot_id"), "boot id"),
        "xray_old": object_fields(saved.get("xray_old"), "saved Xray template"),
        "test_url": string(saved.get("test_url"), "Xray test URL"),
    }


def command(
    *argv: str | Path,
    data: bytes | None = None,
    check: bool = True,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(
        list(map(str, argv)), input=data, capture_output=True, timeout=45, env=env
    )
    if check and result.returncode:
        raise RuntimeError(
            f"{Path(argv[0]).name} failed ({result.returncode}); inspect its service logs"
        )
    return result


def inactive_nft() -> bytes:
    return (
        b"delete table inet vps_ops\n"
        if command("nft", "list", "table", "inet", "vps_ops", check=False).returncode == 0
        else b""
    )


def owned_nft(config: Path | None):
    data = inactive_nft()
    if config is not None:
        data += config.read_bytes()
    if data:
        command("nft", "-c", "-f", "-", data=data)
        command("nft", "-f", "-", data=data)


def node_invocation(*args: str | Path) -> list[str]:
    if sys.argv[0].endswith(".pyz"):
        return [sys.executable, str(Path(sys.argv[0]).resolve()), *map(str, args)]
    return [sys.executable, "-m", "vps_ops.node_cli", *map(str, args)]


def write_units(root: Path):
    network = (
        "[Unit]\nDescription=VPS-OPS firewall and revocation policy\n"
        "[Service]\nType=oneshot\nRemainAfterExit=yes\nUMask=0077\n"
        f"ExecStart={' '.join(node_invocation('prepare-network', '--root', root))}\n"
    )
    units = Path("/etc/systemd/system")
    atomic_write(units / f"{NETWORK}.service", network.encode(), mode=0o644)
    definitions = {
        "vps-ops-mihomo": f"{root}/runtime/mihomo -d {root}/mihomo -f {root}/current/mihomo.yaml",
        "vps-ops-caddy": f"{root}/runtime/caddy run --adapter caddyfile --config {root}/current/Caddyfile",
        "vps-ops-hysteria": f"{root}/runtime/hysteria server -c {root}/current/hysteria.yaml",
        "vps-ops-hy2-auth": " ".join(node_invocation("hy2-auth", "--root", root)),
        SYN: " ".join(node_invocation("syn-egress", "--root", root)),
        OPENVPN: f"/usr/sbin/openvpn --config {root}/current/openvpn/server.conf",
    }
    for name, exec_start in definitions.items():
        unit = (
            f"[Unit]\nDescription={name}\nRequires={NETWORK}.service\n"
            f"After={NETWORK}.service network-online.target x-ui.service\n"
            f"[Service]\nType={'notify' if name == SYN else 'simple'}\nUMask=0077\nRestart=on-failure\n"
            f"ExecStart={exec_start}\n[Install]\nWantedBy=multi-user.target\n"
        )
        atomic_write(units / f"{name}.service", unit.encode(), mode=0o644)
    (root / "mihomo").mkdir(mode=0o700, exist_ok=True)
    command("systemctl", "daemon-reload")


def panel_at(root: Path):
    credentials = root / "panel.json"
    if credentials.is_symlink() or stat.S_IMODE(credentials.stat().st_mode) & 0o077:
        raise ValueError("panel.json must be a private regular file")
    values = json.loads(credentials.read_bytes())
    return Panel(values["url"], values["token"])


def point_current(root: Path, target: Path | None):
    current = root / "current"
    if current.exists() and not current.is_symlink():
        raise ValueError("current must be a project-owned symbolic link")
    if target is None:
        current.unlink(missing_ok=True)
        return
    tmp = root / ".new-current"
    tmp.unlink(missing_ok=True)
    tmp.symlink_to(target, target_is_directory=True)
    os.replace(tmp, current)


def stop_business():
    command("systemctl", "stop", *BUSINESS, *OPTIONAL, NETWORK, check=False)


def start_business(manifest: ReleaseManifest) -> None:
    names = business_units(manifest)
    disabled = set(OPTIONAL) - set(names)
    if disabled:
        command("systemctl", "disable", *sorted(disabled), check=False)
    command("systemctl", "enable", *names)
    command("systemctl", "restart", *names)
    packet = manifest.get("packet_vpn")
    if packet is not None:
        until = time.monotonic() + 8
        while not packet_path_ready(packet) and time.monotonic() < until:
            time.sleep(0.2)
        if not packet_path_ready(packet):
            raise RuntimeError("OpenVPN did not start with the configured data channel")
    if not services_active(manifest):
        raise RuntimeError("one or more business dependencies are inactive")


def business_units(manifest: ReleaseManifest) -> tuple[str, ...]:
    names: tuple[str, ...] = BUSINESS
    if manifest["backend"] == "official":
        names = (*names, *HYSTERIA)
    if "syn-egress.json" in manifest["files"]:
        names = (*names, SYN)
    if "openvpn/server.conf" in manifest["files"]:
        names = (*names, OPENVPN)
    return names


def services_active(manifest: ReleaseManifest) -> bool:
    names = (*business_units(manifest), NETWORK, "x-ui")
    packet = manifest.get("packet_vpn")
    return (packet is None or packet_path_ready(packet)) and all(
        command("systemctl", "is-active", name, check=False).returncode == 0 for name in names
    )


def packet_path_ready(packet: PacketMode) -> bool:
    command_line = ("ip", "-j", "-d", "link", "show", "dev", packet["interface"])
    result = command(*command_line, check=False)
    if result.returncode:
        return False
    links = sequence(json.loads(result.stdout))
    if not links:
        return False
    link_info = object_fields(links[0], "OpenVPN link").get("linkinfo", {})
    kind = object_fields(link_info, "OpenVPN link info").get("info_kind")
    return kind in ({"ovpn", "ovpn-dco"} if packet["dco"] else {"tun"})


def revoked_marks(root: Path) -> set[int]:
    ledger = root / "revoked.json"
    if not ledger.exists():
        return set()
    return {number(mark, 2048, 65535) for mark in sequence(json.loads(ledger.read_bytes()))}


def prepare_network(root: Path):
    pending = root / "pending.json"
    if pending.is_file() and pending_release(pending)["boot_id"] != BOOT_ID.read_text():
        raise ValueError("pending release was interrupted by a reboot; roll it back over SSH")
    current = (root / "current").resolve()
    if current.parent != root / "releases":
        raise ValueError("no active release for the network service")
    _, manifest = load_bundle(current)
    if not revoked_marks(root) <= set(manifest["revoked_marks"]):
        raise ValueError("active release omits previously revoked devices")
    owned_nft(current / "server.nft")


def previous_path(root: Path, previous: str | None):
    if previous is None:
        return None
    if not re.fullmatch(r"[0-9a-f]{64}", previous):
        raise ValueError("invalid previous release identifier")
    return root / "releases" / previous


def rollback_unlocked(root: Path, transaction: PendingRelease):
    prior = previous_path(root, transaction["previous"])
    required = revoked_marks(root)
    target = None
    manifest = None
    if prior is not None:
        _, previous_manifest = load_bundle(prior)
        if required <= set(previous_manifest["revoked_marks"]):
            target, manifest = prior, previous_manifest
    stop_business()
    if target is not None and manifest is not None:
        panel_at(root).write(transaction["xray_old"], transaction["test_url"])
        point_current(root, target)
        owned_nft(target / "server.nft")
        start_business(manifest)
    else:
        if not required:
            panel_at(root).write(transaction["xray_old"], transaction["test_url"])
            owned_nft(None)
        point_current(root, None)
        command("systemctl", "disable", *BUSINESS, *OPTIONAL, check=False)
    (root / "pending.json").unlink()
    return target is not None


def listener_conflicts(manifest: ReleaseManifest, root: Path):
    current = root / "current"
    managed: set[tuple[str, str, int]] = set()
    if current.exists():
        _, active = load_bundle(current.resolve())
        managed = set(active["listeners"])
    active_listeners: set[tuple[str, str, int]] = set()
    for line in command("ss", "-Hlnut").stdout.decode().splitlines():
        protocol, _, _, _, local, *_ = line.split()
        address, port = local.rsplit(":", 1)
        if port.isdecimal():
            active_listeners.add((protocol, address.strip("[]").split("%", 1)[0], int(port)))
    for protocol, address, port in manifest["listeners"]:
        for occupied in active_listeners - managed:
            if (
                occupied[0] == protocol
                and occupied[2] == port
                and (occupied[1] in {"*", "0.0.0.0", "::", address} or address == "0.0.0.0")
            ):
                raise ValueError(f"{protocol.upper()} {address}:{port} is already listening")


def validate_candidate(source: Path, root: Path, manifest: ReleaseManifest):
    if manifest.get("install_root") != str(root / "current"):
        raise ValueError("bundle install_root does not match the local node")
    addresses = {
        object_fields(address, "interface address")["local"]
        for link in sequence(json.loads(command("ip", "-j", "-4", "address", "show").stdout))
        for address in sequence(object_fields(link, "network interface").get("addr_info", []))
    }
    if manifest.get("address") not in addresses:
        raise ValueError("bundle IPv4 address is not assigned to this node")
    listener_conflicts(manifest, root)
    if not revoked_marks(root) <= set(manifest["revoked_marks"]):
        raise ValueError("release omits previously revoked devices")
    programs = root / "runtime"
    names = (
        ("mihomo", "caddy", "hysteria")
        if manifest["backend"] == "official"
        else ("mihomo", "caddy")
    )
    for binary in names:
        if not os.access(programs / binary, os.X_OK):
            raise ValueError(f"install the pinned node runtime before publishing: {binary}")
    if SYN in business_units(manifest):
        try:
            CDLL("libnetfilter_queue.so.1")
        except OSError as error:
            raise ValueError("install libnetfilter-queue1 for the SYN queue") from error
    if OPENVPN in business_units(manifest):
        if not os.access("/usr/sbin/openvpn", os.X_OK):
            raise ValueError("install OpenVPN on the node before enabling original-packet mode")
        if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
            raise ValueError("enable IPv4 forwarding on the node before enabling OpenVPN")
    command("openssl", "x509", "-in", source / "tls/fullchain.pem", "-noout", "-checkend", "0")
    with tempfile.TemporaryDirectory(prefix="vps-ops-check-") as tmp:
        scratch = Path(tmp)
        candidate = scratch / "Caddyfile"
        candidate.write_bytes(
            (source / "Caddyfile")
            .read_bytes()
            .replace(str(root / "current").encode(), str(source).encode())
        )
        command(
            programs / "caddy",
            "validate",
            "--adapter",
            "caddyfile",
            "--config",
            candidate,
            env=os.environ | {"XDG_DATA_HOME": tmp, "XDG_CONFIG_HOME": tmp},
        )
        command(programs / "mihomo", "-t", "-d", scratch, "-f", source / "mihomo.yaml")
        if manifest["backend"] == "official":
            command(
                programs / "hysteria",
                "acl",
                "test",
                "-c",
                source / "hysteria.yaml",
                "--no-resolve",
                "192.0.2.1:443",
            )
    command("nft", "-c", "-f", "-", data=inactive_nft() + (source / "server.nft").read_bytes())


def check(source: Path, root: Path) -> ValidationStatus:
    source, root = source.resolve(), root.resolve()
    if (root / "pending.json").exists():
        raise ValueError("confirm or roll back the pending release before checking another")
    release_id, manifest = load_bundle(source)
    validate_candidate(source, root, manifest)
    original, _ = panel_at(root).read()
    merge_template(
        original, object_fields(json.loads((source / "xray.json").read_bytes()), "Xray template")
    )
    return {"release": release_id, "local_validation": "passed", "ipv6_egress": manifest["ipv6"]}


def apply(source: Path, root: Path, seconds: int = 300):
    root = root.resolve()
    if not re.fullmatch(r"/[a-zA-Z0-9/_-]+", str(root)) or not 30 <= seconds <= 1800:
        raise ValueError("invalid node root or rollback timeout")
    source = source.resolve()
    release_id, manifest = load_bundle(source)
    pending = root / "pending.json"
    with workspace_lock(root):
        if pending.exists():
            raise ValueError("confirm or roll back the pending release before applying")
        old = (root / "current").resolve() if (root / "current").exists() else None
        if old is not None and old.parent != root / "releases":
            raise ValueError("current is outside the owned release directory")
        revoked_path = root / "revoked.json"
        known = revoked_marks(root)
        new_revoked = set(manifest["revoked_marks"])
        validate_candidate(source, root, manifest)
        panel = panel_at(root)
        original, test_url = panel.read()
        updated = merge_template(
            original,
            object_fields(json.loads((source / "xray.json").read_bytes()), "Xray template"),
        )
        stage = root / "releases" / release_id
        stage.mkdir(mode=0o700, parents=True, exist_ok=True)
        for name in {*manifest["files"], "manifest.json"}:
            dst = stage / name
            data = (source / name).read_bytes()
            atomic_write(dst, data)
        write_units(root)
        transaction: PendingRelease = {
            "previous": old.name if old else None,
            "candidate": release_id,
            "boot_id": BOOT_ID.read_text(),
            "xray_old": original,
            "test_url": test_url,
        }
        atomic_write(pending, json.dumps(transaction).encode())
        try:
            command(
                "systemd-run",
                f"--unit={TIMER}",
                f"--on-active={seconds}s",
                *node_invocation("rollback", "--root", root),
            )
        except RuntimeError:
            pending.unlink()
            raise
        try:
            # Stop publication before persisting denial and replacing the active release.
            stop_business()
            if known != new_revoked:
                atomic_write(revoked_path, json.dumps(sorted(new_revoked)).encode())
            owned_nft(stage / "server.nft")
            point_current(root, stage)
            panel.write(updated, test_url)
            start_business(manifest)
        except (RuntimeError, ValueError, OSError):
            rollback_unlocked(root, transaction)
            command("systemctl", "stop", f"{TIMER}.timer", check=False)
            raise
        return release_id


def confirm(root: Path):
    root = root.resolve()
    with workspace_lock(root):
        current = root / "current"
        pending = root / "pending.json"
        data = pending_release(pending)
        if current.resolve().name != data["candidate"]:
            raise RuntimeError("candidate is no longer active")
        if not services_active(load_bundle(current.resolve())[1]):
            raise RuntimeError("one or more business dependencies are inactive")
        command("systemctl", "stop", f"{TIMER}.timer")
        pending.unlink()


def rollback(root: Path):
    root = root.resolve()
    with workspace_lock(root):
        pending = root / "pending.json"
        if pending.exists():
            state = pending_release(pending)
            result = rollback_unlocked(root, state)
            command("systemctl", "stop", f"{TIMER}.timer", check=False)
            return result
    return False
