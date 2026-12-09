"""Apply relay hop releases on the node with an independent rollback timer."""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import TypedDict, cast

from . import appearance
from .files import atomic_write, workspace_lock


class HopManifest(TypedDict):
    hop: str
    address: str
    needs_tls: bool
    files: dict[str, str]


NODE = "/usr/bin/python3 /usr/local/bin/vps-hop-node.pyz"
RELAY = "vps-hop-relay"
SUBSCRIPTIONS = "vps-hop-subscriptions"
NETWORK = "vps-hop-network"
SYN = "vps-hop-syn"
INGRESS = "vps-hop-ingress"
CERT_SYNC = "vps-hop-cert-sync"
TIMER = "vps-hop-rollback"
SERVICES = (NETWORK, SYN, RELAY, SUBSCRIPTIONS)
CADDY_CERTS = Path("/var/lib/vps-hop-sub/caddy/certificates/acme-v02.api.letsencrypt.org-directory")
SANDBOX = """NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=true
LockPersonality=true
SystemCallArchitectures=native
"""
SERVICE_USERS = (
    'u vps-hop-relay - "VPS hop relay" /nonexistent /usr/sbin/nologin\n'
    'u vps-hop-sub - "VPS hop subscriptions" /nonexistent /usr/sbin/nologin\n'
)


def command(
    *argv: str | Path, check: bool = True, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(
        [str(item) for item in argv],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=300,
        env=env,
    )
    if check and result.returncode:
        detail = (result.stderr or result.stdout).decode(errors="replace").strip()
        raise RuntimeError(f"{Path(str(argv[0])).name} failed: {detail[-400:]}")
    return result


def caddy_cert_paths(address: str) -> tuple[Path, Path]:
    folder = CADDY_CERTS / address
    return folder / f"{address}.crt", folder / f"{address}.key"


def sync_cert(root: Path, address: str | None = None, wait: int = 0) -> bool:
    """Publish the renewed IP certificate for sing-box to reload."""
    if address is None:
        manifest = json.loads((root / "current/manifest.json").read_bytes())
        address = str(manifest["address"])
    src_cert, src_key = caddy_cert_paths(address)
    deadline = time.monotonic() + wait
    while not (src_cert.is_file() and src_key.is_file()):
        if time.monotonic() >= deadline:
            raise FileNotFoundError(f"Caddy IP certificate not ready at {src_cert}")
        time.sleep(0.5)
    cert_bytes, key_bytes = src_cert.read_bytes(), src_key.read_bytes()
    tls_dir = root / "tls"
    tls_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
    shutil.chown(tls_dir, "root", "vps-hop-relay")
    dst_cert, dst_key = tls_dir / "cert.pem", tls_dir / "key.pem"
    changed = (
        not dst_cert.is_file()
        or not dst_key.is_file()
        or dst_cert.read_bytes() != cert_bytes
        or dst_key.read_bytes() != key_bytes
    )
    if changed:
        atomic_write(dst_cert, cert_bytes, mode=0o640)
        atomic_write(dst_key, key_bytes, mode=0o640)
        shutil.chown(dst_cert, "root", "vps-hop-relay")
        shutil.chown(dst_key, "root", "vps-hop-relay")
    return changed


def units(root: Path, address: str) -> dict[str, str]:
    runtime, current = root / "runtime", root / "current"
    service = "[Unit]\nDescription={}\n{}\n[Service]\n{}\n[Install]\nWantedBy=multi-user.target\n"
    after = f"Requires={NETWORK}.service {SYN}.service\nAfter={NETWORK}.service {SYN}.service"
    cert_path, _ = caddy_cert_paths(address)
    return {
        f"{NETWORK}.service": service.format(
            "VPS hop egress routes",
            "Wants=network-online.target\nAfter=network-online.target nftables.service",
            f"Type=oneshot\nRemainAfterExit=yes\nExecStart={NODE} network",
        ),
        f"{SYN}.service": service.format(
            "VPS hop SYN layout",
            f"Requires={NETWORK}.service\nAfter={NETWORK}.service",
            f"Type=notify\nExecStart={runtime}/vps-hop-syn -config {current}/syn.json\n"
            "Restart=on-failure\nCapabilityBoundingSet=CAP_NET_ADMIN\n" + SANDBOX,
        ),
        f"{RELAY}.service": service.format(
            "VPS hop relay",
            after,
            "User=vps-hop-relay\nGroup=vps-hop-relay\nUMask=0077\n"
            f"ExecStart={runtime}/sing-box run -c {current}/relay.json\n"
            "Restart=on-failure\nRestartSec=2\n"
            "AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW\n"
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW\n" + SANDBOX,
        ),
        f"{SUBSCRIPTIONS}.service": service.format(
            "VPS hop subscriptions",
            "Wants=network-online.target\nAfter=network-online.target",
            "User=vps-hop-sub\nGroup=vps-hop-sub\nUMask=0077\nStateDirectory=vps-hop-sub\n"
            "Environment=XDG_DATA_HOME=/var/lib/vps-hop-sub XDG_CONFIG_HOME=/var/lib/vps-hop-sub\n"
            f"ExecStart={runtime}/caddy run --adapter caddyfile --config {current}/Caddyfile\n"
            "Restart=on-failure\nRestartSec=2\n"
            "AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
            + SANDBOX,
        ),
        f"{CERT_SYNC}.service": (
            "[Unit]\nDescription=Sync Caddy IP certificate to VPS hop relay\n"
            f"[Service]\nType=oneshot\nExecStart={NODE} sync-cert\n"
        ),
        f"{CERT_SYNC}.path": (
            "[Unit]\nDescription=Watch Caddy IP certificate renewal\n"
            f"[Path]\nPathChanged={cert_path}\n"
            "[Install]\nWantedBy=multi-user.target\n"
        ),
    }


def load_release(source: Path) -> tuple[str, HopManifest]:
    raw = (source / "manifest.json").read_bytes()
    manifest = cast("HopManifest", json.loads(raw))
    if not {"relay.json", "Caddyfile", "vps-hop.nft", "syn.json"} <= manifest["files"].keys():
        raise ValueError("incomplete Hop release")
    for name, digest in manifest["files"].items():
        if (
            Path(name).is_absolute()
            or ".." in Path(name).parts
            or name == "manifest.json"
            or hashlib.sha256((source / name).read_bytes()).hexdigest() != digest
        ):
            raise ValueError(f"release file does not match the manifest: {name}")
    return hashlib.sha256(raw).hexdigest(), manifest


def register_users() -> None:
    atomic_write(Path("/etc/sysusers.d/vps-hop.conf"), SERVICE_USERS.encode(), mode=0o644)
    command("systemd-sysusers", "vps-hop.conf")


def validate(source: Path, root: Path, manifest: HopManifest) -> None:
    runtime = root / "runtime"
    with tempfile.TemporaryDirectory(prefix="vps-hop-check-") as scratch:
        directory = Path(scratch)
        relay_path = source / "relay.json"
        if manifest["needs_tls"]:
            # Check the complete relay config even on a node awaiting its first ACME certificate.
            # The synthetic key and certificate remain inside the validation directory.
            cert, key = directory / "check.crt", directory / "check.key"
            command(
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-subj",
                "/CN=vps-hop-check",
                "-days",
                "1",
                "-keyout",
                key,
                "-out",
                cert,
            )
            relay_path = directory / "relay.json"
            relay_path.write_bytes(
                (source / "relay.json")
                .read_bytes()
                .replace(b"/etc/vps-hop/tls/cert.pem", str(cert).encode())
                .replace(b"/etc/vps-hop/tls/key.pem", str(key).encode())
            )
        command(runtime / "sing-box", "check", "-c", relay_path)
        command(runtime / "vps-hop-syn", "-check", "-config", source / "syn.json")
        caddyfile = directory / "Caddyfile"
        caddyfile.write_bytes(
            (source / "Caddyfile")
            .read_bytes()
            .replace(b"/etc/vps-hop/current", str(source).encode())
        )
        env = os.environ | {"XDG_DATA_HOME": scratch, "XDG_CONFIG_HOME": scratch}
        command(
            runtime / "caddy", "validate", "--adapter", "caddyfile", "--config", caddyfile, env=env
        )
    command("nft", "-c", "-f", source / "vps-hop.nft")
    if (source / "host-ingress.nft").is_file():
        command("nft", "-c", "-f", source / "host-ingress.nft")


def install(source: Path, stage: Path, files: dict[str, str]) -> None:
    """Copy a release so each service reads only its own files."""
    stage.mkdir(mode=0o711, parents=True, exist_ok=True)
    for name in (*files, "manifest.json"):
        group = "vps-hop-relay" if name == "relay.json" else "vps-hop-sub"
        target = stage / name
        for parent in reversed(target.relative_to(stage).parents[:-1]):
            directory = stage / parent
            directory.mkdir(mode=0o750, exist_ok=True)
            shutil.chown(directory, "root", "vps-hop-sub")
        atomic_write(target, (source / name).read_bytes(), mode=0o640)
        shutil.chown(target, "root", group)


def point_current(root: Path, target: Path | None) -> None:
    current = root / "current"
    if target is None:
        current.unlink(missing_ok=True)
        return
    temporary = root / ".current"
    temporary.unlink(missing_ok=True)
    temporary.symlink_to(target, target_is_directory=True)
    os.replace(temporary, current)


def activate(root: Path, release: Path | None) -> None:
    command(
        "systemctl", "stop", f"{CERT_SYNC}.path", RELAY, SUBSCRIPTIONS, SYN, NETWORK, check=False
    )
    point_current(root, release)
    if release is None:
        command("nft", "destroy", "table", "inet", "vps_hop")
        command("systemctl", "disable", "--now", f"{CERT_SYNC}.path", check=False)
        command("systemctl", "disable", *SERVICES, check=False)
        return
    manifest = json.loads((release / "manifest.json").read_bytes())
    for filename, content in units(root, manifest["address"]).items():
        atomic_write(Path(f"/etc/systemd/system/{filename}"), content.encode(), mode=0o644)
    command("systemctl", "daemon-reload")
    command("systemctl", "enable", *SERVICES)
    command("systemctl", "start", SUBSCRIPTIONS)
    if manifest.get("needs_tls"):
        sync_cert(root, manifest["address"], wait=90)
        command("systemctl", "enable", "--now", f"{CERT_SYNC}.path")
    command("systemctl", "start", NETWORK, SYN, RELAY)
    for name in SERVICES:
        command("systemctl", "is-active", "--quiet", name)


def apply(source: Path, root: Path, seconds: int = 300) -> str:
    source, root = source.resolve(), root.resolve()
    release_id, manifest = load_release(source)
    if seconds <= 0:
        raise ValueError("rollback interval must be positive")
    with workspace_lock(root):
        pending = root / "pending.json"
        if pending.exists():
            raise ValueError("confirm or roll back the pending release first")
        register_users()
        validate(source, root, manifest)
        root.chmod(0o711)
        current = root / "current"
        previous = current.resolve().name if current.exists() else None
        stage = root / "releases" / release_id
        install(source, stage, manifest["files"])
        (root / "releases").chmod(0o711)
        command(
            "systemd-run",
            f"--unit={TIMER}",
            f"--on-active={seconds}s",
            "--timer-property=AccuracySec=1s",
            *NODE.split(),
            "rollback",
        )
        try:
            atomic_write(pending, json.dumps({"previous": previous}).encode())
            activate(root, stage)
        except (RuntimeError, OSError):
            if pending.exists():
                rollback_unlocked(root)
            else:
                command("systemctl", "stop", f"{TIMER}.timer", check=False)
            raise
    return release_id


def rollback_unlocked(root: Path) -> None:
    pending = root / "pending.json"
    previous = json.loads(pending.read_bytes())["previous"]
    activate(root, root / "releases" / previous if previous else None)
    pending.unlink()
    command("systemctl", "stop", f"{TIMER}.timer", check=False)


def rollback(root: Path) -> None:
    with workspace_lock(root):
        if (root / "pending.json").exists():
            rollback_unlocked(root)


def confirm(root: Path) -> None:
    with workspace_lock(root):
        pending = root / "pending.json"
        if not pending.exists():
            raise ValueError("there is no release awaiting confirmation")
        for name in SERVICES:
            command("systemctl", "is-active", "--quiet", name)
        keep = {(root / "current").resolve().name, json.loads(pending.read_bytes())["previous"]}
        command("systemctl", "stop", f"{TIMER}.timer")
        pending.unlink()
        for release in (root / "releases").iterdir():
            if release.name not in keep:
                shutil.rmtree(release)


def network(root: Path) -> None:
    command("nft", "-f", root / "current/vps-hop.nft")
    appearance.configure()


def harden_host(source: Path, root: Path) -> None:
    """Install portable SSH hardening, ingress nftables, and unattended-upgrade policy."""
    source, root = source.resolve(), root.resolve()
    load_release(source)
    sshd_source = source / "sshd-hardening.conf"
    if not sshd_source.is_file():
        raise ValueError("release does not include sshd-hardening.conf")
    sshd_target = Path("/etc/ssh/sshd_config.d/60-vps-hop-hardening.conf")
    sshd_target.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(sshd_target, sshd_source.read_bytes(), mode=0o644)
    try:
        command("sshd", "-t")
    except RuntimeError:
        sshd_target.unlink(missing_ok=True)
        raise
    if command("systemctl", "reload", "ssh", check=False).returncode != 0:
        command("systemctl", "reload", "sshd")

    ingress_source = source / "host-ingress.nft"
    if not ingress_source.is_file():
        raise ValueError("release does not include host-ingress.nft")
    command("nft", "-c", "-f", ingress_source)
    root.mkdir(mode=0o711, parents=True, exist_ok=True)
    ingress_target = root / "host-ingress.nft"
    atomic_write(ingress_target, ingress_source.read_bytes(), mode=0o640)
    unit = (
        "[Unit]\n"
        "Description=VPS hop host ingress firewall\n"
        "After=nftables.service\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        f"ExecStart=/usr/sbin/nft -f {ingress_target}\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    atomic_write(Path(f"/etc/systemd/system/{INGRESS}.service"), unit.encode(), mode=0o644)
    command("systemctl", "daemon-reload")
    command("systemctl", "enable", "--now", f"{INGRESS}.service")

    apt_dir = Path("/etc/apt/apt.conf.d")
    if apt_dir.is_dir():
        atomic_write(
            apt_dir / "51vps-hop-unattended",
            b'Unattended-Upgrade::Automatic-Reboot "false";\n',
            mode=0o644,
        )


def status(root: Path) -> dict[str, object]:
    current = root / "current"
    return {
        "active_release": current.resolve().name if current.exists() else None,
        "awaiting_confirmation": (root / "pending.json").exists(),
        "services": {
            name: command("systemctl", "is-active", name, check=False).stdout.decode().strip()
            for name in (*SERVICES, f"{CERT_SYNC}.path")
        },
    }
