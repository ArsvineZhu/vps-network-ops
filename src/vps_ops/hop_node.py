"""Apply relay hop releases on the node with a rollback timer and host hardening."""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import appearance
from .files import atomic_write, workspace_lock

NODE = "/usr/bin/python3 /usr/local/bin/vps-ops-node.pyz"
RELAY = "vps-hop-relay"
SUBSCRIPTIONS = "vps-hop-subscriptions"
NETWORK = "vps-hop-network"
SYN = "vps-hop-syn"
TIMER = "vps-hop-rollback"
SERVICES = (NETWORK, SYN, RELAY, SUBSCRIPTIONS)
PACKAGES = ("nftables", "unattended-upgrades", "needrestart", "libnetfilter-queue1")
FIREWALL = Path("/etc/nftables.d/vps-hop.nft")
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
HOST_FILES = {
    "/etc/sysctl.d/90-vps-hop.conf": """net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
""",
    "/etc/modules-load.d/vps-hop.conf": "tcp_bbr\n",
    "/etc/ssh/sshd_config.d/00-vps-hop.conf": """PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
MaxAuthTries 3
LoginGraceTime 20
AllowTcpForwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
PermitTunnel no
X11Forwarding no
""",
    "/etc/apt/apt.conf.d/20auto-upgrades": """APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
""",
    "/etc/apt/apt.conf.d/52vps-hop-unattended": """Unattended-Upgrade::Origins-Pattern {
        "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
        "origin=Debian,codename=${distro_codename}-updates";
        "origin=Debian,codename=${distro_codename},label=Debian";
};
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "now";
""",
    "/etc/needrestart/conf.d/50-vps-hop.conf": "$nrconf{restart} = 'a';\n",
    "/etc/nftables.conf": '#!/usr/sbin/nft -f\ninclude "/etc/nftables.d/*.nft"\n',
    "/etc/sysusers.d/vps-hop.conf": (
        'u vps-hop-relay - "VPS hop relay" /nonexistent /usr/sbin/nologin\n'
        'u vps-hop-sub - "VPS hop subscriptions" /nonexistent /usr/sbin/nologin\n'
    ),
}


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


def units(root: Path) -> dict[str, str]:
    runtime, current = root / "runtime", root / "current"
    service = "[Unit]\nDescription={}\n{}\n[Service]\n{}\n[Install]\nWantedBy=multi-user.target\n"
    after = f"Requires={NETWORK}.service {SYN}.service\nAfter={NETWORK}.service {SYN}.service"
    return {
        NETWORK: service.format(
            "VPS hop egress routes",
            "Wants=network-online.target\nAfter=network-online.target nftables.service",
            f"Type=oneshot\nRemainAfterExit=yes\nExecStart={NODE} hop network --root {root}",
        ),
        SYN: service.format(
            "VPS hop SYN layout",
            f"Requires={NETWORK}.service\nAfter={NETWORK}.service",
            f"Type=notify\nExecStart={NODE} syn\nRestart=on-failure",
        ),
        RELAY: service.format(
            "VPS hop relay",
            after,
            "User=vps-hop-relay\nGroup=vps-hop-relay\nUMask=0077\n"
            f"ExecStart={runtime}/sing-box run -c {current}/relay.json\n"
            "Restart=on-failure\nRestartSec=2\n"
            "AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW\n"
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW\n" + SANDBOX,
        ),
        SUBSCRIPTIONS: service.format(
            "VPS hop subscriptions",
            "Wants=network-online.target\nAfter=network-online.target",
            "User=vps-hop-sub\nGroup=vps-hop-sub\nUMask=0077\nStateDirectory=vps-hop-sub\n"
            "Environment=XDG_DATA_HOME=/var/lib/vps-hop-sub XDG_CONFIG_HOME=/var/lib/vps-hop-sub\n"
            f"ExecStart={runtime}/caddy run --adapter caddyfile --config {current}/Caddyfile\n"
            "Restart=on-failure\nRestartSec=2\n"
            "AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
            + SANDBOX,
        ),
    }


def load_release(source: Path) -> tuple[str, dict[str, str]]:
    raw = (source / "manifest.json").read_bytes()
    files: dict[str, str] = json.loads(raw)["files"]
    for name, digest in files.items():
        if (
            ".." in Path(name).parts
            or hashlib.sha256((source / name).read_bytes()).hexdigest() != digest
        ):
            raise ValueError(f"release file does not match the manifest: {name}")
    return hashlib.sha256(raw).hexdigest(), files


def prepare_host() -> None:
    missing = [
        name for name in PACKAGES if command("dpkg-query", "-W", name, check=False).returncode
    ]
    if missing:
        env = os.environ | {"DEBIAN_FRONTEND": "noninteractive"}
        command("apt-get", "install", "-y", "-q", *missing, env=env)
    for path, content in HOST_FILES.items():
        atomic_write(Path(path), content.encode(), mode=0o644)
    command("systemd-sysusers")
    command("sysctl", "-q", "--system")
    command("sshd", "-t")
    command("systemctl", "reload", "ssh")
    command("systemctl", "enable", "nftables.service")


def validate(source: Path, root: Path) -> None:
    runtime = root / "runtime"
    command(runtime / "sing-box", "check", "-c", source / "relay.json")
    with tempfile.TemporaryDirectory(prefix="vps-hop-check-") as scratch:
        caddyfile = Path(scratch) / "Caddyfile"
        caddyfile.write_bytes(
            (source / "Caddyfile")
            .read_bytes()
            .replace(f"{root}/current".encode(), str(source).encode())
        )
        env = os.environ | {"XDG_DATA_HOME": scratch, "XDG_CONFIG_HOME": scratch}
        command(
            runtime / "caddy", "validate", "--adapter", "caddyfile", "--config", caddyfile, env=env
        )
    command("nft", "-c", "-f", source / "vps-hop.nft")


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
    command("systemctl", "stop", RELAY, SUBSCRIPTIONS, SYN, NETWORK, check=False)
    point_current(root, release)
    if release is None:
        FIREWALL.unlink(missing_ok=True)
        command("nft", "destroy", "table", "inet", "vps_hop")
        command("systemctl", "disable", *SERVICES, check=False)
        return
    atomic_write(FIREWALL, (release / "vps-hop.nft").read_bytes(), mode=0o644)
    command("nft", "-f", FIREWALL)
    command("systemctl", "enable", *SERVICES)
    command("systemctl", "start", *SERVICES)
    for name in SERVICES:
        command("systemctl", "is-active", "--quiet", name)


def apply(source: Path, root: Path, seconds: int = 300) -> str:
    source, root = source.resolve(), root.resolve()
    release_id, files = load_release(source)
    with workspace_lock(root):
        pending = root / "pending.json"
        if pending.exists():
            raise ValueError("confirm or roll back the pending release first")
        prepare_host()
        validate(source, root)
        current = root / "current"
        previous = current.resolve().name if current.exists() else None
        stage = root / "releases" / release_id
        install(source, stage, files)
        root.chmod(0o711)
        (root / "releases").chmod(0o711)
        for name, unit in units(root).items():
            atomic_write(Path(f"/etc/systemd/system/{name}.service"), unit.encode(), mode=0o644)
        command("systemctl", "daemon-reload")
        atomic_write(pending, json.dumps({"previous": previous, "candidate": release_id}).encode())
        command(
            "systemd-run",
            f"--unit={TIMER}",
            f"--on-active={seconds}s",
            *NODE.split(),
            "hop",
            "rollback",
            "--root",
            str(root),
        )
        try:
            activate(root, stage)
        except (RuntimeError, OSError):
            rollback_unlocked(root)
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
        for name in SERVICES:
            command("systemctl", "is-active", "--quiet", name)
        command("systemctl", "stop", f"{TIMER}.timer")
        pending = root / "pending.json"
        keep = {(root / "current").resolve().name, json.loads(pending.read_bytes())["previous"]}
        for release in (root / "releases").iterdir():
            if release.name not in keep:
                shutil.rmtree(release)
        pending.unlink()


def network() -> None:
    appearance.configure(appearance.APPEARANCES.values())


def status(root: Path) -> dict[str, object]:
    current = root / "current"
    return {
        "active_release": current.resolve().name if current.exists() else None,
        "awaiting_confirmation": (root / "pending.json").exists(),
        "services": {
            name: command("systemctl", "is-active", name, check=False).stdout.decode().strip()
            for name in SERVICES
        },
    }
