"""Validate a sealed release, publish active copies and reconcile services."""

import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path, PurePosixPath

from ..files import atomic_write, canonical_json, fsync_directory
from . import host, kernel, quota
from .release import validate_index

DIGEST = re.compile(r"[a-f0-9]{64}")
NODE = re.compile(r"[a-z][a-z0-9-]{0,31}")
CONTROL_FILES = {"manifest.json", "device-index.json"}
HEALTH = {
    "ssh_admin",
    "service_state",
    "subscription",
    "proxy_path",
    "native_dns",
    "wireguard_path",
    "udp_relay",
}


def target_for(kind, filename, generation):
    etc = kernel.ETC
    if kind == "systemd" and filename.startswith("systemd/"):
        unit = filename.removeprefix("systemd/")
        if unit in kernel.UNITS:
            return Path("/etc/systemd/system", unit)
    if kind == "static":
        if filename == "cover/index.html":
            return Path("/srv/vps-cover/index.html")
        if filename.startswith("subscriptions/"):
            return (
                kernel.SUBSCRIPTIONS
                / "releases"
                / generation
                / filename.removeprefix("subscriptions/")
            )
        for source, destination in (
            ("tailscale/settings.json", "tailscale.json"),
            ("tcp/win.nft", "tcp/win.nft"),
            ("tcp/apple.nft", "tcp/apple.nft"),
            ("tcp/win.json", "tcp/win.json"),
            ("tcp/apple.json", "tcp/apple.json"),
            ("access/fail2ban.json", "access/fail2ban.json"),
            (quota.SETTINGS, quota.SETTINGS),
        ):
            if filename == source:
                return etc / destination
    if kind == "singbox" and re.fullmatch(r"singbox/(public|transit|win|apple)\.json", filename):
        return etc / filename
    if kind == "caddy" and re.fullmatch(r"caddy/(cover|sub)\.json", filename):
        return etc / filename
    if kind == "wireguard-model" and re.fullmatch(
        r"wireguard/(clients|wg-eg([1-9]|[12][0-9]|3[0-2]))-model\.json", filename
    ):
        return etc / filename
    if kind == "nft" and re.fullmatch(r"network/(guard|nat4|nat6|tproxy)\.nft", filename):
        return etc / filename
    if kind == "route-plan" and filename == "network/routes.json":
        return etc / filename
    raise ValueError("Release file has no managed target")


def _regular(directory, relative):
    path = directory
    for part in PurePosixPath(relative).parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("Release contains a symbolic link")
    if not path.is_file():
        raise ValueError("Release file is missing or not a regular file")
    return path.read_bytes()


def read_release(directory):
    if not directory.is_dir() or directory.is_symlink():
        raise ValueError("Release directory is missing or unsafe")
    manifest, index = (
        json.loads(_regular(directory, name)) for name in ("manifest.json", "device-index.json")
    )
    generation = manifest["generation"]
    if (
        set(manifest)
        != {
            "node_id",
            "generation",
            "input_digest",
            "security_epoch",
            "previous_generation",
            "device_index_file",
            "binary_versions",
            "files",
            "network_objects",
            "health_checks",
        }
        or not DIGEST.fullmatch(generation)
        or not DIGEST.fullmatch(manifest["input_digest"])
        or not NODE.fullmatch(manifest["node_id"])
        or type(manifest["security_epoch"]) is not int
        or manifest["security_epoch"] < 0
        or manifest["device_index_file"] != "device-index.json"
        or not set(manifest["health_checks"]) <= HEALTH
        or not set(manifest["binary_versions"]) <= kernel.VERSIONS.keys()
    ):
        raise ValueError("Invalid release manifest")
    files, targets = {}, set()
    for entry in manifest["files"]:
        relative = entry["path"]
        path = PurePosixPath(relative)
        if (
            relative in CONTROL_FILES
            or path.is_absolute()
            or ".." in path.parts
            or "\\" in relative
            or str(path) != relative
            or relative in files
        ):
            raise ValueError("Invalid or duplicate release file path")
        target = target_for(entry["kind"], relative, generation)
        if target.as_posix() != entry["target"] or target in targets:
            raise ValueError("Invalid or duplicate release file target")
        targets.add(target)
        if (
            entry["owner"] != "root"
            or entry["group"] not in kernel.GROUPS
            or not set(entry["consumers"]) <= kernel.UNITS
            or entry["mode"] not in {"0600", "0640", "0644"}
            or entry["secret"]
            and entry["mode"] == "0644"
        ):
            raise ValueError("Unexpected permissions or service consumer")
        content = _regular(directory, relative)
        if hashlib.sha256(content).hexdigest() != entry["sha256"]:
            raise ValueError("Release content does not match its manifest")
        files[relative] = content
    if "network/guard.nft" not in files or "network/routes.json" not in files:
        raise ValueError("Release is missing its host security policy")
    validate_index(index, files)
    return manifest, index, files


def store_release(root, payload):
    manifest, index, files = payload
    parent = root / "releases"
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    generation = manifest["generation"]
    destination = parent / generation
    if destination.exists():
        existing = read_release(destination)
        if existing[0]["node_id"] != manifest["node_id"] or existing[1:] != (index, files):
            raise ValueError("Release generation disagrees with existing content")
        return destination
    temporary = Path(tempfile.mkdtemp(prefix=".", dir=parent))
    try:
        atomic_write(temporary / "manifest.json", canonical_json(manifest))
        atomic_write(temporary / "device-index.json", canonical_json(index))
        for filename, content in files.items():
            atomic_write(temporary / filename, content)
        os.replace(temporary, destination)
        fsync_directory(parent)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)
    return destination


def validate_components(directory, payload):
    manifest, _, files = payload
    versions = manifest["binary_versions"]
    kernel.prepare_binaries(versions)
    host.validate_settings(files)
    quota.settings(files)
    for entry in manifest["files"]:
        filename = entry["path"]
        path = directory / filename
        if entry["kind"] == "singbox":
            kernel.run(
                [str(kernel.binary("sing-box", versions["sing-box"])), "check", "-c", str(path)]
            )
        elif entry["kind"] == "caddy":
            kernel.run(
                [str(kernel.binary("caddy", versions["caddy"])), "validate", "--config", str(path)]
            )
        elif entry["kind"] == "wireguard-model":
            kernel.wireguard_ini(json.loads(files[filename]))
        elif entry["kind"] == "route-plan":
            kernel.validate_routes(json.loads(files[filename]), files)
    kernel.replace_tables(kernel.nft_documents(files), kernel.TABLES, validate=True)


def _subscription_file(name):
    return name == "caddy/sub.json" or name.startswith("subscriptions/")


def subscription_only(new, old):
    def protected(payload):
        manifest, _, files = payload
        return {
            entry["path"]: (entry, files[entry["path"]])
            for entry in manifest["files"]
            if not _subscription_file(entry["path"])
        }

    return (
        "caddy/sub.json" in new[2]
        and "caddy/sub.json" in old[2]
        and new[0]["binary_versions"] == old[0]["binary_versions"]
        and protected(new) == protected(old)
    )


def write_active(payload, *, subscription_only=False):
    manifest, _, files = payload
    subscription_files = any(name.startswith("subscriptions/") for name in files)
    if subscription_files or "caddy/sub.json" in files:
        for directory in (
            kernel.SUBSCRIPTIONS,
            kernel.SUBSCRIPTIONS / "releases",
            kernel.SUBSCRIPTIONS / "releases" / manifest["generation"],
        ):
            directory.mkdir(mode=0o750, parents=True, exist_ok=True)
            kernel.set_owner(directory, "vps-sub")
    for entry in manifest["files"]:
        if subscription_only and not _subscription_file(entry["path"]):
            continue
        target = Path(entry["target"])
        if any(parent.is_symlink() for parent in target.parents):
            raise ValueError("Managed target has a symbolic-link ancestor")
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        path = entry["path"]
        data = quota.subscription_bytes(files) if path == quota.SUB_CONFIG else files[path]
        if not target.exists() or target.read_bytes() != data:
            atomic_write(target, data, int(entry["mode"], 8))
        target.chmod(int(entry["mode"], 8))
        kernel.set_owner(target, entry["group"])
    if "caddy/sub.json" in files:
        kernel.replace_link(kernel.SUBSCRIPTIONS / "current", f"releases/{manifest['generation']}")


def remove_inactive(new_manifest, old_manifest):
    old_targets = {Path(entry["target"]) for entry in old_manifest["files"]}
    new_targets = {Path(entry["target"]) for entry in new_manifest["files"]}
    for target in old_targets - new_targets:
        if not target.is_relative_to(kernel.SUBSCRIPTIONS / "releases"):
            target.unlink(missing_ok=True)
    if not any(entry["path"] == "caddy/sub.json" for entry in new_manifest["files"]):
        (kernel.SUBSCRIPTIONS / "current").unlink(missing_ok=True)


def configure_tailscale(files):
    if "tailscale/settings.json" not in files:
        return
    import tempfile

    settings = json.loads(files["tailscale/settings.json"])
    tailscale = str(kernel.binary("tailscale", "current"))
    socket = "--socket=/run/tailscale/tailscaled.sock"
    state = kernel.run([tailscale, socket, "status", "--json"], check=False)
    flags = [
        "--accept-routes=false",
        "--accept-dns=false",
        "--netfilter-mode=on",
        "--advertise-exit-node=" + ("true" if settings["advertise_exit_node"] else "false"),
    ]
    if settings.get("tag"):
        if not re.fullmatch(r"tag:[A-Za-z][A-Za-z0-9-]*", settings["tag"]):
            raise ValueError("Invalid advertised Tailscale tag")
        flags.append("--advertise-tags=" + settings["tag"])
    if state.stdout and json.loads(state.stdout).get("BackendState") == "Running":
        # netfilter mode is set via up, while other options can be applied independently.
        kernel.run([tailscale, socket, "up", "--reset", *flags], timeout=15)
        return
    credential = settings.get("auth_key")
    with tempfile.NamedTemporaryFile(prefix=".tailscale-", dir="/run", mode="w") as key_file:
        if credential:
            key_file.write(credential)
            key_file.flush()
            flags.append("--auth-key=file:" + key_file.name)
        kernel.run(
            [tailscale, socket, "up", "--timeout=5s", "--reset", *flags], check=False, timeout=10
        )


def apply_release(payload, previous, *, boot=False, subscription_only=False):
    manifest, _, files = payload
    old_manifest, _, old_files = previous
    units = kernel.services(manifest, files)
    old_units = kernel.services(old_manifest, old_files)
    if not subscription_only:
        if not boot:
            kernel.stop_protected()
        kernel.deactivate_units(old_units - units, boot=boot)
        kernel.select_binaries(manifest["binary_versions"], old_manifest["binary_versions"])
    write_active(payload, subscription_only=subscription_only)
    remove_inactive(manifest, old_manifest)
    if not subscription_only:
        kernel.apply_network(files, old_files, boot=boot)
        quota.reconcile(files, old_files, boot=boot)
        host.reconcile(files, old_files, boot=boot)
    kernel.start_units(units, subscription_only=subscription_only, boot=boot)
    if not boot and not subscription_only:
        configure_tailscale(files)
    return units & {"vps-sub.service"} if subscription_only else units
