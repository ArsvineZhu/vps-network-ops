"""Install a checked set of pinned executables on the node."""

import hashlib
import json
import os
import platform
from pathlib import Path

from .files import atomic_write, fsync_directory, workspace_lock

ARCHITECTURES = {"x86_64": "amd64", "aarch64": "arm64"}
EXECUTABLES = {"sing-box", "caddy", "vps-hop-syn"}


def install(source: Path, root: Path) -> str:
    raw = (source / "runtime.json").read_bytes()
    manifest = json.loads(raw)
    if manifest["arch"] != ARCHITECTURES.get(platform.machine()):
        raise ValueError("runtime architecture differs from this node")
    if set(manifest["files"]) != EXECUTABLES:
        raise ValueError("runtime must provide exactly sing-box, Caddy and vps-hop-syn")
    payload: dict[str, bytes] = {}
    for name, digest in manifest["files"].items():
        data = (source / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"runtime executable does not match its digest: {name}")
        payload[name] = data
    release = hashlib.sha256(raw).hexdigest()
    with workspace_lock(root):
        runtimes = root / "runtimes"
        runtimes.mkdir(mode=0o711, exist_ok=True)
        runtimes.chmod(0o711)
        stage = runtimes / release
        stage.mkdir(mode=0o755, parents=True, exist_ok=True)
        stage.chmod(0o755)
        for name, data in payload.items():
            atomic_write(stage / name, data, mode=0o755)
        atomic_write(stage / "runtime.json", raw, mode=0o644)
        temporary = root / ".runtime"
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(stage, target_is_directory=True)
        os.replace(temporary, root / "runtime")
        fsync_directory(root)
    return release
