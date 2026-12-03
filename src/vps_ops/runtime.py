"""Install a checked set of pinned executables on the node."""

import hashlib
import json
import os
import platform
from pathlib import Path

from .files import atomic_write, fsync_directory, workspace_lock

ARCHITECTURES = {"x86_64": "amd64", "aarch64": "arm64"}


def install(source: Path, root: Path) -> str:
    raw = (source / "runtime.json").read_bytes()
    manifest = json.loads(raw)
    if manifest["arch"] != ARCHITECTURES.get(platform.machine()):
        raise ValueError("runtime architecture differs from this node")
    payload: dict[str, bytes] = {}
    for name, digest in manifest["files"].items():
        data = (source / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"runtime executable does not match its digest: {name}")
        payload[name] = data
    release = hashlib.sha256(raw).hexdigest()
    with workspace_lock(root):
        stage = root / "runtimes" / release
        stage.mkdir(mode=0o755, parents=True, exist_ok=True)
        for name, data in payload.items():
            atomic_write(stage / name, data, mode=0o755)
        atomic_write(stage / "runtime.json", raw, mode=0o644)
        temporary = root / ".runtime"
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(stage, target_is_directory=True)
        os.replace(temporary, root / "runtime")
        fsync_directory(root)
    return release
