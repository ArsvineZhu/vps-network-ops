"""Install a checked, private set of VPS-OPS executables on the node."""

import hashlib
import json
import os
import platform
from pathlib import Path

from .files import atomic_write, fsync_directory, object_fields, workspace_lock

ARCHITECTURES = {"x86_64": "amd64", "aarch64": "arm64"}
REQUIRED = {"mihomo", "caddy"}
SUPPORTED = REQUIRED | {"hysteria"}


def install(source: Path, root: Path) -> str:
    raw = (source / "runtime.json").read_bytes()
    manifest = object_fields(json.loads(raw), "runtime manifest")
    arch = manifest.get("arch")
    if (
        platform.system() != "Linux"
        or not isinstance(arch, str)
        or arch != ARCHITECTURES.get(platform.machine())
    ):
        raise ValueError("runtime architecture differs from this Linux node")
    files = object_fields(manifest.get("files"), "runtime executable digests")
    if not REQUIRED <= files.keys() <= SUPPORTED:
        raise ValueError("runtime manifest is missing its required executables")
    payload: dict[str, bytes] = {}
    for name, digest in files.items():
        path = source / name
        if path.is_symlink():
            raise ValueError(f"runtime executable may not be a symlink: {name}")
        data = path.read_bytes()
        if (
            not isinstance(digest, str)
            or not data.startswith(b"\x7fELF")
            or hashlib.sha256(data).hexdigest() != digest
        ):
            raise ValueError(f"invalid runtime executable: {name}")
        payload[name] = data

    release = hashlib.sha256(raw).hexdigest()
    with workspace_lock(root):
        stage = root / "runtimes" / release
        stage.mkdir(mode=0o700, parents=True, exist_ok=True)
        for name, data in payload.items():
            atomic_write(stage / name, data, mode=0o755)
        atomic_write(stage / "runtime.json", raw)
        current = root / "runtime"
        if current.exists() and not current.is_symlink():
            raise ValueError("runtime path is not a project-owned symlink")
        temporary = root / ".new-runtime"
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(stage, target_is_directory=True)
        os.replace(temporary, current)
        fsync_directory(root)
    return release
