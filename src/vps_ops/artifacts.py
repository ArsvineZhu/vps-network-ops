"""Locked official artifacts; downloads are streamed and verified before publication."""

import hashlib
import os
import re
import tempfile
import urllib.request
from pathlib import Path

import yaml

from .files import fsync_directory


def load_lock(path: Path) -> dict:
    document = yaml.safe_load(path.read_text())
    entries = document.get("components", {})
    for name in ("sing-box", "caddy", "acme.sh", "tailscale", "restic"):
        component = entries.get(name)
        if not component or not component.get("version") or not component.get("artifacts"):
            raise ValueError(f"Missing artifact lock for {name}")
        for artifact in component["artifacts"].values():
            if not artifact["url"].startswith("https://") or "/latest" in artifact["url"]:
                raise ValueError(f"Unpinned artifact URL for {name}")
            if not re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"]):
                raise ValueError(f"Invalid SHA256 lock for {name}")
    return entries


def download_artifact(entry: dict, destination: Path) -> Path:
    if destination.exists():
        with destination.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() == entry["sha256"]:
                return destination
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".download-", dir=destination.parent)
    temporary = Path(name)
    digest = hashlib.sha256()
    try:
        request = urllib.request.Request(entry["url"], headers={"User-Agent": "vps-network-ops"})
        with os.fdopen(fd, "wb") as output, urllib.request.urlopen(request, timeout=60) as response:
            while chunk := response.read(1024 * 1024):
                digest.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        if digest.hexdigest() != entry["sha256"]:
            raise ValueError("Official artifact checksum mismatch")
        os.replace(temporary, destination)
        fsync_directory(destination.parent)
        return destination
    finally:
        temporary.unlink(missing_ok=True)
