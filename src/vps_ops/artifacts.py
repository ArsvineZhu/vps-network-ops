"""Assemble offline runtime packages from digest-pinned official archives."""

import gzip
import hashlib
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from .files import canonical_json, object_fields


def executable(source: Path, name: str) -> bytes:
    if name == "mihomo":
        with gzip.open(source, "rb") as stream:
            return stream.read()
    if name == "caddy":
        with tarfile.open(source) as archive:
            member = archive.extractfile("caddy")
            if member is None:
                raise ValueError("Caddy archive is missing its executable")
            return member.read()
    return source.read_bytes()


def package(lock_path: Path, arch: str, cache: Path | None, hysteria: bool) -> dict[str, bytes]:
    lock = object_fields(yaml.safe_load(lock_path.read_bytes()), "artifact lock")
    components = object_fields(lock.get("components"), "locked components")
    names = ("mihomo", "caddy", "hysteria") if hysteria else ("mihomo", "caddy")
    result: dict[str, bytes] = {}
    versions: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="vps-ops-artifacts-") as temp:
        for name in names:
            component = object_fields(components.get(name), name)
            artifacts = object_fields(component.get("artifacts"), f"{name} artifacts")
            entry = object_fields(artifacts.get(arch), f"{name} {arch} artifact")
            url, expected_digest, version = (
                entry.get("url"),
                entry.get("sha256"),
                component.get("version"),
            )
            if (
                not isinstance(url, str)
                or not isinstance(expected_digest, str)
                or not isinstance(version, str)
            ):
                raise ValueError(f"missing URL, SHA-256 or version for {name} {arch}")
            parsed = urlsplit(url)
            if parsed.scheme != "https" or parsed.netloc != "github.com":
                raise ValueError(f"expected an official GitHub release URL for {name}")
            filename = parsed.path.rsplit("/", 1)[-1]
            if filename in {"", ".", ".."} or "\\" in filename:
                raise ValueError(f"invalid upstream archive name: {name}")
            archive = Path(temp) / filename
            cached = cache / filename if cache else None
            if cached is not None and cached.is_file():
                shutil.copyfile(cached, archive)
            else:
                attempt = subprocess.run(
                    [
                        "curl",
                        "--fail",
                        "--silent",
                        "--show-error",
                        "--location",
                        "--proto",
                        "=https",
                        "--proto-redir",
                        "=https",
                        "--connect-timeout",
                        "10",
                        "--max-time",
                        "110",
                        "--retry",
                        "2",
                        "--output",
                        str(archive),
                        url,
                    ],
                    timeout=200,
                    check=False,
                )
                if attempt.returncode:
                    raise RuntimeError(f"could not download {name} release")
            with archive.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if digest != expected_digest:
                raise ValueError(f"upstream archive digest mismatch: {name}")
            result[name] = executable(archive, name)
            versions[name] = version
    return result | {
        "runtime.json": canonical_json(
            {
                "arch": arch,
                "versions": versions,
                "files": {
                    name: hashlib.sha256(value).hexdigest() for name, value in result.items()
                },
            }
        )
    }
