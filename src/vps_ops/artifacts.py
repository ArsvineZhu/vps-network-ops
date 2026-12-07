"""Assemble offline runtime packages from digest-pinned official archives."""

import gzip
import hashlib
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import TypedDict

import yaml

from .files import canonical_json

RUNTIME = ("sing-box", "caddy", "vps-hop-syn")


class Artifact(TypedDict):
    url: str
    sha256: str


class Component(TypedDict):
    version: str
    checksum_source: str
    artifacts: dict[str, Artifact]


def executable(archive: Path, name: str) -> bytes:
    if archive.name.endswith(".tar.gz"):
        with tarfile.open(archive) as bundle:
            member = next(item for item in bundle.getmembers() if item.name.split("/")[-1] == name)
            stream = bundle.extractfile(member)
            if stream is None:
                raise ValueError(f"{archive.name} has no {name} executable")
            return stream.read()
    if archive.suffix == ".gz":
        with gzip.open(archive, "rb") as stream:
            return stream.read()
    return archive.read_bytes()


def download(url: str, target: Path) -> None:
    subprocess.run(
        ["curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https"]
        + ["--retry", "2", "--max-time", "180", "--output", str(target), url],
        check=True,
        timeout=600,
    )


def package(arch: str, cache: Path | None) -> dict[str, bytes]:
    components: dict[str, Component] = yaml.safe_load(Path("artifacts.lock.yaml").read_bytes())[
        "components"
    ]
    result: dict[str, bytes] = {}
    versions: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="vps-ops-artifacts-") as temp:
        for name in RUNTIME[:2]:
            component = components[name]
            artifact = component["artifacts"][arch]
            archive = Path(temp) / artifact["url"].rsplit("/", 1)[-1]
            cached = cache / archive.name if cache else None
            if cached is not None and cached.is_file():
                shutil.copyfile(cached, archive)
            else:
                download(artifact["url"], archive)
            with archive.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != artifact["sha256"]:
                    raise ValueError(f"upstream archive digest mismatch: {name}")
            result[name] = executable(archive, name)
            versions[name] = component["version"]
        syn = Path(temp) / "vps-hop-syn"
        env = os.environ | {"GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0"}
        subprocess.run(
            [
                "go",
                "-C",
                "dataplane",
                "build",
                "-mod=readonly",
                "-trimpath",
                "-o",
                str(syn),
                "./cmd/vps-hop-syn",
            ],
            env=env,
            check=True,
            timeout=300,
        )
        result[syn.name] = syn.read_bytes()
    files = {name: hashlib.sha256(value).hexdigest() for name, value in result.items()}
    manifest = {"arch": arch, "versions": versions, "files": files}
    return result | {"runtime.json": canonical_json(manifest)}
