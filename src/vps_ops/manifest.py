"""Load and verify a node release manifest."""

import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Literal, NotRequired, TypedDict, cast

from .files import object_fields

type Listener = tuple[Literal["tcp", "udp"], str, int]


class PacketMode(TypedDict):
    interface: str
    dco: bool


class ReleaseManifest(TypedDict):
    node: str
    address: str
    backend: Literal["mihomo", "official"]
    install_root: str
    hy2_auth_port: int | None
    revoked_marks: list[int]
    listeners: list[Listener]
    files: dict[str, str]
    packet_vpn: NotRequired[PacketMode]


def load_bundle(source: Path) -> tuple[str, ReleaseManifest]:
    raw = (source / "manifest.json").read_bytes()
    parsed = object_fields(json.loads(raw), "release manifest")
    backend = parsed.get("backend")
    if backend not in ("mihomo", "official"):
        raise ValueError("unknown HY2 backend")
    files = object_fields(parsed.get("files"), "release files")
    verified: dict[str, str] = {}
    for name, digest in files.items():
        relative = PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts or not isinstance(digest, str):
            raise ValueError(f"invalid release file entry: {name}")
        path = source.joinpath(*relative.parts)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"release file digest mismatch: {name}")
        verified[name] = digest
    raw_listeners = parsed.get("listeners")
    if not isinstance(raw_listeners, list):
        raise ValueError("release listeners must be a list")
    listeners: list[Listener] = []
    for entry in cast("list[object]", raw_listeners):
        if not isinstance(entry, list):
            raise ValueError("invalid listener entry")
        items = cast("list[object]", entry)
        if len(items) != 3:
            raise ValueError("invalid listener entry")
        proto, addr, port = items
        if proto not in ("tcp", "udp") or not isinstance(addr, str) or not isinstance(port, int):
            raise ValueError("invalid listener entry")
        listeners.append((proto, addr, port))
    raw_revoked = parsed.get("revoked_marks", [])
    if not isinstance(raw_revoked, list) or not all(
        isinstance(m, int) for m in cast("list[object]", raw_revoked)
    ):
        raise ValueError("invalid revoked_marks")
    auth_port = parsed.get("hy2_auth_port")
    manifest: ReleaseManifest = {
        "node": str(parsed["node"]),
        "address": str(parsed["address"]),
        "backend": backend,
        "install_root": str(parsed["install_root"]),
        "hy2_auth_port": auth_port if isinstance(auth_port, int) else None,
        "revoked_marks": cast("list[int]", raw_revoked),
        "listeners": listeners,
        "files": verified,
    }
    if "packet_vpn" in parsed:
        pkt = object_fields(parsed["packet_vpn"], "packet_vpn")
        manifest["packet_vpn"] = {
            "interface": str(pkt["interface"]),
            "dco": bool(pkt["dco"]),
        }
    return hashlib.sha256(raw).hexdigest(), manifest
