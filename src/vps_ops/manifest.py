"""Validation at the boundary between the controller and the node release."""

import hashlib
import json
import re
from ipaddress import IPv4Address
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
    domain: str
    ipv6: Literal["unavailable"]
    backend: Literal["mihomo", "official"]
    install_root: str
    hy2_auth_port: int | None
    revoked_marks: list[int]
    listeners: list[Listener]
    files: dict[str, str]
    packet_vpn: NotRequired[PacketMode]


def sequence(value: object) -> list[object]:
    if not isinstance(value, list):
        raise ValueError("expected a list in the release manifest")
    return cast(list[object], value)


def string(value: object, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"release requires {name}")
    return value


def number(value: object, low: int, high: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise ValueError("release integer falls outside its allowed range")
    return value


def parse_listener(entry: object) -> Listener:
    raw_protocol, address, port = sequence(entry)
    if raw_protocol == "tcp":
        protocol: Literal["tcp", "udp"] = "tcp"
    elif raw_protocol == "udp":
        protocol = "udp"
    else:
        raise ValueError("invalid listener protocol")
    return protocol, str(IPv4Address(string(address, "listener address"))), number(port, 1, 65535)


def parse_packet(value: object) -> PacketMode:
    info = object_fields(value, "OpenVPN metadata")
    interface, dco = info.get("interface"), info.get("dco")
    if not isinstance(interface, str) or not re.fullmatch(r"[a-z0-9-]{1,15}", interface):
        raise ValueError("invalid OpenVPN interface")
    if not isinstance(dco, bool):
        raise ValueError("original-packet release requires an explicit DCO selection")
    return {"interface": interface, "dco": dco}


def load_bundle(source: Path) -> tuple[str, ReleaseManifest]:
    raw = (source / "manifest.json").read_bytes()
    parsed = object_fields(json.loads(raw), "release manifest")
    if parsed.get("ipv6") != "unavailable":
        raise ValueError("only the IPv4-only node contract is implemented")
    if parsed.get("backend") == "mihomo":
        backend: Literal["mihomo", "official"] = "mihomo"
    elif parsed.get("backend") == "official":
        backend = "official"
    else:
        raise ValueError("unknown HY2 backend")
    required = {
        "mihomo.yaml",
        "Caddyfile",
        "xray.json",
        "server.nft",
        "tls/key.pem",
        "tls/fullchain.pem",
    }
    if backend == "official":
        required |= {"hysteria.yaml", "hy2-auth.json"}
    entries = object_fields(parsed.get("files"), "release files")
    has_openvpn = "openvpn/server.conf" in entries
    if has_openvpn != ("packet_vpn" in parsed):
        raise ValueError("incomplete original-packet release")
    if has_openvpn:
        required |= {
            f"openvpn/{name}"
            for name in ("ca.pem", "server.pem", "server.key", "tls-crypt-v2.key", "crl.pem")
        }
    if not required <= entries.keys():
        raise ValueError("incomplete release")
    files: dict[str, str] = {}
    for name, digest in entries.items():
        relative = PurePosixPath(name)
        if (
            relative.is_absolute()
            or ".." in relative.parts
            or relative.as_posix() != name
            or name == "."
            or not re.fullmatch(r"[a-zA-Z0-9_./-]+", name)
        ):
            raise ValueError("invalid release path")
        path = source.joinpath(*relative.parts)
        if (
            any(p.is_symlink() for p in path.parents if p.is_relative_to(source))
            or path.is_symlink()
        ):
            raise ValueError("symlinks are not valid release materials")
        if not isinstance(digest, str) or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("release file digest mismatch")
        files[name] = digest
    listeners = [parse_listener(entry) for entry in sequence(parsed.get("listeners"))]
    if not listeners or len(set(listeners)) != len(listeners):
        raise ValueError("release listener inventory is empty or has duplicates")
    auth = parsed.get("hy2_auth_port")
    manifest: ReleaseManifest = {
        "node": string(parsed.get("node"), "node name"),
        "address": str(IPv4Address(string(parsed.get("address"), "node address"))),
        "domain": string(parsed.get("domain"), "domain"),
        "ipv6": "unavailable",
        "backend": backend,
        "install_root": string(parsed.get("install_root"), "install path"),
        "hy2_auth_port": None if auth is None else number(auth, 1, 65535),
        "revoked_marks": [
            number(mark, 2048, 65535) for mark in sequence(parsed.get("revoked_marks"))
        ],
        "listeners": listeners,
        "files": files,
    }
    if has_openvpn:
        manifest["packet_vpn"] = parse_packet(parsed["packet_vpn"])
    return hashlib.sha256(raw).hexdigest(), manifest
