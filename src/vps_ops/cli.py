"""VPS-OPS controller commands."""

import argparse
import json
import sys
from pathlib import Path

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.x509 import ExtensionNotFound
from pydantic import ValidationError

from . import openvpn, rescue, rules, shadowrocket
from .bundle import compile_bundle, dump_yaml, write_bundle
from .clients import mihomo_profile, shadowrocket_subscription
from .files import atomic_write
from .fleet import Fleet, Material
from .workspace import DEFAULT_WORKSPACE, Workspace, verify_tls


class Arguments(argparse.Namespace):
    command: str
    operation: str
    workspace: Path
    vault_password_file: Path | None
    fleet: Path
    certificate: Path
    tls_key: Path
    reality_key: Path
    id: str
    platform: str
    openvpn: bool
    format: str
    output: Path
    rules: Path | None
    install_root: str
    mihomo_lock: Path | None
    shadowrocket_lock: Path | None
    lock: Path
    arch: str
    cache: Path | None
    hysteria: bool
    spec: Path
    pki: Path
    authorized_key: Path
    host_key: Path
    bundle: Path
    rollback_seconds: int
    root: Path


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="vps-ops")
    root.add_argument("--workspace", type=Path, default=DEFAULT_WORKSPACE)
    root.add_argument("--vault-password-file", type=Path)
    commands = root.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init")
    init.add_argument("--fleet", type=Path, required=True)
    init.add_argument("--certificate", type=Path, required=True)
    init.add_argument("--tls-key", type=Path, required=True)
    init.add_argument("--reality-key", type=Path, required=True)
    device = commands.add_parser("device").add_subparsers(dest="operation", required=True)
    add = device.add_parser("add")
    add.add_argument("id")
    add.add_argument("--platform", required=True, choices=["windows", "ios", "android"])
    add.add_argument("--openvpn", action="store_true")
    enroll_openvpn = device.add_parser("openvpn")
    enroll_openvpn.add_argument("id")
    revoke = device.add_parser("revoke")
    revoke.add_argument("id")
    export = device.add_parser("export")
    export.add_argument("id")
    export.add_argument(
        "--format",
        choices=["mihomo", "shadowrocket", "shadowrocket-config", "openvpn"],
        required=True,
    )
    export.add_argument("--output", type=Path, required=True)
    export.add_argument("--rules", type=Path)
    build = commands.add_parser("build")
    build.add_argument("--output", type=Path, required=True)
    build.add_argument("--install-root", default="/etc/vps-ops/current")
    build.add_argument("--rules", type=Path)
    rule_refresh = commands.add_parser("rules").add_subparsers(dest="operation", required=True)
    rule_refresh = rule_refresh.add_parser("refresh")
    rule_refresh.add_argument("--mihomo-lock", type=Path)
    rule_refresh.add_argument("--shadowrocket-lock", type=Path)
    rule_refresh.add_argument("--output", type=Path, required=True)
    commands.add_parser("status")
    package = commands.add_parser("package-node")
    package.add_argument("--output", type=Path, required=True)
    runtime = commands.add_parser("package-runtime")
    runtime.add_argument("--lock", type=Path, default=Path("artifacts.lock.yaml"))
    runtime.add_argument("--arch", choices=("amd64", "arm64"), required=True)
    runtime.add_argument("--cache", type=Path)
    runtime.add_argument("--hysteria", action="store_true")
    runtime.add_argument("--output", type=Path, required=True)
    rescue_build = commands.add_parser("rescue").add_subparsers(dest="operation", required=True)
    rescue_build = rescue_build.add_parser("build")
    for path in ("fleet", "spec", "pki", "authorized-key", "host-key", "output"):
        rescue_build.add_argument(f"--{path}", type=Path, required=True)
    node_apply = commands.add_parser("apply")
    node_apply.add_argument("--bundle", type=Path, required=True)
    node_apply.add_argument("--rollback-seconds", type=int, default=300)
    node_apply.add_argument("--root", type=Path, default=Path("/etc/vps-ops"))
    for name in ("confirm", "rollback", "hy2-auth", "prepare-network"):
        commands.add_parser(name).add_argument("--root", type=Path, default=Path("/etc/vps-ops"))
    return root


def run(args: Arguments) -> None:
    if args.command == "rules":
        write_bundle(args.output, rules.refresh(args.mihomo_lock, args.shadowrocket_lock))
        return
    if args.command == "rescue":
        fleet = Fleet.model_validate(yaml.safe_load(args.fleet.read_bytes()))
        settings = rescue.RescueSettings.model_validate(yaml.safe_load(args.spec.read_bytes()))
        payload = rescue.compile_rescue(
            fleet, settings, args.pki, args.authorized_key, args.host_key
        )
        write_bundle(args.output, payload)
        return
    if args.command == "package-node":
        from .node_package import build_node

        build_node(args.output)
        return
    if args.command == "package-runtime":
        from .artifacts import package

        write_bundle(args.output, package(args.lock, args.arch, args.cache, args.hysteria))
        return
    if args.command in {"apply", "confirm", "rollback", "hy2-auth", "prepare-network"}:
        from . import deployment, hy2_auth

        if args.command == "apply":
            print(deployment.apply(args.bundle, args.root, args.rollback_seconds))
        elif args.command == "confirm":
            deployment.confirm(args.root)
        elif args.command == "rollback":
            deployment.rollback(args.root)
        elif args.command == "prepare-network":
            deployment.prepare_network(args.root.resolve())
        else:
            hy2_auth.serve(args.root)
        return
    if args.vault_password_file is None:
        raise ValueError("--vault-password-file is required")
    ws = Workspace(args.workspace, args.vault_password_file)
    if args.command == "init":
        ws.initialize(
            args.fleet.read_bytes(),
            args.reality_key.read_text(),
            Material(certificate=args.certificate, private_key=args.tls_key),
        )
        return
    if args.command == "device" and args.operation == "add":
        ws.add(args.id, args.platform, packet_vpn=args.openvpn)
        print(f"Enrolled {args.id}")
        return
    if args.command == "device" and args.operation == "openvpn":
        ws.enroll_openvpn(args.id)
        print(f"Enrolled {args.id} for OpenVPN")
        return
    if args.command == "device" and args.operation == "revoke":
        ws.revoke(args.id)
        print(f"Revocation recorded for {args.id}; build and apply to enforce on the node")
        return
    fleet, registry = ws.load()
    if args.command == "device":
        device = next((item for item in registry.active if item.id == args.id), None)
        if device is None:
            raise ValueError("unknown or revoked device")
        if args.format == "mihomo":
            catalog = rules.local_catalog(args.rules or rules.bundled())
            payload = dump_yaml(mihomo_profile(fleet, device, catalog.mihomo))
        elif args.format == "shadowrocket":
            payload = shadowrocket_subscription(fleet, device)
        elif args.format == "openvpn":
            payload = openvpn.profile(fleet, registry, device)
        else:
            catalog = rules.local_catalog(args.rules or rules.bundled())
            payload = shadowrocket.profile(fleet, device, catalog.shadowrocket)
        atomic_write(args.output, payload)
    elif args.command == "build":
        verify_tls(fleet, ws.material)
        write_bundle(
            args.output, compile_bundle(fleet, registry, ws.material, args.install_root, args.rules)
        )
    elif args.command == "status":
        print(
            json.dumps(
                {
                    "node": fleet.name,
                    "ipv6_egress": fleet.ipv6,
                    "hy2_variant": fleet.hy2_variant,
                    "openvpn_enabled": fleet.openvpn is not None,
                    "tcp_egress": sorted(fleet.tcp_egress),
                    "desired_devices": [
                        {
                            "id": d.id,
                            "platform": d.platform,
                            "revoked": d.revoked,
                            "openvpn_enrolled": d.openvpn is not None,
                        }
                        for d in registry.devices
                    ],
                },
                indent=2,
            )
        )


def main(argv: list[str] | None = None) -> int:
    args = Arguments()
    _ = parser().parse_args(argv, namespace=args)
    try:
        run(args)
    except (InvalidSignature, ExtensionNotFound) as error:
        print(f"vps-ops: certificate validation failed: {error}", file=sys.stderr)
        return 1
    except (ValueError, ValidationError, OSError, RuntimeError, yaml.YAMLError) as error:
        print(f"vps-ops: {error}", file=sys.stderr)
        return 1
    return 0
