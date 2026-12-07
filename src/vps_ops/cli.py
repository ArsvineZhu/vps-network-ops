"""Build VPN Hop releases and their offline Linux runtime."""

import argparse
from pathlib import Path

from . import artifacts, hop, rules
from .files import write_bundle
from .hop_config import load
from .node_package import build_node


def main() -> None:
    parser = argparse.ArgumentParser(prog="vps-ops")
    commands = parser.add_subparsers(dest="command", required=True)

    build = commands.add_parser("build", help="build a Hop release and export private client files")
    build.add_argument("--dir", type=Path, required=True)
    build.add_argument("--output", type=Path, required=True)
    build.add_argument("--clients", type=Path)
    build.add_argument("--rules", type=Path)

    package = commands.add_parser("package", help="package the Linux runtime and node command")
    package.add_argument("--arch", choices=("amd64", "arm64"), required=True)
    package.add_argument("--output", type=Path, required=True)
    package.add_argument("--cache", type=Path)

    refresh = commands.add_parser("refresh-rules", help="fetch a digest-pinned rule snapshot")
    refresh.add_argument("--mihomo-lock", type=Path)
    refresh.add_argument("--shadowrocket-lock", type=Path)
    refresh.add_argument("--output", type=Path, required=True)

    args = parser.parse_args()
    try:
        match args.command:
            case "build":
                spec, state = load(args.dir)
                release, clients = hop.build(spec, state, args.rules)
                write_bundle(args.output, release)
                write_bundle(args.clients or args.dir, clients)
            case "package":
                write_bundle(args.output / "runtime", artifacts.package(args.arch, args.cache))
                build_node(args.output / "vps-hop-node.pyz")
            case "refresh-rules":
                write_bundle(args.output, rules.refresh(args.mihomo_lock, args.shadowrocket_lock))
            case _:
                parser.error("unknown command")
    except (ValueError, OSError, RuntimeError) as exc:
        parser.exit(1, f"vps-ops: {exc}\n")
