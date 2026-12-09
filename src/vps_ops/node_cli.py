"""Commands installed on Linux as vps-hop-node.pyz."""

import argparse
import json
from pathlib import Path

from . import hop_node, runtime


def main() -> None:
    parser = argparse.ArgumentParser(prog="vps-hop-node")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("apply", "check", "harden-host"):
        command = commands.add_parser(name)
        command.add_argument("--bundle", type=Path, required=True)
        if name == "apply":
            command.add_argument("--rollback-seconds", type=int, default=300)
    commands.add_parser("install-runtime").add_argument("--runtime", type=Path, required=True)
    for name in ("confirm", "rollback", "network", "sync-cert", "status"):
        commands.add_parser(name)
    args = parser.parse_args()
    root = Path("/etc/vps-hop")
    try:
        match args.command:
            case "install-runtime":
                print(runtime.install(args.runtime, root))
            case "check":
                digest, manifest = hop_node.load_release(args.bundle)
                hop_node.validate(args.bundle.resolve(), root, manifest)
                print(digest)
            case "harden-host":
                hop_node.harden_host(args.bundle, root)
            case "apply":
                print(hop_node.apply(args.bundle, root, args.rollback_seconds))
            case "confirm":
                hop_node.confirm(root)
            case "rollback":
                hop_node.rollback(root)
            case "network":
                hop_node.network(root)
            case "sync-cert":
                hop_node.sync_cert(root)
            case "status":
                print(json.dumps(hop_node.status(root)))
            case _:
                parser.error("unknown command")
    except (ValueError, OSError, RuntimeError) as exc:
        parser.exit(1, f"vps-hop-node: {exc}\n")
