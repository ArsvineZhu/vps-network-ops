"""Standard-library commands installed on nodes as vps-ops-node.pyz."""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import appearance, deployment, hop_node, hy2_auth, runtime
from .manifest import load_bundle

EDGE_ROOT = Path("/etc/vps-ops")
HOP_ROOT = Path("/etc/vps-hop")


def edge_status(root: Path) -> dict[str, object]:
    current = root / "current"
    active = load_bundle(current.resolve()) if current.exists() else None
    return {
        "active_release": active[0] if active else None,
        "awaiting_confirmation": (root / "pending.json").exists(),
        "business_ready": active is not None and deployment.services_active(active[1]),
        "packet_vpn": active[1].get("packet_vpn") if active else None,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vps-ops-node")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "apply"):
        commands.add_parser(name).add_argument("--bundle", type=Path, required=True)
    for name in ("confirm", "rollback", "prepare-network", "hy2-auth", "status"):
        commands.add_parser(name)
    commands.add_parser("install-runtime").add_argument("--runtime", type=Path, required=True)
    commands.add_parser("syn")
    hop = commands.add_parser("hop").add_subparsers(dest="operation", required=True)
    hop.add_parser("apply").add_argument("--bundle", type=Path, required=True)
    for name in ("confirm", "rollback", "network", "sync-cert", "status"):
        hop.add_parser(name)
    for sub in (*commands.choices.values(), *hop.choices.values()):
        sub.add_argument("--root", type=Path)
        sub.add_argument("--rollback-seconds", type=int, default=300)
    args = parser.parse_args(argv)
    default = HOP_ROOT if args.command == "hop" else EDGE_ROOT
    root: Path = (args.root or default).resolve()
    try:
        match args.command, getattr(args, "operation", None):
            case "install-runtime", _:
                print(runtime.install(args.runtime.resolve(), root))
            case "check", _:
                print(json.dumps(deployment.check(args.bundle, root)))
            case "apply", _:
                print(deployment.apply(args.bundle, root, args.rollback_seconds))
            case "confirm", _:
                deployment.confirm(root)
            case "rollback", _:
                deployment.rollback(root)
            case "prepare-network", _:
                deployment.prepare_network(root)
            case "hy2-auth", _:
                hy2_auth.serve(root)
            case "status", _:
                print(json.dumps(edge_status(root)))
            case "syn", _:
                appearance.serve()
            case "hop", "apply":
                print(hop_node.apply(args.bundle, root, args.rollback_seconds))
            case "hop", "confirm":
                hop_node.confirm(root)
            case "hop", "rollback":
                hop_node.rollback(root)
            case "hop", "network":
                hop_node.network()
            case "hop", "sync-cert":
                hop_node.sync_cert(root)
            case _:
                print(json.dumps(hop_node.status(root)))
    except (ValueError, OSError, RuntimeError) as error:
        print(f"vps-ops-node: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
