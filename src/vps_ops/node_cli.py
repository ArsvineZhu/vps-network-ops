"""Standard-library commands for the installed VPS-OPS node."""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import deployment, hy2_auth, runtime, syn
from .manifest import load_bundle


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vps-ops-node")
    parser.add_argument(
        "command",
        choices=(
            "install-runtime",
            "check",
            "apply",
            "confirm",
            "rollback",
            "hy2-auth",
            "syn-egress",
            "prepare-network",
            "status",
        ),
    )
    parser.add_argument("--root", type=Path, default=Path("/etc/vps-ops"))
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--runtime", type=Path)
    parser.add_argument("--rollback-seconds", type=int, default=300)
    args = parser.parse_args(argv)
    try:
        if args.command == "install-runtime":
            if args.runtime is None:
                parser.error("install-runtime requires --runtime")
            print(runtime.install(args.runtime.resolve(), args.root.resolve()))
        elif args.command == "check":
            if args.bundle is None:
                parser.error("check requires --bundle")
            print(json.dumps(deployment.check(args.bundle, args.root)))
        elif args.command == "apply":
            if args.bundle is None:
                parser.error("apply requires --bundle")
            print(deployment.apply(args.bundle, args.root, args.rollback_seconds))
        elif args.command == "confirm":
            deployment.confirm(args.root)
        elif args.command == "rollback":
            deployment.rollback(args.root)
        elif args.command == "hy2-auth":
            hy2_auth.serve(args.root)
        elif args.command == "prepare-network":
            deployment.prepare_network(args.root.resolve())
        elif args.command == "syn-egress":
            syn.serve(args.root)
        else:
            current = args.root / "current"
            active = load_bundle(current.resolve()) if current.exists() else None
            print(
                json.dumps(
                    {
                        "active_release": active[0] if active else None,
                        "awaiting_confirmation": (args.root / "pending.json").exists(),
                        "business_ready": active is not None
                        and deployment.services_active(active[1]),
                        "syn_egress": active is not None
                        and "syn-egress.json" in active[1]["files"],
                        "packet_vpn": active[1].get("packet_vpn") if active else None,
                    }
                )
            )
    except (ValueError, OSError, RuntimeError) as error:
        print(f"vps-ops-node: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
