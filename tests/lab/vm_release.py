"""Make two disposable bundles for the Ubuntu node's timed rollback check."""

import sys
from pathlib import Path

from acceptance import make_assets

from vps_ops.node_package import build_node

folder = Path(sys.argv[1])
for label in ("a", "b"):
    target = folder / label
    target.mkdir(mode=0o700)
    make_assets(
        target,
        address="10.0.2.15",
        install_root="/etc/vps-ops/current",
        add_reality_target=False,
        official=label == "b",
    )
build_node(folder / "vps-ops-node.pyz")
