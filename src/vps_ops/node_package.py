"""Build the standard-library executable used by Ubuntu 24.04 nodes."""

import tempfile
import zipapp
from importlib.resources import files
from pathlib import Path

MODULES = (
    "__init__",
    "appearance",
    "files",
    "deployment",
    "hop_node",
    "manifest",
    "panel",
    "hy2_auth",
    "node_cli",
    "runtime",
)


def build_node(destination: Path) -> None:
    code = files("vps_ops")
    with tempfile.TemporaryDirectory(prefix="vps-ops-node-") as directory:
        root = Path(directory)
        package = root / "vps_ops"
        package.mkdir()
        for module in MODULES:
            filename = f"{module}.py"
            (package / filename).write_bytes(code.joinpath(filename).read_bytes())
        (root / "__main__.py").write_text(
            "from vps_ops.node_cli import main\nraise SystemExit(main())\n"
        )
        zipapp.create_archive(
            root, destination, interpreter="/usr/bin/env python3", compressed=True
        )
