"""Install a candidate Xray template into the isolated 3X-UI instance."""

import json
import sys
from pathlib import Path

from vps_ops.panel import Panel, merge_template

managed = json.loads(Path(sys.argv[1]).read_bytes())
token = Path(sys.argv[2]).read_text().strip()
panel = Panel(f"http://127.0.0.1:{sys.argv[3]}", token)
before, health_url = panel.read()
merged = merge_template(before, managed)
panel.write(merged, health_url)
print("3X-UI Xray settings applied and verified through its authenticated loopback API")
