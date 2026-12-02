"""Private HTTP identity adapter for the official Hysteria server."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .files import object_fields


def serve(root: Path) -> None:
    manifest = object_fields(
        json.loads((root / "current/manifest.json").read_text()), "release manifest"
    )
    port = manifest.get("hy2_auth_port")
    if not isinstance(port, int) or not 49152 <= port <= 65534:
        raise ValueError("invalid authentication listener")

    class Auth(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/auth":
                self.send_error(404)
                return
            credential = None
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if 0 < size <= 4096:
                    credential = object_fields(
                        json.loads(self.rfile.read(size)), "Hysteria request"
                    ).get("auth")
                identities = object_fields(
                    json.loads((root / "current/hy2-auth.json").read_text()), "Hysteria identities"
                )
                device = identities.get(credential) if isinstance(credential, str) else None
            except (OSError, ValueError):
                device = None
            identity = device if isinstance(device, str) else ""
            data = json.dumps({"ok": bool(identity), "id": identity}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", port), Auth) as server:
        server.serve_forever()
