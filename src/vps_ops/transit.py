"""Choose an Alice transit using small downloads through a dedicated Mihomo listener."""

from __future__ import annotations

import argparse
import http.client
import io
import json
import logging
import logging.handlers
import os
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit

import yaml
from pydantic import BaseModel, Field

PROBE_PORT = 17897
WARMUP_BYTES = 2_097_152
PROBE_BYTES = 2_097_152
PROBE_PATH = "/rules/loyal-direct.yaml"
INTERVAL_SECONDS = 3600
TRANSIT = "Alice-Transit"
LOG = logging.getLogger(__name__)


class ClientConfig(BaseModel):
    secret: str = ""
    controller: str = Field(default="", alias="external-controller")
    pipe: str = Field(default="", alias="external-controller-pipe")


class Delay(BaseModel):
    delay: int = 0


class Health(BaseModel):
    alive: bool = False
    history: list[Delay] = Field(default_factory=list)


class Proxy(BaseModel):
    name: str
    now: str | None = None
    all: list[str] = Field(default_factory=list)
    history: list[Delay] = Field(default_factory=list)
    extra: dict[str, Health] = Field(default_factory=dict)


class Proxies(BaseModel):
    proxies: dict[str, Proxy]


class Provider(BaseModel):
    proxies: list[Proxy]
    test_url: str = Field(alias="testUrl")


class ConnectionInfo(BaseModel):
    id: str
    chains: list[str] = Field(default_factory=list)


class Connections(BaseModel):
    connections: list[ConnectionInfo] | None = None


@dataclass(frozen=True)
class Measurement:
    name: str
    seconds: float
    bytes_downloaded: int
    cold_seconds: float = 0.0


class PipeSocket:
    """Expose a Windows named pipe as the stream consumed by HTTPResponse."""

    def __init__(self, stream: io.FileIO) -> None:
        self.stream = stream

    def makefile(self, _mode: str) -> io.BufferedReader[io.FileIO]:
        return io.BufferedReader(self.stream)


class Controller:
    def __init__(self, config: ClientConfig) -> None:
        self.config = config

    def _pipe_path(self) -> str:
        configured = self.config.pipe
        if not configured:
            raise RuntimeError("Mihomo controller pipe is not configured")
        names = os.listdir(r"\\.\pipe")
        suffix = configured.rsplit("-", 1)[-1]
        production = f"verge-mihomo-production-{suffix}"
        if production in names:
            return rf"\\.\pipe\{production}"
        return configured

    def request(self, method: str, path: str, body: dict[str, str] | None = None) -> bytes:
        data = b"" if body is None else json.dumps(body, ensure_ascii=False).encode()
        headers = {"Authorization": f"Bearer {self.config.secret}", "Connection": "close"}
        if body is not None:
            headers["Content-Type"] = "application/json"

        if self.config.controller:
            address = urlsplit(f"http://{self.config.controller}")
            if address.hostname not in {"127.0.0.1", "::1", "localhost"} or address.port is None:
                raise ValueError("Mihomo controller must listen on localhost")
            connection = http.client.HTTPConnection(address.hostname, address.port, timeout=10)
            try:
                connection.request(method, path, body=data, headers=headers)
                response = connection.getresponse()
                payload = response.read()
                status = response.status
            finally:
                connection.close()
        else:
            stream = io.FileIO(self._pipe_path(), "r+")
            try:
                request = f"{method} {path} HTTP/1.1\r\nHost: localhost\r\n"
                request += "".join(f"{key}: {value}\r\n" for key, value in headers.items())
                request += f"Content-Length: {len(data)}\r\n\r\n"
                pending = memoryview(request.encode() + data)
                while pending:
                    written = stream.write(pending)
                    if written is None or written == 0:
                        raise OSError("Mihomo controller pipe closed while sending a request")
                    pending = pending[written:]
                response = http.client.HTTPResponse(PipeSocket(stream))  # type: ignore[arg-type]
                response.begin()
                payload = response.read()
                status = response.status
            finally:
                stream.close()

        if status not in {200, 204}:
            raise RuntimeError(f"Mihomo controller returned HTTP {status} for {path}")
        return payload

    def proxies(self) -> Proxies:
        return Proxies.model_validate_json(self.request("GET", "/proxies"))

    def provider(self) -> Provider:
        return Provider.model_validate_json(self.request("GET", "/providers/proxies/Airport"))

    def select(self, group: str, name: str) -> None:
        self.request("PUT", f"/proxies/{quote(group, safe='')}", {"name": name})

    def close_stale_transit(self, transit: str, keep: str) -> int:
        connections = Connections.model_validate_json(
            self.request("GET", "/connections")
        ).connections
        closed = 0
        for item in connections or []:
            if transit in item.chains and item.chains and item.chains[0] != keep:
                try:
                    self.request("DELETE", f"/connections/{quote(item.id, safe='')}")
                    closed += 1
                except RuntimeError:
                    continue
        return closed


def last_delay(proxy: Proxy, test_url: str) -> int:
    health = proxy.extra.get(test_url)
    if health is None or not health.alive or not health.history:
        return 65_536
    return health.history[-1].delay or 65_536


def candidates(
    members: list[str], provider: Provider, direct: Proxy, current: str | None, round_index: int
) -> list[str]:
    del direct
    available = set(members)
    chosen: list[str] = []
    for name in (current, "DIRECT"):
        if name is not None and name in available and name not in chosen:
            chosen.append(name)
    pool = [
        proxy.name
        for proxy in provider.proxies
        if proxy.name in available
        and proxy.name not in chosen
        and last_delay(proxy, provider.test_url) < 65_536
    ]
    if not pool:
        seen = set(chosen)
        pool = [
            proxy.name
            for proxy in provider.proxies
            if proxy.name in available and proxy.name not in seen
        ]
        seen.update(pool)
        pool.extend(name for name in members if name not in seen)
    slots = 4 - len(chosen)
    if slots <= 0 or not pool:
        return chosen
    if len(pool) <= slots:
        chosen.extend(pool)
        return chosen
    step = max(1, len(pool) // slots)
    for idx in range(slots):
        name = pool[(round_index + idx * step) % len(pool)]
        if name not in chosen:
            chosen.append(name)
    return chosen


def probe(
    controller: Controller,
    transit: str,
    name: str,
    origin: str,
    port: int,
    probe_path: str = PROBE_PATH,
) -> Measurement:
    controller.select(f"{transit}-Probe", name)
    target = urlsplit(origin)
    if target.scheme != "https" or target.hostname is None:
        raise ValueError("The transit health check must use HTTPS")
    connection = http.client.HTTPSConnection(
        "127.0.0.1", port, timeout=12, context=ssl.create_default_context()
    )
    connection.set_tunnel(target.hostname, target.port or 443)
    try:

        def download(size: int, *, exclude_ttfb: bool) -> float:
            start = time.monotonic()
            deadline = start + 12
            connection.request(
                "GET",
                probe_path,
                headers={
                    "Range": f"bytes=0-{size - 1}",
                    "Accept-Encoding": "identity",
                    "Cache-Control": "no-cache",
                },
            )
            response = connection.getresponse()
            if response.status != 206:
                raise RuntimeError(f"Probe returned HTTP {response.status}, expected 206")
            transfer_start = time.monotonic() if exclude_ttfb else start
            received = 0
            while received < size:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Probe download timed out")
                chunk = response.read(min(65_536, size - received))
                if not chunk:
                    break
                received += len(chunk)
            if received != size:
                raise RuntimeError(f"Probe returned {received} bytes, expected {size}")
            return max(time.monotonic() - transfer_start, 1e-6)

        cold_seconds = download(WARMUP_BYTES, exclude_ttfb=False)
        elapsed = download(PROBE_BYTES, exclude_ttfb=True)
    finally:
        connection.close()
    return Measurement(name, elapsed, PROBE_BYTES, cold_seconds)


def best_route(measurements: list[Measurement], current: str | None) -> Measurement | None:
    if not measurements:
        return None
    fastest = min(measurements, key=lambda item: item.seconds)
    close = [item for item in measurements if item.seconds <= fastest.seconds * 1.2]
    best = min(close, key=lambda item: item.cold_seconds or item.seconds)
    existing = next((item for item in measurements if item.name == current), None)
    if (
        existing is not None
        and existing.seconds <= fastest.seconds * 1.25
        and (existing.cold_seconds or existing.seconds)
        <= (best.cold_seconds or best.seconds) * 1.25
    ):
        return existing
    return best


def run_round(config_path: Path, transit: str, port: int, round_index: int) -> None:
    config = ClientConfig.model_validate(yaml.safe_load(config_path.read_bytes()))
    controller = Controller(config)
    state = controller.proxies()
    outer = state.proxies.get(transit)
    measured = state.proxies.get(f"{transit}-Measured")
    probe_group = state.proxies.get(f"{transit}-Probe")
    direct = state.proxies.get("DIRECT")
    if outer is None or measured is None or probe_group is None or direct is None:
        raise RuntimeError("The active profile does not have transit speed selection")
    if outer.now != f"{transit}-Auto":
        LOG.info("Manual transit is selected; skipping automatic measurements")
        return
    provider = controller.provider()
    target = urlsplit(provider.test_url)
    if target.scheme != "https" or target.hostname is None or not target.path.endswith("/ping"):
        raise ValueError("Airport health-check URL is not an Alice HTTPS /ping endpoint")
    origin = f"https://{target.netloc}"
    probe_path = f"{target.path.removesuffix('/ping')}{PROBE_PATH}"
    selected = candidates(probe_group.all, provider, direct, measured.now, round_index)
    if not selected:
        raise RuntimeError("No transit candidates are available")

    samples: list[Measurement] = []
    for name in selected:
        try:
            sample = probe(controller, transit, name, origin, port, probe_path)
        except (OSError, TimeoutError, http.client.HTTPException, RuntimeError) as exc:
            LOG.info("Transit %s failed: %s", name, exc)
            continue
        samples.append(sample)
        mbps = sample.bytes_downloaded * 8 / sample.seconds / 1_000_000
        LOG.info(
            "Transit %s: cold %.2f s, warm %.2f s, %.2f Mbps",
            name,
            sample.cold_seconds,
            sample.seconds,
            mbps,
        )

    latest = controller.proxies()
    outer = latest.proxies.get(transit)
    measured = latest.proxies.get(f"{transit}-Measured")
    if outer is None or measured is None or outer.now != f"{transit}-Auto":
        LOG.info("Transit selection changed during measurements; leaving it unchanged")
        return
    best = best_route(samples, measured.now)
    if best is not None and best.name in measured.all and best.name != measured.now:
        controller.select(f"{transit}-Measured", best.name)
        closed = controller.close_stale_transit(transit, best.name)
        if closed:
            LOG.info("Selected transit %s (closed %d stale connections)", best.name, closed)
        else:
            LOG.info("Selected transit %s", best.name)
    elif best is None:
        LOG.warning("No transit download completed; retaining the current selection")
    else:
        LOG.info("Keeping transit %s", best.name)


def main() -> None:
    parser = argparse.ArgumentParser(description="Select transit by latency and download speed")
    default_config = (
        Path(os.environ.get("APPDATA", ""))
        / "io.github.clash-verge-rev.clash-verge-rev"
        / "clash-verge.yaml"
    )
    parser.add_argument("--config", type=Path, default=default_config)
    parser.add_argument("--transit", default=TRANSIT)
    parser.add_argument("--port", type=int, default=PROBE_PORT)
    parser.add_argument("--interval", type=int, default=INTERVAL_SECONDS)
    parser.add_argument("--log-file", type=Path)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    handler: logging.Handler
    if args.log_file is None:
        handler = logging.StreamHandler()
    else:
        args.log_file.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.handlers.RotatingFileHandler(
            args.log_file, maxBytes=1_000_000, backupCount=1, encoding="utf-8"
        )
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", handlers=[handler]
    )
    if args.interval < 60:
        parser.error("--interval must be at least 60 seconds")
    round_index = 0
    while True:
        wait_seconds = args.interval
        try:
            run_round(args.config, args.transit, args.port, round_index)
        except (OSError, ValueError, RuntimeError, http.client.HTTPException) as exc:
            LOG.warning("Transit selection unavailable: %s", exc)
            if args.once:
                raise SystemExit(1) from exc
            wait_seconds = min(args.interval, 30)
        if args.once:
            return
        round_index += 1
        time.sleep(wait_seconds)


if __name__ == "__main__":
    main()
