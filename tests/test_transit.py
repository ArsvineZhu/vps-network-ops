"""Transit selection keeps usable bandwidth without fighting manual choices."""

from typing import cast

from vps_ops import transit


def proxy(name: str, delay: int, *, alive: bool = True) -> transit.Proxy:
    return transit.Proxy(
        name=name,
        extra={
            "https://example.com/ping": transit.Health(
                alive=alive, history=[transit.Delay(delay=delay)]
            )
        },
    )


def test_candidates_include_current_and_direct_and_explore_other_routes() -> None:
    nodes = [proxy(f"node-{index}", 100 + index) for index in range(12)]
    provider = transit.Provider(proxies=nodes, testUrl="https://example.com/ping")
    members = ["DIRECT", *(item.name for item in nodes)]

    first = transit.candidates(members, provider, proxy("DIRECT", 800), "node-10", 0)
    second = transit.candidates(members, provider, proxy("DIRECT", 800), "node-10", 1)

    assert "DIRECT" in first and "node-10" in first
    # Remaining pool has 11 nodes; strided picks on round 0 span distinct regions (index 0 and 5).
    assert first[2:] == ["node-0", "node-5"]
    assert second[2:] == ["node-1", "node-6"]
    assert len(first) <= 4
    assert len(first) == len(set(first))


def test_speed_choice_keeps_a_close_current_route_and_changes_a_slow_one() -> None:
    good = transit.Measurement("good", 1.0, transit.PROBE_BYTES, cold_seconds=1.2)
    close = transit.Measurement("close", 1.2, transit.PROBE_BYTES, cold_seconds=1.0)
    slow = transit.Measurement("slow", 5.0, transit.PROBE_BYTES, cold_seconds=0.8)

    assert transit.best_route([good, close, slow], "close") == close
    assert transit.best_route([good, close, slow], "slow") == close
    assert transit.best_route([good, slow], "slow") == good
    assert transit.best_route([good], "unavailable") == good
    assert transit.best_route([], "unavailable") is None


def test_probe_measures_warm_download_on_the_same_connection(monkeypatch) -> None:
    class Controller:
        def __init__(self) -> None:
            self.selected: tuple[str, str] | None = None

        def select(self, group: str, name: str) -> None:
            self.selected = (group, name)

    class Response:
        status = 206

        def __init__(self, size: int) -> None:
            self.remaining = size

        def read(self, limit: int) -> bytes:
            size = min(limit, self.remaining)
            self.remaining -= size
            return b"x" * size

    now = [0.0]

    class Connection:
        instance: "Connection"

        def __init__(self, *_args, **_kwargs) -> None:
            self.ranges: list[str] = []
            self.closed = False
            Connection.instance = self

        def set_tunnel(self, _host: str, _port: int) -> None:
            pass

        def request(self, _method: str, _path: str, *, headers: dict[str, str]) -> None:
            self.ranges.append(headers["Range"])

        def getresponse(self) -> Response:
            # Simulate TTFB delay on both requests; only cold_seconds should include TTFB.
            now[0] += 1.5 if len(self.ranges) == 1 else 2.0
            return Response(int(self.ranges[-1].split("-")[1]) + 1)

        def close(self) -> None:
            self.closed = True

    def fake_monotonic() -> float:
        now[0] += 0.001
        return now[0]

    monkeypatch.setattr(transit.http.client, "HTTPSConnection", Connection)
    monkeypatch.setattr(transit.time, "monotonic", fake_monotonic)
    controller = Controller()
    sample = transit.probe(
        cast("transit.Controller", cast(object, controller)),
        "Alice-Transit",
        "route",
        "https://example.com",
        17897,
    )
    assert controller.selected == ("Alice-Transit-Probe", "route")
    assert Connection.instance.ranges == [
        f"bytes=0-{transit.WARMUP_BYTES - 1}",
        f"bytes=0-{transit.PROBE_BYTES - 1}",
    ]
    assert Connection.instance.closed
    assert sample.bytes_downloaded == transit.PROBE_BYTES
    assert sample.cold_seconds >= 1.5
    assert sample.seconds < 0.5


def test_manually_selected_transit_is_left_untouched(tmp_path, monkeypatch) -> None:
    class ManualController:
        def __init__(self, config: transit.ClientConfig) -> None:
            pass

        def proxies(self) -> transit.Proxies:
            return transit.Proxies(
                proxies={
                    "Alice-Transit": transit.Proxy(name="Alice-Transit", now="my-node"),
                    "Alice-Transit-Measured": transit.Proxy(name="Alice-Transit-Measured"),
                    "Alice-Transit-Probe": transit.Proxy(name="Alice-Transit-Probe"),
                    "DIRECT": transit.Proxy(name="DIRECT"),
                }
            )

        def provider(self) -> transit.Provider:
            raise AssertionError("a manual selection must not start a probe")

    config = tmp_path / "config.yaml"
    config.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(transit, "Controller", ManualController)
    transit.run_round(config, "Alice-Transit", transit.PROBE_PORT, 0)


def test_run_round_closes_stale_transit_only_when_switching(tmp_path, monkeypatch) -> None:
    class FakeController:
        instances: list["FakeController"] = []

        def __init__(self, _config: transit.ClientConfig) -> None:
            self.selected: list[tuple[str, str]] = []
            self.closed_calls: list[tuple[str, str]] = []
            FakeController.instances.append(self)

        def proxies(self) -> transit.Proxies:
            return transit.Proxies(
                proxies={
                    "Alice-Transit": transit.Proxy(name="Alice-Transit", now="Alice-Transit-Auto"),
                    "Alice-Transit-Measured": transit.Proxy(
                        name="Alice-Transit-Measured",
                        now="current",
                        all=["DIRECT", "current", "fast"],
                    ),
                    "Alice-Transit-Probe": transit.Proxy(
                        name="Alice-Transit-Probe",
                        all=["DIRECT", "current", "fast"],
                    ),
                    "DIRECT": proxy("DIRECT", 300),
                }
            )

        def provider(self) -> transit.Provider:
            return transit.Provider(
                proxies=[proxy("current", 120), proxy("fast", 150)],
                testUrl="https://example.com/r/tok123/ping",
            )

        def select(self, group: str, name: str) -> None:
            self.selected.append((group, name))

        def close_stale_transit(self, transit_name: str, keep: str) -> int:
            self.closed_calls.append((transit_name, keep))
            return 2

    speeds = {"current": 1.0, "fast": 0.2, "DIRECT": 3.0}
    seen_paths: list[str] = []

    def fake_probe(
        _controller: transit.Controller,
        _transit: str,
        name: str,
        _origin: str,
        _port: int,
        probe_path: str = transit.PROBE_PATH,
    ) -> transit.Measurement:
        seen_paths.append(probe_path)
        return transit.Measurement(name, speeds[name], transit.PROBE_BYTES, cold_seconds=1.0)

    config = tmp_path / "config.yaml"
    config.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(transit, "Controller", FakeController)
    monkeypatch.setattr(transit, "probe", fake_probe)

    transit.run_round(config, "Alice-Transit", transit.PROBE_PORT, 0)
    assert seen_paths[0] == "/r/tok123/rules/loyal-direct.yaml"
    assert FakeController.instances[-1].selected == [("Alice-Transit-Measured", "fast")]
    assert FakeController.instances[-1].closed_calls == [("Alice-Transit", "fast")]

    speeds["fast"] = 0.9
    transit.run_round(config, "Alice-Transit", transit.PROBE_PORT, 0)
    assert FakeController.instances[-1].selected == []
    assert FakeController.instances[-1].closed_calls == []


def test_close_stale_transit_only_closes_other_transit_chains(monkeypatch) -> None:
    requests: list[tuple[str, str]] = []
    payload = {
        "connections": [
            {"id": "c1", "chains": ["HK-02", "Alice-Transit-Measured", "Alice-Transit"]},
            {"id": "c2", "chains": ["US-03", "Alice-Transit-Measured", "Alice-Transit"]},
            {"id": "c3", "chains": ["DIRECT", "Domestic"]},
        ]
    }

    ctl = transit.Controller(transit.ClientConfig())

    def fake_request(method: str, path: str, _body: dict[str, str] | None = None) -> bytes:
        requests.append((method, path))
        if method == "GET":
            import json

            return json.dumps(payload).encode()
        return b""

    monkeypatch.setattr(ctl, "request", fake_request)
    closed = ctl.close_stale_transit("Alice-Transit", "US-03")
    assert closed == 1
    assert requests == [("GET", "/connections"), ("DELETE", "/connections/c1")]
