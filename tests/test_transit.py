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
    assert first[-1] != second[-1]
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
            return Response(int(self.ranges[-1].split("-")[1]) + 1)

        def close(self) -> None:
            self.closed = True

    monkeypatch.setattr(transit.http.client, "HTTPSConnection", Connection)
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
