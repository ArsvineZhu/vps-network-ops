from datetime import UTC, datetime, timedelta

from vps_ops.files import canonical_json
from vps_ops.node import quota


def test_quota_tracks_deltas_across_reboot_and_calibrated_cycle():
    now = datetime(2026, 11, 20, tzinfo=UTC)
    cycle = timedelta(days=21)
    state = quota.advance({}, "boot1", {"upload": 12, "download": 30}, now)
    state = quota.advance(state, "boot1", {"upload": 14, "download": 35}, now)
    assert state["used_bytes"] == 49
    state.update(
        used_bytes=1000,
        period={"start": now.isoformat(), "end": (now + cycle).isoformat()},
    )
    state = quota.advance(state, "boot2", {"upload": 3, "download": 7}, now)
    assert state["used_bytes"] == 1010
    assert state["node_uploaded_bytes"] == 17
    state = quota.advance(
        state, "boot2", {"upload": 5, "download": 9}, now + cycle + timedelta(minutes=1)
    )
    assert state["used_bytes"] == 4
    assert state["period"]["start"] == (now + cycle).isoformat()


def test_header_for_active_mihomo_url_only(monkeypatch):
    uk, direct, revoked = ("sub_" + part * 32 for part in "abc")

    def route(identifier):
        return {
            "@id": identifier,
            "handle": [
                {
                    "routes": [
                        {
                            "handle": [
                                {
                                    "handler": "headers",
                                    "response": {"set": {"Content-Type": [content_type]}},
                                }
                            ]
                        }
                        for content_type in ("application/yaml; charset=utf-8", "text/plain")
                    ]
                }
            ],
        }

    payload = canonical_json(
        {"apps": {"http": {"servers": {"sub": {"routes": [route(direct), route(uk)]}}}}}
    )
    data = {
        quota.SUB_CONFIG: payload,
        quota.SETTINGS: canonical_json(
            {
                "uk-isp": {
                    "address": "192.0.2.4",
                    "port": 12324,
                    "interface": "ens3",
                    "limit": 100000000000,
                    "routes": [uk, revoked],
                }
            }
        ),
    }
    monkeypatch.setattr(quota, "_state", lambda _key: {"used_bytes": 123})
    result = quota.subscription_bytes(data)
    assert result.count(b"Subscription-Userinfo") == 1
    assert b"upload=0; download=123; total=100000000000" in result
    assert revoked.encode() not in result
    assert b"expire=" not in result
