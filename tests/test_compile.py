from datetime import UTC, datetime

import pytest
from conftest import load_snapshot

from vps_ops.compile import calculate_mtu, compile_node, endpoint_digest
from vps_ops.models import CapabilityResult, CommercialEgress


@pytest.mark.parametrize("scenario", ("host-only", "direct-egress", "wg-relay", "commercial-relay"))
def test_complete_examples_compile_deterministically(tmp_path, facts, scenario):
    snapshot = load_snapshot(tmp_path, scenario)
    capabilities = ()
    if scenario == "commercial-relay":
        egress = snapshot.fleet.nodes["edge"].egresses["stable"]
        assert isinstance(egress, CommercialEgress)
        capabilities = (
            CapabilityResult(
                endpoint_digest=endpoint_digest(egress),
                tested_at=datetime.now(UTC),
                probe_version="fixture",
                tcp="verified",
                udp="unverified",
                ipv6="unverified",
                tls="unverified",
                observed_exit=("192.0.2.60",),
                reason="Controlled fixture",
            ),
        )
    first = compile_node(snapshot, "edge", facts, capabilities)
    second = compile_node(snapshot, "edge", facts, capabilities)
    assert first == second
    assert all(path.profile == "native" for path in first.paths)
    if scenario == "wg-relay":
        assert any(r.kind == "unreachable" and r.metric == 32760 for r in first.network_plan.routes)
        assert not any(5200 <= r.priority <= 5500 for r in first.network_plan.rules)


def test_mtu_is_bounded_and_ipv6_requires_1280():
    assert calculate_mtu(1500, 4) == 1400
    assert calculate_mtu(1500, 6) == 1400
    assert calculate_mtu(1280, 6) == 1200
    with pytest.raises(ValueError, match="IPv4-only"):
        calculate_mtu(1280, 6, ipv6=True)
    assert calculate_mtu(1500, 4, 1300) == 1300


def test_ssh_listener_mismatch_stops_before_network_render(snapshot, facts):
    expected = facts.listeners[0].model_copy(update={"port": 23042})
    host = facts.model_copy(update={"listeners": (expected,)})
    with pytest.raises(ValueError, match=r"Configured SSH port 22 .*23042"):
        compile_node(snapshot, "edge", host)
