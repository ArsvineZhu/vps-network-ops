import subprocess
import time
from pathlib import Path
from uuid import uuid4

import pytest

from vps_ops.compile import compile_node
from vps_ops.models import NodeFacts
from vps_ops.operations import _ansible, _stage, apply_node
from vps_ops.render import render_bundle
from vps_ops.transport import SSH, OfflineError
from vps_ops.workspace import load_workspace


@pytest.fixture
def host_node(vm_inventory):
    hosts = vm_inventory["all"]["hosts"].values()
    for options in hosts:
        workspace = Path(options["workspace"]).expanduser().resolve()
        password = Path(options["vault_password_file"]).expanduser().resolve()
        snapshot = load_workspace(workspace, password)
        node_id = options["node_id"]
        spec = snapshot.fleet.nodes[node_id]
        if spec.roles != ("host",):
            continue
        assert spec.ssh.host == options["ansible_host"]
        assert spec.ssh.port == options["ansible_port"]
        assert spec.ssh.admin_user == options["ansible_user"] == "vps-admin"
        assert (
            spec.ssh.identity_file.expanduser().resolve()
            == Path(options["ansible_ssh_private_key_file"]).expanduser().resolve()
        )
        return options, snapshot, password, node_id, SSH(workspace, spec.ssh)
    pytest.skip("No Host-only test node in inventory")


def _wait_for_admin(connection, seconds, *, new_boot=None):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            connection.verify_admin(fresh=True)
            if new_boot is None:
                return
            boot_id = connection.run(["cat", "/proc/sys/kernel/random/boot_id"], fresh=True).stdout
            if boot_id != new_boot:
                return
        except OfflineError, subprocess.TimeoutExpired:
            pass
        time.sleep(3)
    pytest.fail("A fresh vps-admin SSH/sudo session never returned")


def test_clean_host_bootstrap_preserves_management(host_node):
    options, snapshot, password, node_id, connection = host_node
    result = apply_node(
        snapshot.workspace,
        node_id,
        bootstrap=options.get("bootstrap", False),
        vault_password_file=password,
    )
    assert result.status == "applied", result.message
    assert connection.run(["id", "-un"], fresh=True).stdout.strip() == b"vps-admin"
    assert connection.run(["sudo", "-n", "id", "-u"], fresh=True).stdout.strip() == b"0"
    state = connection.call("inspect", {"node_id": node_id})
    assert state["pending"] is None
    assert state["facts"]["current_generation"] == result.generation
    connection.run(["systemctl", "is-enabled", "--quiet", "vps-boot.service"])


def test_boot_rebuilds_owned_policy(host_node):
    _, _, _, node_id, connection = host_node
    before = connection.call("inspect", {"node_id": node_id})
    generation = before["facts"]["current_generation"]
    assert generation and before["pending"] is None
    boot_id = connection.run(["cat", "/proc/sys/kernel/random/boot_id"], fresh=True).stdout
    reboot = connection.call("maintenance", {"node_id": node_id, "reboot": True})
    assert reboot["status"] == "applied"
    _wait_for_admin(connection, 180, new_boot=boot_id)
    connection.run(["systemctl", "is-active", "--quiet", "vps-boot.service"])
    after = connection.call("inspect", {"node_id": node_id})
    assert after["pending"] is None
    assert after["facts"]["current_generation"] == generation
    assert after["ledger"]["security_epoch"] == before["ledger"]["security_epoch"]
    assert connection.call("check", {"node_id": node_id})["status"] == "applied"


def test_unconfirmed_management_change_recovers_after_300_seconds(host_node, tmp_path):
    _, snapshot, _, node_id, connection = host_node
    before = connection.call("inspect", {"node_id": node_id})
    generation = before["facts"]["current_generation"]
    assert generation and before["pending"] is None
    management_source = (
        connection.run(["printenv", "SSH_CONNECTION"], fresh=True).stdout.decode().split()[0]
    )
    node = snapshot.fleet.nodes[node_id]
    unreachable_source = "192.0.2.223/32"
    assert management_source != "192.0.2.223"
    management = node.management.model_copy(
        update={
            "emergency_ipv4_cidrs": (unreachable_source,),
            "emergency_ipv6_cidrs": (),
            "tailscale_admin_ipv4_cidrs": (),
            "tailscale_admin_ipv6_cidrs": (),
        }
    )
    candidate = node.model_copy(update={"management": management})
    sources = snapshot.fleet.nodes | {node_id: candidate}
    candidate_fleet = snapshot.fleet.model_copy(update={"nodes": sources})
    facts = NodeFacts.model_validate(before["facts"])
    bundle = render_bundle(
        compile_node(
            snapshot.model_copy(update={"fleet": candidate_fleet}),
            node_id,
            facts,
            snapshot.capabilities,
        )
    )
    txid = str(uuid4())
    stage = _stage(bundle, tmp_path)
    _ansible(
        connection, node_id, tmp_path, "stage", {"vps_txid": txid, "vps_stage_source": str(stage)}
    )
    result = connection.call(
        "activate",
        {
            "node_id": node_id,
            "transaction_id": txid,
            "controller_ip": management_source,
        },
    )
    assert result["status"] == "persisted_pending", result
    with pytest.raises(OfflineError):
        connection.verify_admin(fresh=True)
    _wait_for_admin(connection, 330)
    restored = connection.call("inspect", {"node_id": node_id})
    assert restored["pending"] is None
    assert restored["receipt"]["status"] == "rolled_back"
    assert restored["receipt"]["transaction_id"] == txid
    assert restored["facts"]["current_generation"] == generation
