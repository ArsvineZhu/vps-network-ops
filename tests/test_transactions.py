import base64
import json
from contextlib import nullcontext
from types import SimpleNamespace
from uuid import uuid4

import pytest

from vps_ops.compile import compile_node
from vps_ops.files import canonical_json
from vps_ops.identity import revoke_device, rotate_token
from vps_ops.node import deployment, health, kernel, transaction
from vps_ops.node.release import sanitize_payload
from vps_ops.render import render_bundle


def release(snapshot, facts):
    bundle = render_bundle(compile_node(snapshot, "edge", facts, ()))
    manifest = bundle.manifest.model_dump(mode="json")
    for entry, file in zip(manifest["files"], bundle.files, strict=True):
        entry["target"] = file.target.as_posix()
    return (
        manifest,
        bundle.device_index.model_dump(mode="json"),
        {str(file.relative_path): file.content for file in bundle.files},
    )


@pytest.fixture
def fresh_snapshot(snapshot):
    return snapshot.model_copy(
        update={"secrets": snapshot.secrets.model_copy(update={"revocations": ()})}
    )


@pytest.fixture
def node_state(tmp_path, monkeypatch):
    root = tmp_path / "node"
    root.mkdir()
    monkeypatch.setattr(kernel, "ROOT", root)
    monkeypatch.setattr(kernel, "SSHD", tmp_path / "sshd.conf")
    monkeypatch.setattr(kernel, "ADMIN_KEYS", tmp_path / "authorized_keys")
    monkeypatch.setattr(transaction, "locked", nullcontext)
    monkeypatch.setattr(health, "release_checks", lambda payload: [])
    monkeypatch.setattr(transaction.Node, "_verify_own_resources", lambda *args: None)
    node = transaction.Node()
    calls = []
    timer = False

    def run(argv, **kwargs):
        nonlocal timer
        if argv == ["systemctl", "restart", transaction.TIMER]:
            timer = True
            calls.append("arm")
            pending = transaction._read(node.pending_file)
            assert pending and pending["state"] == "armed"
        elif argv == ["systemctl", "stop", transaction.TIMER]:
            timer = False
            calls.append("disarm")
        return SimpleNamespace(returncode=0, stdout="0\n")

    def configure_ssh(policy, ip):
        assert timer
        calls.append("ssh")
        if policy is None:
            kernel.SSHD.unlink(missing_ok=True)
        else:
            kernel.SSHD.write_bytes(policy)

    def apply(payload, previous, *, boot=False, subscription_only=False):
        calls.append("subscription_only" if subscription_only else "activate")
        return set()

    monkeypatch.setattr(kernel, "run", run)
    monkeypatch.setattr(kernel, "active", lambda unit: unit == transaction.TIMER and timer)
    monkeypatch.setattr(kernel, "validate_ssh", lambda *args: None)
    monkeypatch.setattr(kernel, "configure_ssh", configure_ssh)
    monkeypatch.setattr(kernel, "enforce_security", lambda *args, **kwargs: calls.append("deny"))
    monkeypatch.setattr(kernel, "stop_protected", lambda: calls.append("stop_core"))
    monkeypatch.setattr(
        kernel, "deactivate_units", lambda *args, **kwargs: calls.append("stop_units")
    )
    monkeypatch.setattr(kernel, "clear_conntrack", lambda sources: calls.append("conntrack"))
    monkeypatch.setattr(deployment, "validate_components", lambda *args: None)
    monkeypatch.setattr(deployment, "apply_release", apply)
    return node, calls


def stage(node, payload, *, bootstrap=False, admin_public_keys=None):
    tx = str(uuid4())
    directory = node.root / "staging" / tx
    directory.mkdir(parents=True)
    manifest, index, files = payload
    (directory / "manifest.json").write_bytes(canonical_json(manifest))
    (directory / "device-index.json").write_bytes(canonical_json(index))
    for name, content in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    request = {"node_id": "edge", "transaction_id": tx}
    activation = request | {"bootstrap": bootstrap}
    if admin_public_keys is not None:
        activation["admin_public_keys"] = admin_public_keys
    return node.activate(activation), request


def events(mutation):
    return [event.model_dump(mode="json") for event in mutation.revocations]


def test_pending_apply_revoke_then_rollback_never_restores_device(
    node_state, fresh_snapshot, facts
):
    node, calls = node_state
    snapshot = fresh_snapshot
    first = release(snapshot, facts)
    activated, request = stage(node, first, bootstrap=True)
    assert activated["status"] == "persisted_pending"
    assert calls[:4] == ["arm", "deny", "ssh", "activate"]
    assert node.confirm(request)["status"] == "applied"

    edge = snapshot.fleet.nodes["edge"]
    candidate_cidr = "192.0.2.223/32"
    management = edge.management.model_copy(update={"emergency_ipv4_cidrs": (candidate_cidr,)})
    fleet = snapshot.fleet.model_copy(
        update={"nodes": {"edge": edge.model_copy(update={"management": management})}}
    )
    second = release(snapshot.model_copy(update={"fleet": fleet}), facts)
    activated, request = stage(node, second)
    assert activated["status"] == "persisted_pending"
    device = next(iter(snapshot.secrets.devices))
    result = node.revoke({"node_id": "edge", "events": events(revoke_device(snapshot, device))})
    assert result["status"] == "applied"
    assert calls[-4:] == ["deny", "stop_core", "conntrack", "activate"]
    assert node.rollback(request)["status"] == "rolled_back"
    manifest, index, files = node.load(node.current())
    assert manifest["security_epoch"] == 1
    assert index == {"entries": {}}
    assert json.loads(files["singbox/public.json"])["inbounds"] == []
    assert json.loads(files["wireguard/clients-model.json"])["Peer"] == []
    assert not any(name.startswith(f"subscriptions/{device}/") for name in files)
    assert candidate_cidr.encode() not in files["network/guard.nft"]


def test_token_rotation_rollback_keeps_old_url_dead_and_protocol_valid(
    node_state, fresh_snapshot, facts
):
    node, calls = node_state
    snapshot = fresh_snapshot
    first = manifest, index, files = release(snapshot, facts)
    deployed, confirmation = stage(node, first)
    assert deployed["status"] == "persisted_pending"
    assert node.confirm(confirmation)["status"] == "applied"
    device = next(iter(snapshot.secrets.devices))
    rotation = rotate_token(snapshot, device)
    assert node.revoke({"node_id": "edge", "events": events(rotation)})["status"] == "applied"
    calls.clear()
    ledger, _ = transaction.merge_ledger(
        {"node_id": "edge", "security_epoch": 0, "events": []}, events(rotation)
    )
    _, old_index, old_files = sanitize_payload(manifest, index, files, ledger)
    assert old_index["entries"][str(device)]["caddy_routes"] == []
    assert old_files["singbox/public.json"] == files["singbox/public.json"]
    assert old_files["wireguard/clients-model.json"] == files["wireguard/clients-model.json"]
    replacement = release(snapshot.model_copy(update={"secrets": rotation.catalog}), facts)
    filtered, new_index, _ = sanitize_payload(*replacement, ledger)
    assert filtered["generation"] == replacement[0]["generation"]
    assert len(new_index["entries"][str(device)]["caddy_routes"]) == 1
    activated, request = stage(node, replacement)
    assert activated["status"] == "persisted_pending"
    assert calls == ["arm", "subscription_only"]
    assert node.rollback(request)["status"] == "rolled_back"
    assert calls == ["arm", "subscription_only", "subscription_only", "disarm"]
    _, rolled_back, _ = node.load(node.current())
    assert rolled_back["entries"][str(device)]["caddy_routes"] == []


def test_stale_security_epoch_rejects_activation(node_state, fresh_snapshot, facts):
    node, calls = node_state
    snapshot = fresh_snapshot
    device = next(iter(snapshot.secrets.devices))
    node.revoke({"node_id": "edge", "events": events(revoke_device(snapshot, device))})
    calls.clear()
    result, _ = stage(node, release(snapshot, facts))
    assert result["status"] == "persisted_pending"
    assert result["checks"][0]["name"] == "stale_security"
    assert calls == []
    assert not node.pending_file.exists()


def test_unknown_release_index_fails_closed(node_state, fresh_snapshot, facts):
    node, calls = node_state
    snapshot = fresh_snapshot
    _, request = stage(node, release(snapshot, facts))
    node.confirm(request)
    index = node.root / "releases" / node.current() / "device-index.json"
    index.write_text('{"unrecognized": {}}')
    device = next(iter(snapshot.secrets.devices))
    result = node.revoke({"node_id": "edge", "events": events(revoke_device(snapshot, device))})
    assert result["status"] == "failed_closed"
    assert node.ledger("edge")["security_epoch"] == 1
    assert calls[-3:] == ["stop_core", "stop_units", "deny"]


def test_reboot_reverts_pending_first_bootstrap(node_state, fresh_snapshot, facts):
    node, _ = node_state
    activated, _ = stage(node, release(fresh_snapshot, facts), bootstrap=True)
    assert activated["status"] == "persisted_pending"
    assert kernel.SSHD.exists()
    assert node.recover(boot=True)["status"] == "rolled_back"
    assert node.current() is None
    assert not node.pending_file.exists()
    assert not kernel.SSHD.exists()


def test_corrupt_pending_release_recovers_cloud_ssh_before_fail_closed(
    node_state, fresh_snapshot, facts, monkeypatch
):
    node, _ = node_state
    _, request = stage(node, release(fresh_snapshot, facts), bootstrap=True)
    generation = node.current()
    index = node.root / "releases" / generation / "device-index.json"
    index.write_text('{"unrecognized": {}}')
    removed = []
    monkeypatch.setattr(kernel, "apply_network", lambda *args, **kwargs: None)
    monkeypatch.setattr(kernel, "replace_tables", lambda docs, tables: removed.extend(tables))
    result = node.rollback(request)
    assert result["status"] == "failed_closed"
    assert node.current() is None
    assert not kernel.SSHD.exists()
    assert ("inet", "vps_guard") in removed
    assert kernel.SECURITY_TABLE not in removed


def test_admin_key_rotation_arms_timer_and_restores_previous_keys(
    node_state, fresh_snapshot, facts, monkeypatch
):
    node, calls = node_state
    prior = b"previous administrator key\n"
    kernel.ADMIN_KEYS.write_bytes(prior)

    def configure_admin_keys(content):
        assert kernel.active(transaction.TIMER)
        kernel.ADMIN_KEYS.write_bytes(content)
        calls.append("keys")

    monkeypatch.setattr(kernel, "configure_admin_keys", configure_admin_keys)
    data = len(b"ssh-ed25519").to_bytes(4, "big") + b"ssh-ed25519" + b"\0" * 36
    key = "ssh-ed25519 " + base64.b64encode(data).decode()
    result, request = stage(node, release(fresh_snapshot, facts), admin_public_keys=[key])
    assert result["status"] == "persisted_pending"
    assert calls[:4] == ["arm", "deny", "keys", "activate"]
    assert kernel.ADMIN_KEYS.read_text() == key + "\n"
    assert node.rollback(request)["status"] == "rolled_back"
    assert kernel.ADMIN_KEYS.read_bytes() == prior


def test_tailscale_connection_and_exit_approval_are_distinct():
    running = {"BackendState": "Running", "Self": {"ExitNodeOption": False}}
    statuses = health.tailscale_checks(running, exit_node=True)
    assert [(item["name"], item["status"]) for item in statuses] == [
        ("tailscale", "pass"),
        ("tailscale_exit_approval", "pending"),
    ]
    approved = {**running, "Self": {"ExitNodeOption": True}}
    assert health.tailscale_checks(approved, exit_node=True)[-1]["status"] == "pass"
    assert len(health.tailscale_checks(running, exit_node=False)) == 1


def test_tailscale_login_url_stays_out_of_health_checks():
    url = "https://login.tailscale.com/a/fixture"
    state = {"BackendState": "NeedsLogin", "AuthURL": url}
    assert health.tailscale_login_url(state) == url
    assert url not in str(health.tailscale_checks(state, exit_node=True))
    assert health.tailscale_login_url({**state, "BackendState": "Running"}) is None
    assert (
        health.tailscale_login_url({**state, "AuthURL": "https://other.example/a/fixture"}) is None
    )
