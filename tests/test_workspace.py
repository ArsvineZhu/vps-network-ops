"""Exercise the actual Vault persistence boundary on the Linux controller."""

import os
import shutil

import pytest

from vps_ops.identity import add_device, device_public
from vps_ops.models import AddDeviceRequest
from vps_ops.output import public_data
from vps_ops.workspace import (
    _write_catalog,
    initialize_workspace,
    load_workspace,
    mutate_workspace,
)

pytestmark = pytest.mark.skipif(
    os.name != "posix" or not shutil.which("ansible-vault"), reason="Linux Ansible Vault required"
)


def test_vault_round_trip_and_failed_publication_preserve_authority(
    snapshot, tmp_path, monkeypatch
):
    import yaml

    workspace = tmp_path / "workspace"
    password = tmp_path / "password"
    password.write_text("disposable test password\n")
    password.chmod(0o600)
    initialize_workspace(workspace, password)
    fleet = workspace / "fleet.yaml"
    fleet.write_text(yaml.safe_dump(snapshot.fleet.model_dump(mode="json")))
    _write_catalog(workspace, snapshot.secrets, password)
    assert load_workspace(workspace, password).secrets == snapshot.secrets
    request = AddDeviceRequest(
        node_id="edge",
        principal_id=next(iter(snapshot.secrets.principals)),
        name="Laptop",
        policy_id="daily",
    )
    original = (workspace / "secrets.vault.yaml").read_bytes()
    replace = os.replace

    def interrupted(source, target):
        if target == workspace / "secrets.vault.yaml":
            raise OSError("simulated interruption before publication")
        return replace(source, target)

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", interrupted)
        with pytest.raises(OSError, match="interruption"):
            mutate_workspace(workspace, password, lambda current: add_device(current, request))
    assert (workspace / "secrets.vault.yaml").read_bytes() == original
    mutation = mutate_workspace(workspace, password, lambda current: add_device(current, request))
    reread = load_workspace(workspace, password)
    assert reread.secrets == mutation.catalog
    changed = next(d for d in reread.secrets.devices.values() if d.name == "Laptop")
    report = str(public_data(device_public(changed)))
    assert changed.variants[0].vless_uuid.get_secret_value() not in report
    assert changed.subscription is not None
    assert changed.subscription.token.get_secret_value() not in report
