import hashlib
from pathlib import Path

import pytest
import yaml

from vps_ops.models import Fleet, NodeFacts, SecretsCatalog, WorkspaceSnapshot


def pytest_addoption(parser):
    parser.addoption(
        "--inventory", type=Path, default=None, help="Explicit integration-test VM inventory"
    )


@pytest.fixture
def snapshot(tmp_path):
    return load_snapshot(tmp_path)


def load_snapshot(path, scenario="direct-egress"):
    root = Path(__file__).parents[1]
    secret_name = (
        "secrets-wg-relay.example"
        if scenario == "wg-relay"
        else "secrets-host-only.example"
        if scenario == "host-only"
        else "secrets.example"
    )
    fleet = Fleet.model_validate(
        yaml.safe_load((root / "examples" / (scenario + ".yaml")).read_text())
    )
    secrets = SecretsCatalog.model_validate(
        yaml.safe_load((root / "examples" / (secret_name + ".yaml")).read_text())
    )
    return WorkspaceSnapshot(
        workspace=path,
        fleet=fleet,
        secrets=secrets,
        capabilities=(),
        input_digest=hashlib.sha256(scenario.encode()).hexdigest(),
    )


@pytest.fixture
def facts():
    return NodeFacts.model_validate_json(
        (Path(__file__).parent / "fixtures/platform/node-facts.json").read_bytes()
    )


@pytest.fixture
def vm_inventory(request):
    path = request.config.getoption("--inventory")
    if path is None:
        pytest.skip("Provide an explicit --inventory of purpose: integration-test VMs")
    inventory = yaml.safe_load(path.read_text())
    nodes = inventory.get("all", {}).get("hosts", {})
    if not nodes or any(node.get("purpose") != "integration-test" for node in nodes.values()):
        pytest.fail("Every inventory host must explicitly declare purpose: integration-test")
    return inventory
