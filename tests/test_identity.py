import copy

import pytest

from vps_ops.identity import (
    add_device,
    device_public,
    key_pair,
    register_wireguard,
    revoke_device,
    rotate_token,
    union_revocations,
)
from vps_ops.models import AddDeviceRequest
from vps_ops.output import public_data


def request(snapshot, name="Second"):
    return AddDeviceRequest(
        node_id="edge",
        principal_id=next(iter(snapshot.secrets.principals)),
        name=name,
        policy_id="daily",
    )


def test_device_add_requires_no_os_and_assigns_unique_binding(snapshot):
    before = copy.deepcopy(snapshot)
    result = add_device(snapshot, request(snapshot))
    added = next(d for d in result.catalog.devices.values() if d.name == "Second")
    first = next(iter(snapshot.secrets.devices.values()))
    assert added.slot == first.slot + 1
    assert added.variants[0].auth_name != first.variants[0].auth_name
    assert added.variants[0].vless_uuid != first.variants[0].vless_uuid
    view = public_data(device_public(added))
    assert "subscription" not in view and "variants" not in view and "wireguard" not in view
    assert snapshot == before


def test_duplicate_name_does_not_consume_slot(snapshot):
    first = next(iter(snapshot.secrets.devices.values()))
    with pytest.raises(ValueError, match="already in use"):
        add_device(snapshot, request(snapshot, first.name))
    result = add_device(snapshot, request(snapshot))
    assert max(d.slot for d in result.catalog.devices.values()) == first.slot + 1


def test_token_rotation_preserves_protocol_credentials(snapshot):
    first = next(iter(snapshot.secrets.devices.values()))
    result = rotate_token(snapshot, first.id)
    updated = result.catalog.devices[first.id]
    assert updated.variants == first.variants and updated.wireguard == first.wireguard
    assert updated.subscription != first.subscription
    event = result.revocations[0]
    assert event.kind == "subscription_token" and not event.auth_names and not event.source_cidrs


def test_revocation_union_never_reactivates_device(snapshot):
    first = next(iter(snapshot.secrets.devices.values()))
    result = revoke_device(snapshot, first.id)
    merged = union_revocations(snapshot, result.revocations)
    assert merged.catalog.devices[first.id].status == "revoked"
    assert merged.catalog.devices[first.id].variants == ()
    assert (
        union_revocations(
            snapshot.model_copy(update={"secrets": merged.catalog}), result.revocations
        ).catalog
        == merged.catalog
    )


def test_restored_token_stays_withdrawn_and_protocol_credentials_survive(snapshot):
    original = next(iter(snapshot.secrets.devices.values()))
    rotated = rotate_token(snapshot, original.id)
    merged = union_revocations(snapshot, rotated.revocations)
    restored = merged.catalog.devices[original.id]
    assert restored.subscription is None
    assert restored.variants == original.variants
    renewed = rotate_token(snapshot.model_copy(update={"secrets": merged.catalog}), restored.id)
    assert renewed.catalog.devices[original.id].subscription is not None
    assert not renewed.revocations


def test_native_binding_is_first_registration_or_idempotent(snapshot):
    added = add_device(snapshot, request(snapshot))
    current = snapshot.model_copy(update={"secrets": added.catalog})
    device = next(d for d in current.secrets.devices.values() if d.name == "Second")
    _, public = key_pair()
    result = register_wireguard(current, device.id, public)
    current = current.model_copy(update={"secrets": result.catalog})
    assert current.secrets.devices[device.id].wireguard.private_key is None
    assert register_wireguard(current, device.id, public).catalog == current.secrets
    with pytest.raises(ValueError, match="binding changed"):
        register_wireguard(current, device.id, key_pair()[1])
