"""Pure mutations of the control-side identity authority."""

import base64
import hashlib
import ipaddress
import secrets
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from pydantic import SecretStr

from .models import (
    AddDeviceRequest,
    CredentialVariant,
    Device,
    DevicePublic,
    IdentityMutation,
    NodeSecrets,
    Principal,
    RevocationEvent,
    SecretsCatalog,
    SubscriptionToken,
    TailscaleDevice,
    WGSecret,
    WireGuardDevice,
    WorkspaceSnapshot,
)


def key_pair() -> tuple[SecretStr, str]:
    key = X25519PrivateKey.generate()
    private = base64.b64encode(
        key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    ).decode()
    public = base64.b64encode(
        key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode()
    return SecretStr(private), public


def public_key(private: SecretStr) -> str:
    key = X25519PrivateKey.from_private_bytes(
        base64.b64decode(private.get_secret_value(), validate=True)
    )
    return base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def provision_node(snapshot: WorkspaceSnapshot, node_id: str) -> IdentityMutation:
    node = snapshot.fleet.nodes[node_id]
    material = snapshot.secrets.node_secrets.get(node_id, NodeSecrets())
    additions = {}
    if node.ingress.reality.enabled and material.reality_private_key is None:
        private, public = key_pair()
        additions.update(
            reality_private_key=SecretStr(
                base64.b64encode(base64.b64decode(private.get_secret_value()), altchars=b"-_")
                .decode()
                .rstrip("=")
            ),
            reality_public_key=public.replace("+", "-").replace("/", "_").rstrip("="),
            reality_short_id=secrets.token_hex(8),
        )
    if node.ingress.wireguard.enabled and material.wireguard_private_key is None:
        private, public = key_pair()
        additions.update(wireguard_private_key=private, wireguard_public_key=public)
    missing = set(node.tcp_appearance.profiles) - material.helper_passwords.keys()
    if node.tcp_appearance.enabled and missing:
        additions["helper_passwords"] = material.helper_passwords | {
            profile: SecretStr(secrets.token_urlsafe(32)) for profile in sorted(missing)
        }
    material = material.model_copy(update=additions)
    devices = dict(snapshot.secrets.devices)
    for device in devices.values():
        if device.node_id != node_id or device.status != "active" or not device.variants:
            continue
        actor = snapshot.secrets.principals[device.principal_id]
        if not actor.active:
            continue
        present = {variant.profile for variant in device.variants}
        allowed = node.policies[device.policy_id].allowed_tcp_profiles
        variants = tuple(
            _variant(actor.id, profile) for profile in allowed if profile not in present
        )
        if variants:
            devices[device.id] = device.model_copy(
                update={"variants": (*device.variants, *variants)}
            )
    return _result(
        _catalog(
            snapshot,
            node_secrets=snapshot.secrets.node_secrets | {node_id: material},
            devices=devices,
        )
    )


def _token() -> SubscriptionToken:
    token = secrets.token_urlsafe(32)
    return SubscriptionToken(
        token=SecretStr(token), token_sha256=hashlib.sha256(token.encode()).hexdigest()
    )


def _variant(principal_id, profile):
    identifier = uuid4()
    return CredentialVariant(
        id=identifier,
        profile=profile,
        auth_name=f"p_{principal_id.hex}__v_{identifier.hex}",
        vless_uuid=SecretStr(str(uuid4())),
        hy2_password=SecretStr(secrets.token_urlsafe(32)),
        anytls_password=SecretStr(secrets.token_urlsafe(32)),
    )


def _result(catalog: SecretsCatalog, nodes=(), events=()) -> IdentityMutation:
    return IdentityMutation(
        catalog=catalog, revocations=tuple(events), affected_node_ids=tuple(sorted(set(nodes)))
    )


def _catalog(snapshot: WorkspaceSnapshot, **changes) -> SecretsCatalog:
    return snapshot.secrets.model_copy(update=changes)


def add_principal(snapshot: WorkspaceSnapshot, name: str) -> IdentityMutation:
    if not name.strip() or any(
        p.display_name.casefold() == name.casefold() for p in snapshot.secrets.principals.values()
    ):
        raise ValueError("A unique nonempty principal name is required")
    principal = Principal(id=uuid4(), display_name=name)
    return _result(
        _catalog(snapshot, principals=snapshot.secrets.principals | {principal.id: principal})
    )


def device_public(device: Device) -> DevicePublic:
    return DevicePublic(
        id=device.id,
        kind=device.kind,
        principal_id=device.principal_id,
        node_id=device.node_id,
        name=device.name,
        policy_id=device.policy_id,
        status=device.status,
        profiles=tuple(v.profile for v in device.variants),
        wireguard_registered=device.wireguard is not None,
        tailscale_registered=device.tailscale is not None,
    )


def resolve_id(items, identifier):
    matches = [
        item.id
        for item in items.values()
        if str(item.id) == str(identifier)
        or getattr(item, "name", getattr(item, "display_name", "")).casefold()
        == str(identifier).casefold()
    ]
    if len(matches) != 1:
        raise ValueError("Identity must be an ID or an unambiguous display name")
    return matches[0]


def _address(pool: str, slot: int) -> str:
    network = ipaddress.ip_network(pool)
    address = network.network_address + slot
    if address not in network or address == network.broadcast_address:
        raise ValueError("Device slot does not fit the configured WireGuard pool")
    return str(address) + ("/32" if address.version == 4 else "/128")


def add_device(snapshot: WorkspaceSnapshot, request: AddDeviceRequest) -> IdentityMutation:
    node = snapshot.fleet.nodes[request.node_id]
    principal = snapshot.secrets.principals[request.principal_id]
    if not principal.active:
        raise ValueError("Principal is revoked")
    policy = node.policies[request.policy_id]
    existing = [d for d in snapshot.secrets.devices.values() if d.node_id == request.node_id]
    if not request.name.strip() or any(
        d.name.casefold() == request.name.casefold() and d.status == "active" for d in existing
    ):
        raise ValueError("Device name is empty or already in use on this node")
    slot = max((d.slot for d in existing), default=1) + 1
    if slot > 254:
        raise ValueError("This node has exhausted its non-reusable device slots")
    identifier = uuid4()
    variants = []
    subscription = None
    upstreams = dict(snapshot.secrets.upstream_secrets)
    wireguard = None
    if request.kind == "relay":
        if not request.wg_secret_ref or not node.ingress.wireguard.enabled:
            raise ValueError("Relay registration requires a WireGuard secret reference and ingress")
        if request.wg_secret_ref in upstreams:
            shared = upstreams[request.wg_secret_ref]
            if not isinstance(shared, WGSecret):
                raise ValueError("Relay secret reference is not WireGuard material")
            public = public_key(shared.private_key)
        else:
            private, public = key_pair()
            upstreams[request.wg_secret_ref] = WGSecret(private_key=private)
        wireguard = WireGuardDevice(
            public_key=public,
            ipv4=_address(node.ingress.wireguard.ipv4_pool, slot),
            ipv6=_address(node.ingress.wireguard.ipv6_pool, slot)
            if node.ingress.wireguard.ipv6_pool
            else None,
        )
    elif any(
        x.enabled for x in (node.ingress.reality, node.ingress.hysteria2, node.ingress.anytls)
    ):
        for profile in policy.allowed_tcp_profiles:
            variants.append(_variant(principal.id, profile))
        if node.ingress.subscription.enabled:
            subscription = _token()
    device = Device(
        id=identifier,
        kind=request.kind,
        principal_id=principal.id,
        node_id=request.node_id,
        slot=slot,
        name=request.name,
        policy_id=request.policy_id,
        status="active",
        created_at=datetime.now(UTC),
        subscription=subscription,
        variants=tuple(variants),
        wireguard=wireguard,
    )
    return _result(
        _catalog(
            snapshot,
            devices=snapshot.secrets.devices | {identifier: device},
            upstream_secrets=upstreams,
        ),
        (request.node_id,),
    )


def _event(
    snapshot: WorkspaceSnapshot,
    device: Device,
    kind: Literal["device", "subscription_token"],
    **values,
) -> RevocationEvent:
    epoch = (
        max(
            (e.security_epoch for e in snapshot.secrets.revocations if e.node_id == device.node_id),
            default=0,
        )
        + 1
    )
    return RevocationEvent(
        event_id=uuid4(),
        kind=kind,
        node_id=device.node_id,
        security_epoch=epoch,
        created_at=datetime.now(UTC),
        device_id=device.id,
        **values,
    )


def rotate_token(snapshot: WorkspaceSnapshot, device_id: UUID) -> IdentityMutation:
    device = snapshot.secrets.devices[device_id]
    if (
        device.status != "active"
        or not device.variants
        or not snapshot.fleet.nodes[device.node_id].ingress.subscription.enabled
    ):
        raise ValueError("This device has no subscription authorization")
    events = ()
    if device.subscription:
        events = (
            _event(
                snapshot,
                device,
                "subscription_token",
                token_sha256=(device.subscription.token_sha256,),
            ),
        )
    updated = device.model_copy(update={"subscription": _token()})
    catalog = _catalog(
        snapshot,
        devices=snapshot.secrets.devices | {device_id: updated},
        revocations=(*snapshot.secrets.revocations, *events),
    )
    return _result(catalog, (device.node_id,), events)


def set_subscription_exits(
    snapshot: WorkspaceSnapshot, owner_id, alternate_ids
) -> IdentityMutation:
    from .compile import validate_workspace

    device = snapshot.secrets.devices[owner_id]
    if device.status != "active" or device.subscription is None:
        raise ValueError("An active subscription is required")
    if any(snapshot.secrets.devices[identifier].status != "active" for identifier in alternate_ids):
        raise ValueError("Alternate exits must be active")
    updated = device.model_copy(update={"mihomo_alternates": tuple(alternate_ids)})
    catalog = _catalog(snapshot, devices=snapshot.secrets.devices | {owner_id: updated})
    issues = validate_workspace(snapshot.model_copy(update={"secrets": catalog}))
    if issues:
        raise ValueError(issues[0].message)
    return _result(catalog, (device.node_id,))


def revoke_device(snapshot: WorkspaceSnapshot, device_id: UUID) -> IdentityMutation:
    device = snapshot.secrets.devices[device_id]
    if device.status == "revoked":
        return _result(snapshot.secrets, (device.node_id,))
    sources = []
    if device.wireguard:
        sources.extend(x for x in (device.wireguard.ipv4, device.wireguard.ipv6) if x)
    if device.tailscale:
        sources.append(device.tailscale.ipv4 + "/32")
        if device.tailscale.ipv6:
            sources.append(device.tailscale.ipv6 + "/128")
    event = _event(
        snapshot,
        device,
        "device",
        auth_names=tuple(v.auth_name for v in device.variants),
        token_sha256=(device.subscription.token_sha256,) if device.subscription else (),
        wg_public_keys=(device.wireguard.public_key,) if device.wireguard else (),
        source_cidrs=tuple(sources),
    )
    updated = device.model_copy(
        update={
            "status": "revoked",
            "subscription": None,
            "variants": (),
            "wireguard": None,
            "tailscale": None,
        }
    )
    catalog = _catalog(
        snapshot,
        devices=snapshot.secrets.devices | {device_id: updated},
        revocations=(*snapshot.secrets.revocations, event),
    )
    return _result(catalog, (device.node_id,), (event,))


def revoke_principal(snapshot: WorkspaceSnapshot, principal_id: UUID) -> IdentityMutation:
    current = snapshot
    events = []
    nodes = []
    for device in snapshot.secrets.devices.values():
        if device.principal_id == principal_id:
            mutation = revoke_device(current, device.id)
            current = current.model_copy(update={"secrets": mutation.catalog})
            events.extend(mutation.revocations)
            nodes.extend(mutation.affected_node_ids)
    principal = current.secrets.principals[principal_id].model_copy(update={"active": False})
    catalog = current.secrets.model_copy(
        update={"principals": current.secrets.principals | {principal_id: principal}}
    )
    return _result(catalog, nodes, events)


def register_wireguard(
    snapshot: WorkspaceSnapshot, device_id: UUID, public: str | None = None
) -> IdentityMutation:
    device = snapshot.secrets.devices[device_id]
    node = snapshot.fleet.nodes[device.node_id]
    if device.status != "active" or not node.ingress.wireguard.enabled:
        raise ValueError("Active device and WireGuard ingress are required")
    if device.wireguard:
        if public is None or public == device.wireguard.public_key:
            return _result(snapshot.secrets, (device.node_id,))
        raise ValueError("WireGuard binding changed; register a new device and revoke the old one")
    private = None
    if public is None:
        private, public = key_pair()
    if len(base64.b64decode(public, validate=True)) != 32:
        raise ValueError("WireGuard public key must contain 32 bytes")
    peer = WireGuardDevice(
        public_key=public,
        private_key=private,
        ipv4=_address(node.ingress.wireguard.ipv4_pool, device.slot),
        ipv6=_address(node.ingress.wireguard.ipv6_pool, device.slot)
        if node.ingress.wireguard.ipv6_pool
        else None,
    )
    updated = device.model_copy(update={"wireguard": peer})
    return _result(
        _catalog(snapshot, devices=snapshot.secrets.devices | {device_id: updated}),
        (device.node_id,),
    )


def register_tailscale(
    snapshot: WorkspaceSnapshot, device_id: UUID, binding: TailscaleDevice
) -> IdentityMutation:
    device = snapshot.secrets.devices[device_id]
    if (
        device.status != "active"
        or not snapshot.fleet.nodes[device.node_id].ingress.tailscale.enabled
    ):
        raise ValueError("Active device and Tailscale ingress are required")
    if device.tailscale and device.tailscale != binding:
        raise ValueError("Tailscale identity changed; register a new device and revoke the old one")
    updated = device.model_copy(update={"tailscale": binding})
    return _result(
        _catalog(snapshot, devices=snapshot.secrets.devices | {device_id: updated}),
        (device.node_id,),
    )


def union_revocations(
    snapshot: WorkspaceSnapshot, events: tuple[RevocationEvent, ...]
) -> IdentityMutation:
    merged = {event.event_id: event for event in snapshot.secrets.revocations}
    for event in events:
        if event.event_id in merged and merged[event.event_id] != event:
            raise ValueError("A revocation event ID has conflicting content")
        merged[event.event_id] = event
    revoked = {event.device_id for event in merged.values() if event.kind == "device"}
    withdrawn_tokens = {digest for event in merged.values() for digest in event.token_sha256}
    devices = {}
    for key, item in snapshot.secrets.devices.items():
        if key in revoked:
            item = item.model_copy(
                update={
                    "status": "revoked",
                    "subscription": None,
                    "variants": (),
                    "wireguard": None,
                    "tailscale": None,
                }
            )
        elif item.subscription and item.subscription.token_sha256 in withdrawn_tokens:
            item = item.model_copy(update={"subscription": None})
        devices[key] = item
    catalog = _catalog(
        snapshot,
        devices=devices,
        revocations=tuple(
            sorted(merged.values(), key=lambda e: (e.node_id, e.security_epoch, str(e.event_id)))
        ),
    )
    return _result(catalog, (e.node_id for e in events))
