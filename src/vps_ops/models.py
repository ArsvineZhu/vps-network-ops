"""Product data contracts for implementation; no controller or node implementation.

Copy into src/vps_ops/models.py and add the semantic validation required by the
Spec. Test fixtures use documentation addresses and non-production secrets.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

Port = Annotated[int, Field(ge=1, le=65535)]
DeviceSlot = Annotated[int, Field(ge=2, le=254)]
RouteSlot = Annotated[int, Field(ge=1, le=32)]
TcpProfile = Literal["native", "Windows", "Apple"]
ClientHint = Literal["neutral", "Windows", "Apple"]
CapabilityState = Literal["unverified", "verified", "rejected"]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    @model_validator(mode="after")
    def semantic_fields(self):
        validate_fields(self)
        return self


class Endpoint(Model):
    host: str
    port: Port


class SSHSpec(Model):
    host: str
    port: Port = 22
    bootstrap_user: str = "root"
    admin_user: Literal["vps-admin"] = "vps-admin"
    identity_file: Path
    host_key: str | None = None


class PublicSpec(Model):
    ipv4: str
    ipv6: str | None = None
    endpoint_host: str


class ManagementSpec(Model):
    admin_public_keys: tuple[str, ...]
    emergency_ipv4_cidrs: tuple[str, ...] = ()
    emergency_ipv6_cidrs: tuple[str, ...] = ()
    tailscale_admin_ipv4_cidrs: tuple[str, ...] = ()
    tailscale_admin_ipv6_cidrs: tuple[str, ...] = ()
    fail2ban: bool = False


class RealityIngress(Model):
    enabled: bool = True
    port: Port = 443
    cover_host: str
    target: Literal["127.0.0.1:10443"] = "127.0.0.1:10443"


class TLSIngress(Model):
    enabled: bool
    port: Port
    server_name: str


class SubscriptionIngress(Model):
    enabled: bool = True
    host: str
    port: Port = 8443


class WireGuardIngress(Model):
    enabled: bool = False
    port: Port = 51820
    ipv4_pool: str = "10.88.0.0/24"
    ipv6_pool: str | None = None
    mtu: Literal["auto"] | int = "auto"


class TailscaleIngress(Model):
    enabled: bool = False
    advertise_exit_node: bool = False
    tag: str


class IngressSpec(Model):
    reality: RealityIngress
    hysteria2: TLSIngress
    anytls: TLSIngress
    subscription: SubscriptionIngress
    wireguard: WireGuardIngress
    tailscale: TailscaleIngress


class ResolverSpec(Model):
    url: str
    bootstrap_ipv4: tuple[str, ...]
    bootstrap_ipv6: tuple[str, ...] = ()


class DNSSpec(Model):
    resolvers: dict[str, ResolverSpec]


class DirectEgress(Model):
    kind: Literal["direct"] = "direct"
    ipv4: bool = True
    ipv6: bool = False


class WGEgress(Model):
    kind: Literal["wireguard"] = "wireguard"
    route_slot: RouteSlot
    peer_node_id: str
    peer_device_id: UUID
    secret_ref: str
    mtu: Literal["auto"] | int = "auto"


class ProxyAuthentication(Model):
    kind: Literal["source-ip", "password"]
    secret_ref: str | None = None


class ExitIdentity(Model):
    mode: Literal["fixed", "sticky"]
    expected_ipv4: str
    expected_ipv6: str | None = None
    provider_session_id: str = ""


class CommercialEgress(Model):
    kind: Literal["commercial"] = "commercial"
    protocol: Literal["socks5", "http-connect", "https-connect"]
    endpoint: Endpoint
    authentication: ProxyAuthentication
    identity: ExitIdentity
    udp: bool = False
    ipv6_targets: bool = False
    tls_server_name: str | None = None
    udp_relay_cidrs: tuple[str, ...] = ()
    udp_relay_ports: tuple[Port, ...] = ()
    label: str | None = Field(default=None, min_length=1, max_length=32)
    quota_bytes: int | None = Field(default=None, gt=0)


EgressSpec = Annotated[DirectEgress | WGEgress | CommercialEgress, Field(discriminator="kind")]


class PolicySpec(Model):
    egress: str
    resolver: str
    allowed_tcp_profiles: tuple[TcpProfile, ...] = ("native",)
    udp: bool = False
    ipv6: bool = False
    require_encrypted_upstream: bool = False
    client_rule_group: str


class ClientRuleGroup(Model):
    domestic_direct: bool = True
    adblock: bool = True
    reject_services: tuple[str, ...] = ("openai", "anthropic")
    tun_enabled: bool = False
    preferred_protocol: Literal["vless", "hysteria2", "anytls"] = "vless"


class TcpAppearanceSpec(Model):
    enabled: bool = False
    profiles: tuple[Literal["Windows", "Apple"], ...] = ()


class BackupSpec(Model):
    enabled: bool = False
    repository: str | None = None
    secret_ref: str | None = None


class NodeSpec(Model):
    ssh: SSHSpec
    roles: tuple[Literal["host", "egress", "relay"], ...]
    public: PublicSpec
    management: ManagementSpec
    ingress: IngressSpec
    dns: DNSSpec
    egresses: dict[str, EgressSpec]
    policies: dict[str, PolicySpec]
    client_rule_groups: dict[str, ClientRuleGroup]
    tcp_appearance: TcpAppearanceSpec
    backup: BackupSpec


class Fleet(Model):
    nodes: dict[str, NodeSpec]


class CloudflareDNSSecret(Model):
    token: SecretStr
    zone_id: str
    acme_email: str


class NodeSecrets(Model):
    reality_private_key: SecretStr | None = None
    reality_public_key: str | None = None
    reality_short_id: str | None = None
    wireguard_private_key: SecretStr | None = None
    wireguard_public_key: str | None = None
    cloudflare_dns: CloudflareDNSSecret | None = None
    helper_passwords: dict[Literal["Windows", "Apple"], SecretStr] = Field(default_factory=dict)


class ProxySecret(Model):
    kind: Literal["proxy"] = "proxy"
    username: SecretStr
    password: SecretStr


class WGSecret(Model):
    kind: Literal["wireguard"] = "wireguard"
    private_key: SecretStr
    preshared_key: SecretStr | None = None


class BackupSecret(Model):
    kind: Literal["backup"] = "backup"
    password: SecretStr
    ssh_private_key: SecretStr


UpstreamSecret = Annotated[ProxySecret | WGSecret | BackupSecret, Field(discriminator="kind")]


class Principal(Model):
    id: UUID
    display_name: str
    active: bool = True


class SubscriptionToken(Model):
    token: SecretStr
    token_sha256: str


class CredentialVariant(Model):
    id: UUID
    profile: TcpProfile
    auth_name: str
    vless_uuid: SecretStr
    hy2_password: SecretStr
    anytls_password: SecretStr


class WireGuardDevice(Model):
    public_key: str
    private_key: SecretStr | None = None
    ipv4: str
    ipv6: str | None = None


class TailscaleDevice(Model):
    node_id: str
    ipv4: str
    ipv6: str | None = None


class Device(Model):
    id: UUID
    kind: Literal["client", "relay"] = "client"
    principal_id: UUID
    node_id: str
    slot: DeviceSlot
    name: str
    policy_id: str
    status: Literal["active", "revoked"]
    created_at: datetime
    subscription: SubscriptionToken | None
    variants: tuple[CredentialVariant, ...]
    mihomo_alternates: tuple[UUID, ...] = ()
    wireguard: WireGuardDevice | None = None
    tailscale: TailscaleDevice | None = None


class RevocationEvent(Model):
    event_id: UUID
    kind: Literal["device", "subscription_token"]
    node_id: str
    security_epoch: int
    created_at: datetime
    device_id: UUID
    auth_names: tuple[str, ...] = ()
    token_sha256: tuple[str, ...] = ()
    wg_public_keys: tuple[str, ...] = ()
    source_cidrs: tuple[str, ...] = ()


class SecretsCatalog(Model):
    node_secrets: dict[str, NodeSecrets]
    upstream_secrets: dict[str, UpstreamSecret]
    principals: dict[UUID, Principal]
    devices: dict[UUID, Device]
    revocations: tuple[RevocationEvent, ...]


class CapabilityResult(Model):
    endpoint_digest: str
    tested_at: datetime
    probe_version: str
    tcp: CapabilityState
    udp: CapabilityState
    ipv6: CapabilityState
    tls: CapabilityState
    observed_exit: tuple[str, ...]
    endpoint_addresses: tuple[str, ...] = ()
    udp_relays: tuple[Endpoint, ...] = ()
    reason: str


class CheckResult(Model):
    name: str
    status: Literal["pass", "fail", "pending", "skip"]
    detail: str


class OperationResult(Model):
    status: Literal[
        "applied", "persisted_pending", "rolled_back", "failed_closed", "busy", "pending_external"
    ]
    node_id: str
    transaction_id: UUID | None
    generation: str | None
    security_epoch: int
    checks: tuple[CheckResult, ...]
    affected_services: tuple[str, ...]
    message: str


class UserLocation(Model):
    file: str
    inbound_tag: str
    auth_name: str


class CaddyRouteLocation(Model):
    file: str
    id: str
    token_sha256: str


class WGPeerLocation(Model):
    file: str
    public_key: str


class ReleaseDeviceEntry(Model):
    device_id: UUID
    auth_names: tuple[str, ...]
    singbox_users: tuple[UserLocation, ...]
    caddy_routes: tuple[CaddyRouteLocation, ...]
    subscription_root: str
    subscription_dependencies: tuple[UUID, ...] = ()
    wireguard_peers: tuple[WGPeerLocation, ...]
    source_cidrs: tuple[str, ...]
    instances: tuple[str, ...]


class ReleaseDeviceIndex(Model):
    entries: dict[UUID, ReleaseDeviceEntry]


class RevocationLedger(Model):
    node_id: str
    security_epoch: int
    events: tuple[RevocationEvent, ...]


class PendingTransaction(Model):
    transaction_id: UUID
    node_id: str
    before_generation: str | None
    after_generation: str
    started_at: datetime
    deadline: datetime
    security_epoch: int
    state: Literal["armed", "activated"]


class ValidationIssue(Model):
    location: tuple[str | int, ...]
    code: str
    message: str


class WorkspaceSnapshot(Model):
    workspace: Path
    fleet: Fleet
    secrets: SecretsCatalog
    capabilities: tuple[CapabilityResult, ...]
    input_digest: str


class AddDeviceRequest(Model):
    node_id: str
    principal_id: UUID
    name: str
    policy_id: str
    kind: Literal["client", "relay"] = "client"
    wg_secret_ref: str | None = None


class IdentityMutation(Model):
    catalog: SecretsCatalog
    revocations: tuple[RevocationEvent, ...]
    affected_node_ids: tuple[str, ...]


class KernelCapabilities(Model):
    wireguard: bool
    tun: bool
    nftables: bool
    network_namespaces: bool
    tproxy: bool
    cgroup_v2: bool


class ListeningSocket(Model):
    address: str
    protocol: Literal["tcp", "udp"]
    port: Port
    owner: str


class NodeFacts(Model):
    os_id: Literal["ubuntu", "debian"]
    version_id: Literal["24.04", "26.04", "13"]
    architecture: Literal["amd64", "arm64"]
    python_version: str
    systemd_version: int
    ssh_host_fingerprint: str
    wan_interface: str
    wan_route_mtu_v4: int
    wan_route_mtu_v6: int | None
    default_gateway_v4: str | None
    default_gateway_v6: str | None
    public_ipv4: str
    public_ipv6: str | None
    tailscale_ipv4: str | None
    tailscale_ipv6: str | None
    occupied_rule_priorities_v4: tuple[int, ...]
    occupied_rule_priorities_v6: tuple[int, ...]
    occupied_route_tables: tuple[int, ...]
    nft_tables: tuple[str, ...]
    local_route_cidrs: tuple[str, ...]
    listeners: tuple[ListeningSocket, ...]
    capabilities: KernelCapabilities
    current_generation: str | None = None
    security_epoch: int = 0
    managed_network_objects: NetworkObjects | None = None


class ExposureSpec(Model):
    service: str
    listen: str
    protocol: Literal["tcp", "udp"]
    port: Port
    source_cidrs: tuple[str, ...]
    owner: str
    public: bool = True


class ResolvedPath(Model):
    device_id: UUID
    variant_id: UUID | None
    ingress: Literal["reality", "hysteria2", "anytls", "wireguard", "tailscale"]
    egress_id: str
    profile: TcpProfile
    tcp_origin: Literal["client_kernel", "client_userspace", "vps", "provider"]
    packet_forwarding: bool
    dns_tag: str
    udp_allowed: bool
    ipv6_allowed: bool
    encrypted_hops: tuple[str, ...]


class NftTablePlan(Model):
    family: Literal["inet", "ip", "ip6"]
    name: str
    artifact: str
    rollback_allowed: bool


class RoutePlan(Model):
    family: Literal[4, 6]
    table: int
    destination: str
    kind: Literal["unicast", "local", "unreachable"]
    device: str | None = None
    gateway: str | None = None
    preferred_source: str | None = None
    metric: int = 100


class RulePlan(Model):
    family: Literal[4, 6]
    priority: int
    table: int
    source_cidr: str | None = None
    fwmark: int | None = None
    fwmask: int | None = None


class InterfacePlan(Model):
    name: str
    kind: Literal["wireguard", "veth"]
    addresses: tuple[str, ...]
    mtu: int
    namespace: str | None = None
    peer_interface: str | None = None
    configuration_artifact: str | None = None


class ResolvedWGLink(Model):
    egress_id: str
    interface: str
    endpoint: Endpoint
    local_port: Port
    peer_public_key: str
    secret_ref: str
    endpoint_addresses: tuple[str, ...]


class NativeSource(Model):
    device_id: UUID
    slot: DeviceSlot
    interface: Literal["wg-clients", "tailscale0"]
    cidr: str
    egress_id: str
    dns_tag: str
    udp: bool
    ipv6: bool


class RelaySNATPlan(Model):
    egress_id: str
    out_interface: str
    authorized_sources_v4: tuple[str, ...]
    authorized_sources_v6: tuple[str, ...]
    snat_ipv4: str
    snat_ipv6: str | None
    peer_node_id: str
    peer_device_id: UUID


class NetworkPlan(Model):
    nft_tables: tuple[NftTablePlan, ...]
    routes: tuple[RoutePlan, ...]
    rules: tuple[RulePlan, ...]
    interfaces: tuple[InterfacePlan, ...]
    relay_snat: tuple[RelaySNATPlan, ...]
    native_dns_source_cidrs: tuple[str, ...]
    commercial_source_cidrs: tuple[str, ...]
    namespaces: tuple[Literal["vps-win", "vps-apple"], ...] = ()


class ServiceSpec(Model):
    unit: str
    user: str
    group: str
    capabilities: tuple[str, ...]
    address_families: tuple[str, ...]
    after: tuple[str, ...]
    requires: tuple[str, ...]
    configuration_artifacts: tuple[str, ...]
    restart_on_change: bool


HealthKind = Literal[
    "ssh_admin",
    "service_state",
    "subscription",
    "proxy_path",
    "native_dns",
    "wireguard_path",
    "udp_relay",
]
ArtifactKind = Literal[
    "singbox", "caddy", "wireguard-model", "nft", "route-plan", "systemd", "static"
]
ValidatorKind = Literal[
    "singbox_check", "caddy_validate", "nft_check", "sshd_check", "wireguard_model", "json", "none"
]


class HealthCheckSpec(Model):
    kind: HealthKind
    target: str | None = None
    source: str | None = None
    egress_id: str | None = None


class RenderedFile(Model):
    relative_path: str
    target: PurePosixPath
    kind: ArtifactKind
    content: bytes = Field(repr=False)
    owner: str
    group: str
    mode: str
    secret: bool
    validator: ValidatorKind
    consumers: tuple[str, ...]


class ManifestFile(Model):
    path: str
    target: PurePosixPath
    kind: ArtifactKind
    sha256: str
    owner: str
    group: str
    mode: str
    secret: bool
    consumers: tuple[str, ...]


class NetworkObjects(Model):
    nft_tables: tuple[str, ...]
    route_tables: tuple[int, ...]
    rule_priorities: tuple[int, ...]
    interfaces: tuple[str, ...]


class ReleaseManifest(Model):
    node_id: str
    generation: str
    input_digest: str
    security_epoch: int
    previous_generation: str | None
    device_index_file: Literal["device-index.json"] = "device-index.json"
    binary_versions: dict[str, str]
    files: tuple[ManifestFile, ...]
    network_objects: NetworkObjects
    health_checks: tuple[HealthKind, ...]


class ReleaseBundle(Model):
    manifest: ReleaseManifest
    device_index: ReleaseDeviceIndex
    files: tuple[RenderedFile, ...]


class CompiledNode(Model):
    node_id: str
    input_digest: str
    security_epoch: int
    node: NodeSpec
    facts: NodeFacts
    node_secrets: NodeSecrets
    upstream_secrets: dict[str, UpstreamSecret]
    devices: tuple[Device, ...]
    paths: tuple[ResolvedPath, ...]
    native_sources: tuple[NativeSource, ...]
    wireguard_peer_psks: dict[UUID, SecretStr]
    commercial_servers: dict[str, str]
    commercial_capabilities: dict[str, CapabilityResult]
    exposures: tuple[ExposureSpec, ...]
    network_plan: NetworkPlan
    wireguard_links: tuple[ResolvedWGLink, ...]
    services: tuple[ServiceSpec, ...]
    device_index: ReleaseDeviceIndex
    health_checks: tuple[HealthCheckSpec, ...]


class SubscriptionArtifact(Model):
    device_id: UUID
    format: Literal["mihomo", "shadowrocket"]
    client_hint: ClientHint
    profile: TcpProfile | Literal["auto"]
    relative_path: str
    content: bytes = Field(repr=False)
    token_sha256: str
    route_id: str


class DevicePublic(Model):
    id: UUID
    kind: Literal["client", "relay"]
    principal_id: UUID
    node_id: str
    name: str
    policy_id: str
    status: Literal["active", "revoked"]
    profiles: tuple[TcpProfile, ...]
    wireguard_registered: bool
    tailscale_registered: bool


def validate_fields(value: Model) -> None:
    """Validate local invariants; fleet reference and path rules belong to the compiler."""
    import hashlib
    import ipaddress
    import re

    if isinstance(value, Fleet):
        if any(not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", key) for key in value.nodes):
            raise ValueError("Node IDs must be lowercase slugs of at most 32 characters")
    if isinstance(value, NodeSpec) and "host" not in value.roles:
        raise ValueError("Every node requires the host role")
    if isinstance(value, NodeSpec):
        for mapping in (
            value.egresses,
            value.policies,
            value.dns.resolvers,
            value.client_rule_groups,
        ):
            if any(not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", key) for key in mapping):
                raise ValueError(
                    "Configuration references must be lowercase IDs of at most 32 characters"
                )
    if isinstance(value, (PublicSpec, WireGuardDevice, TailscaleDevice)):
        for name, family in (("ipv4", 4), ("ipv6", 6)):
            address = getattr(value, name)
            if address and ipaddress.ip_interface(address).version != family:
                raise ValueError(f"{name} has the wrong address family")
        if isinstance(value, WireGuardDevice):
            for address in (value.ipv4, value.ipv6):
                if address:
                    interface = ipaddress.ip_interface(address)
                    if interface.network.prefixlen != interface.max_prefixlen:
                        raise ValueError("WireGuard peer sources must be exact /32 or /128")
    if isinstance(value, CredentialVariant):
        UUID(value.vless_uuid.get_secret_value())
    if isinstance(value, SubscriptionToken):
        token = value.token.get_secret_value()
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            raise ValueError("Subscription tokens must contain 32 base64url bytes")
        if hashlib.sha256(token.encode()).hexdigest() != value.token_sha256:
            raise ValueError("Subscription token digest does not match")
    if isinstance(value, Device):
        if not value.name.strip() or any(ord(c) < 32 for c in value.name):
            raise ValueError("A visible device name is required")
        if value.created_at.utcoffset() is None:
            raise ValueError("Device timestamps must have a timezone")
        if value.kind == "relay" and (
            value.subscription
            or value.variants
            or value.tailscale
            or (value.status == "active" and not value.wireguard)
        ):
            raise ValueError("Relay devices require only WireGuard authorization")
        if len({variant.profile for variant in value.variants}) != len(value.variants):
            raise ValueError("Device credential profiles must be unique")
    if isinstance(value, RevocationEvent):
        if value.security_epoch < 1 or value.created_at.utcoffset() is None:
            raise ValueError("Revocations require a positive epoch and timezone")
        if value.kind == "subscription_token" and (
            value.auth_names or value.wg_public_keys or value.source_cidrs or not value.token_sha256
        ):
            raise ValueError("Token revocation may revoke only subscription token digests")
    if isinstance(value, CommercialEgress):
        if value.tls_server_name and value.protocol != "https-connect":
            raise ValueError("Only HTTPS CONNECT accepts a TLS server name")
        if value.protocol != "socks5" and value.udp:
            raise ValueError("HTTP CONNECT is TCP-only")
        if value.authentication.kind == "password" and not value.authentication.secret_ref:
            raise ValueError("Password authentication requires a secret reference")
    if isinstance(value, WireGuardIngress):
        if ipaddress.ip_network(value.ipv4_pool).version != 4:
            raise ValueError("The WireGuard IPv4 pool must be IPv4")
        if value.ipv6_pool and ipaddress.ip_network(value.ipv6_pool).version != 6:
            raise ValueError("The WireGuard IPv6 pool must be IPv6")
    if isinstance(value, NodeFacts):
        if (value.os_id == "debian") != (value.version_id == "13"):
            raise ValueError("Unsupported OS/version combination")
    if isinstance(value, (RenderedFile, ManifestFile)):
        relative_name = value.relative_path if isinstance(value, RenderedFile) else value.path
        relative = PurePosixPath(relative_name)
        if relative.is_absolute() or ".." in relative.parts or "\\" in relative_name:
            raise ValueError("Release paths must be relative and confined")
        if not value.target.is_absolute() or ".." in value.target.parts:
            raise ValueError("Managed targets must be absolute and confined")
