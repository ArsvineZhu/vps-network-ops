"""Compile immutable fleet inputs into authorized paths and owned host resources."""

import hashlib
import ipaddress
import re
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import SecretStr

from .files import canonical_json
from .identity import public_key
from .models import (
    CaddyRouteLocation,
    CapabilityResult,
    CommercialEgress,
    CompiledNode,
    DirectEgress,
    Endpoint,
    ExposureSpec,
    HealthCheckSpec,
    InterfacePlan,
    NativeSource,
    NetworkPlan,
    NftTablePlan,
    NodeFacts,
    NodeSecrets,
    NodeSpec,
    ProxySecret,
    RealityIngress,
    RelaySNATPlan,
    ReleaseDeviceEntry,
    ReleaseDeviceIndex,
    ResolvedPath,
    ResolvedWGLink,
    RoutePlan,
    RulePlan,
    ServiceSpec,
    TailscaleDevice,
    TLSIngress,
    UserLocation,
    ValidationIssue,
    WGEgress,
    WGPeerLocation,
    WGSecret,
    WireGuardDevice,
    WorkspaceSnapshot,
)
from .topology import APPEARANCE_NETWORKS, AppearanceProfile, host_cidr, subscription_alternates


def _capability(snapshot, egress):
    return max(
        (item for item in snapshot.capabilities if item.endpoint_digest == endpoint_digest(egress)),
        key=lambda item: item.tested_at,
        default=None,
    )


def _commercial_servers(egress, capability):
    try:
        return (str(ipaddress.ip_address(egress.endpoint.host)),)
    except ValueError:
        return tuple(str(ipaddress.ip_address(item)) for item in capability.endpoint_addresses)


def cover_name(node: NodeSpec) -> str:
    for enabled, name in (
        (node.ingress.reality.enabled, node.ingress.reality.cover_host),
        (node.ingress.hysteria2.enabled, node.ingress.hysteria2.server_name),
        (node.ingress.anytls.enabled, node.ingress.anytls.server_name),
    ):
        if enabled:
            return name
    raise ValueError("No public protocol is enabled")


def _project_networks(node: NodeSpec):
    pools = []
    if node.ingress.wireguard.enabled:
        pools.extend(
            ipaddress.ip_network(value)
            for value in (node.ingress.wireguard.ipv4_pool, node.ingress.wireguard.ipv6_pool)
            if value
        )
    if node.tcp_appearance.enabled:
        pools.extend(
            ipaddress.ip_network(f"{profile.address}/30", strict=False)
            for profile in APPEARANCE_NETWORKS.values()
        )
    return pools


def endpoint_digest(egress: CommercialEgress) -> str:
    value = {
        "protocol": egress.protocol,
        "endpoint": egress.endpoint.model_dump(),
        "authentication": egress.authentication.model_dump(),
    }
    return hashlib.sha256(canonical_json(value)).hexdigest()


def calculate_mtu(
    route_mtu: int, outer_family: int | None, cap: int | None = None, *, ipv6: bool = False
) -> int:
    mtu = min(1400, route_mtu - (60 if outer_family == 4 else 80), cap or 65535)
    if mtu < 576 or ipv6 and mtu < 1280:
        raise ValueError(
            "Underlay MTU cannot carry the requested address family; explicitly select IPv4-only"
        )
    return mtu


def validate_workspace(snapshot: WorkspaceSnapshot) -> tuple[ValidationIssue, ...]:
    issues = []

    def issue(location, message):
        issues.append(
            ValidationIssue(location=tuple(location), code="invalid_configuration", message=message)
        )

    gateways = [
        n
        for n in snapshot.fleet.nodes.values()
        if n.ingress.tailscale.enabled and n.ingress.tailscale.advertise_exit_node
    ]
    if len(gateways) > 1:
        issue(("nodes",), "Only one managed Tailscale exit/DNS gateway is supported")
    auth_names, credentials, slots, addresses, wg_keys, tailscale_ids, token_digests = (
        set(),
        set(),
        set(),
        set(),
        set(),
        set(),
        set(),
    )
    revoked = {e.device_id for e in snapshot.secrets.revocations if e.kind == "device"}
    revoked_tokens = {digest for e in snapshot.secrets.revocations for digest in e.token_sha256}
    relay_peers = set()
    for identifier, principal in snapshot.secrets.principals.items():
        if principal.id != identifier:
            issue(("principals", str(identifier)), "Principal dictionary key differs from its ID")
    for identifier, node in snapshot.fleet.nodes.items():
        node_location = ("nodes", identifier)
        secret = snapshot.secrets.node_secrets.get(identifier, NodeSecrets())
        for family, cidrs in (
            (4, node.management.emergency_ipv4_cidrs + node.management.tailscale_admin_ipv4_cidrs),
            (6, node.management.emergency_ipv6_cidrs + node.management.tailscale_admin_ipv6_cidrs),
        ):
            for cidr in cidrs:
                if ipaddress.ip_network(cidr, strict=False).version != family:
                    issue(node_location, "Management source CIDR has the wrong address family")
        enabled_tls = {
            name
            for enabled, name in (
                (node.ingress.reality.enabled, node.ingress.reality.cover_host),
                (node.ingress.hysteria2.enabled, node.ingress.hysteria2.server_name),
                (node.ingress.anytls.enabled, node.ingress.anytls.server_name),
            )
            if enabled
        }
        if len(enabled_tls) > 1:
            issue(node_location, "Public protocols must share one cover certificate name")
        if node.ingress.subscription.enabled and not enabled_tls:
            issue(node_location, "Subscriptions require at least one public proxy protocol")
        if node.ingress.tailscale.advertise_exit_node and not node.ingress.tailscale.enabled:
            issue(node_location, "The Tailscale exit requires Tailscale ingress")
        if not (
            node.management.emergency_ipv4_cidrs
            or node.management.emergency_ipv6_cidrs
            or node.ingress.tailscale.enabled
            and (
                node.management.tailscale_admin_ipv4_cidrs
                or node.management.tailscale_admin_ipv6_cidrs
            )
        ):
            issue(node_location, "SSH requires an explicit management source CIDR")
        if node.ingress.reality.enabled and not all(
            (secret.reality_private_key, secret.reality_public_key, secret.reality_short_id)
        ):
            issue(("nodes", identifier), "REALITY requires node key material")
        if node.ingress.wireguard.enabled and not (
            secret.wireguard_private_key and secret.wireguard_public_key
        ):
            issue(("nodes", identifier), "WireGuard ingress requires node key material")
        if node.ingress.wireguard.enabled and secret.wireguard_private_key:
            if public_key(secret.wireguard_private_key) != secret.wireguard_public_key:
                issue(node_location, "WireGuard private key does not match its public key")
        if (
            any(
                x.enabled
                for x in (
                    node.ingress.reality,
                    node.ingress.hysteria2,
                    node.ingress.anytls,
                    node.ingress.subscription,
                )
            )
            and not secret.cloudflare_dns
        ):
            issue(
                ("nodes", identifier),
                "Public TLS services require Cloudflare DNS credentials and ACME email",
            )
        route_slots = set()
        for egress_id, egress in node.egresses.items():
            location = (*node_location, "egresses", egress_id)
            if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", egress_id):
                issue(location, "Egress identifiers must be lowercase slugs")
            if isinstance(egress, CommercialEgress):
                if egress.authentication.kind == "password" and (
                    not egress.authentication.secret_ref
                    or not isinstance(
                        snapshot.secrets.upstream_secrets.get(egress.authentication.secret_ref),
                        ProxySecret,
                    )
                ):
                    issue(location, "Commercial password authentication requires a proxy secret")
                continue
            if not isinstance(egress, WGEgress):
                continue
            if egress.route_slot in route_slots:
                issue(("nodes", identifier, "egresses", egress_id), "WG route slots must be unique")
            route_slots.add(egress.route_slot)
            if egress.peer_device_id in relay_peers:
                issue(location, "A WireGuard relay peer can authorize only one upstream link")
            relay_peers.add(egress.peer_device_id)
            remote = snapshot.fleet.nodes.get(egress.peer_node_id)
            peer = snapshot.secrets.devices.get(egress.peer_device_id)
            material = snapshot.secrets.upstream_secrets.get(egress.secret_ref)
            if (
                not remote
                or egress.peer_node_id == identifier
                or not remote.ingress.wireguard.enabled
                or not peer
                or peer.kind != "relay"
                or peer.node_id != egress.peer_node_id
                or peer.status != "active"
                or peer.id in revoked
                or not peer.wireguard
            ):
                issue(
                    ("nodes", identifier, "egresses", egress_id),
                    "WG egress requires an active relay peer on the referenced remote node",
                )
            elif (
                not isinstance(material, WGSecret)
                or public_key(material.private_key) != peer.wireguard.public_key
            ):
                issue(
                    ("nodes", identifier, "egresses", egress_id),
                    "WG secret does not match the remote relay peer",
                )
            elif remote and peer and peer.wireguard:
                remote_policy = remote.policies.get(peer.policy_id)
                if not remote_policy or not isinstance(
                    remote.egresses.get(remote_policy.egress), DirectEgress
                ):
                    issue(location, "The controlled WireGuard relay peer requires a direct exit")
                local_pools = (
                    (
                        node.ingress.wireguard.ipv4_pool,
                        node.ingress.wireguard.ipv6_pool,
                    )
                    if node.ingress.wireguard.enabled
                    else ()
                )
                for address in (peer.wireguard.ipv4, peer.wireguard.ipv6):
                    if address and any(
                        ipaddress.ip_interface(address).ip in ipaddress.ip_network(pool)
                        for pool in local_pools
                        if pool
                    ):
                        issue(
                            location, "WireGuard relay link addresses overlap the local client pool"
                        )
        for policy_id, policy in node.policies.items():
            location = ("nodes", identifier, "policies", policy_id)
            if (
                policy.egress not in node.egresses
                or policy.resolver not in node.dns.resolvers
                or policy.client_rule_group not in node.client_rule_groups
            ):
                issue(location, "Policy refers to an unknown egress, resolver or client rule group")
                continue
            egress = node.egresses[policy.egress]
            nonnative = set(policy.allowed_tcp_profiles) - {"native"}
            if nonnative and (
                not isinstance(egress, DirectEgress)
                or policy.ipv6
                or not node.tcp_appearance.enabled
                or not nonnative <= set(node.tcp_appearance.profiles)
            ):
                issue(location, "TCP appearance requires an authorized IPv4-only direct policy")
            if "native" not in policy.allowed_tcp_profiles or len(
                set(policy.allowed_tcp_profiles)
            ) != len(policy.allowed_tcp_profiles):
                issue(location, "Policy credential profiles must uniquely include native")
            resolver = node.dns.resolvers[policy.resolver]
            url = urlsplit(resolver.url)
            if (
                url.scheme != "https"
                or not url.hostname
                or url.username
                or url.password
                or url.fragment
                or not resolver.bootstrap_ipv4
            ):
                issue(location, "Resolver requires HTTPS and explicit IPv4 bootstrap addresses")
            for family, values in ((4, resolver.bootstrap_ipv4), (6, resolver.bootstrap_ipv6)):
                if any(ipaddress.ip_address(address).version != family for address in values):
                    issue(location, "Resolver bootstrap address has the wrong family")
            if isinstance(egress, DirectEgress) and not egress.ipv4:
                issue(location, "Direct policies require IPv4 for their resolver and traffic")
            if isinstance(egress, DirectEgress) and policy.require_encrypted_upstream:
                issue(location, "Encrypted upstream policy requires WireGuard or HTTPS CONNECT")
            if (
                isinstance(egress, DirectEgress)
                and policy.ipv6
                and not (egress.ipv6 and node.public.ipv6)
            ):
                issue(location, "IPv6 policy has no IPv6 direct exit")
            if isinstance(egress, CommercialEgress):
                if policy.require_encrypted_upstream and egress.protocol != "https-connect":
                    issue(location, "Encrypted upstream policy requires HTTPS CONNECT")
                capability = _capability(snapshot, egress)
                if not capability or capability.tcp != "verified":
                    issue(
                        location,
                        "Commercial TCP capability must be verified for this exact endpoint",
                    )
                if capability and not _commercial_servers(egress, capability):
                    issue(location, "Provider DNS endpoint requires a probe-confirmed address")
                if (
                    capability
                    and str(ipaddress.ip_address(egress.identity.expected_ipv4))
                    not in capability.observed_exit
                ):
                    issue(location, "Probe did not observe the configured commercial IPv4 exit")
                if egress.protocol == "https-connect" and (
                    not capability or capability.tls != "verified"
                ):
                    issue(location, "HTTPS CONNECT requires a verified provider TLS connection")
                if policy.udp and (
                    not capability
                    or capability.udp != "verified"
                    or not egress.udp
                    or egress.protocol != "socks5"
                    or not capability.udp_relays
                ):
                    issue(location, "Commercial UDP requires a verified fixed SOCKS5 relay")
                elif policy.udp and capability:
                    for relay in capability.udp_relays:
                        address = ipaddress.ip_address(relay.host)
                        if (
                            not any(
                                address in ipaddress.ip_network(cidr)
                                for cidr in egress.udp_relay_cidrs
                            )
                            or relay.port not in egress.udp_relay_ports
                        ):
                            issue(
                                location,
                                "Verified SOCKS5 relay falls outside its address/port allowlist",
                            )
                if policy.ipv6 and (
                    not egress.ipv6_targets or not capability or capability.ipv6 != "verified"
                ):
                    issue(location, "Commercial IPv6 target capability is not verified")
            if isinstance(egress, WGEgress):
                peer = snapshot.secrets.devices.get(egress.peer_device_id)
                remote = snapshot.fleet.nodes.get(egress.peer_node_id)
                remote_policy = remote.policies.get(peer.policy_id) if remote and peer else None
                if policy.ipv6 and not (
                    peer
                    and peer.wireguard
                    and peer.wireguard.ipv6
                    and remote_policy
                    and remote_policy.ipv6
                ):
                    issue(
                        location, "IPv6 policy requires an IPv6 WireGuard link and IPv6 remote exit"
                    )
                if policy.udp and remote_policy and not remote_policy.udp:
                    issue(
                        location, "UDP policy requires UDP forwarding on the remote WireGuard exit"
                    )
        networks = _project_networks(node)
        ingress = node.ingress.wireguard
        for cidr in (ingress.ipv4_pool, ingress.ipv6_pool):
            if ingress.enabled and cidr and ipaddress.ip_network(cidr).num_addresses < 256:
                issue(node_location, "WireGuard client pools must accommodate all assigned slots")
        if any(
            a.version == b.version and a.overlaps(b)
            for index, a in enumerate(networks)
            for b in networks[index + 1 :]
        ):
            issue(("nodes", identifier), "Project network pools overlap")
    for identifier, device in snapshot.secrets.devices.items():
        location = ("devices", str(identifier))
        node = snapshot.fleet.nodes.get(device.node_id)
        principal = snapshot.secrets.principals.get(device.principal_id)
        if (
            device.id != identifier
            or not node
            or not principal
            or device.policy_id not in node.policies
        ):
            issue(location, "Device refers to an unknown node, principal or policy")
            continue
        slot = (device.node_id, device.slot)
        if slot in slots:
            issue(location, "Device slots cannot be reused, including revoked devices")
        slots.add(slot)
        if device.status == "revoked" or identifier in revoked:
            continue
        if device.mihomo_alternates:
            location_alternates = (*location, "mihomo_alternates")
            seen = {node.policies[device.policy_id].egress}
            if (
                device.kind != "client"
                or device.subscription is None
                or not node.ingress.subscription.enabled
            ):
                issue(location_alternates, "Alternate exits require an active Mihomo subscription")
            for alternate_id in device.mihomo_alternates:
                alternate = snapshot.secrets.devices.get(alternate_id)
                if (
                    alternate is None
                    or alternate.kind != "client"
                    or alternate.principal_id != device.principal_id
                    or alternate.node_id != device.node_id
                    or alternate.policy_id not in node.policies
                ):
                    issue(
                        location_alternates,
                        "Alternate credentials must belong to the same owner and node",
                    )
                    continue
                alternate_egress = node.policies[alternate.policy_id].egress
                if alternate_egress in seen:
                    issue(location_alternates, "Alternate exits must use distinct egresses")
                seen.add(alternate_egress)
                if (
                    alternate.status == "active"
                    and alternate_id not in revoked
                    and not alternate.variants
                ):
                    issue(location_alternates, "Alternate exit requires public proxy credentials")
        if not principal.active:
            issue(location, "Active device belongs to a revoked principal")
        if device.subscription:
            digest = device.subscription.token_sha256
            if digest in token_digests or digest in revoked_tokens:
                issue(location, "Active subscriptions require unique unrevoked tokens")
            token_digests.add(digest)
            if not any(v.profile == "native" for v in device.variants):
                issue(location, "A subscribed device requires a native credential")
        allowed = node.policies[device.policy_id].allowed_tcp_profiles
        for variant in device.variants:
            if (
                variant.profile not in allowed
                or variant.auth_name != f"p_{principal.id.hex}__v_{variant.id.hex}"
            ):
                issue(location, "Credential variant is not authorized by its principal/policy")
            if variant.auth_name in auth_names:
                issue(location, "Authentication names must be globally unique")
            auth_names.add(variant.auth_name)
            for value in (
                variant.vless_uuid.get_secret_value().lower(),
                variant.hy2_password.get_secret_value(),
                variant.anytls_password.get_secret_value(),
            ):
                if value in credentials:
                    issue(location, "Protocol credentials must be globally unique")
                credentials.add(value)
        if device.wireguard:
            for address, cidr in (
                (device.wireguard.ipv4, node.ingress.wireguard.ipv4_pool),
                (device.wireguard.ipv6, node.ingress.wireguard.ipv6_pool),
            ):
                if address and (
                    not cidr
                    or ipaddress.ip_interface(address).ip
                    != ipaddress.ip_network(cidr).network_address + device.slot
                ):
                    issue(location, "WireGuard source address does not match the device slot")
            if (device.node_id, device.wireguard.public_key) in wg_keys:
                issue(location, "WireGuard peer keys must be unique on a node")
            wg_keys.add((device.node_id, device.wireguard.public_key))
        if device.tailscale:
            if device.kind == "relay" or not node.ingress.tailscale.advertise_exit_node:
                issue(location, "Registered Tailscale devices require a managed exit node")
            if device.tailscale.node_id in tailscale_ids:
                issue(location, "Tailscale node IDs must be unique")
            tailscale_ids.add(device.tailscale.node_id)
        for binding in (device.wireguard, device.tailscale):
            if not binding:
                continue
            for address in (binding.ipv4, binding.ipv6):
                if address:
                    key = (device.node_id, host_cidr(address))
                    if key in addresses:
                        issue(location, "Device source addresses must be unique on a node")
                    addresses.add(key)
    return tuple(issues)


def _service(unit, user, capabilities=(), after=(), requires=(), configs=()):
    return ServiceSpec(
        unit=unit,
        user=user,
        group=user,
        capabilities=tuple(capabilities),
        address_families=("AF_INET", "AF_INET6", "AF_UNIX"),
        after=tuple(after),
        requires=tuple(requires),
        configuration_artifacts=tuple(configs),
        restart_on_change=True,
    )


def compile_node(
    snapshot: WorkspaceSnapshot, node_id: str, facts: NodeFacts, capabilities=()
) -> CompiledNode:
    if capabilities:
        snapshot = snapshot.model_copy(update={"capabilities": tuple(capabilities)})
    errors = validate_workspace(snapshot)
    if errors:
        raise ValueError(
            "; ".join("/".join(map(str, i.location)) + ": " + i.message for i in errors)
        )
    if node_id not in snapshot.fleet.nodes:
        raise ValueError(f"Unknown node: {node_id}")
    node = snapshot.fleet.nodes[node_id]
    node_secrets = snapshot.secrets.node_secrets.get(node_id, NodeSecrets())
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", facts.wan_interface):
        raise ValueError("Invalid WAN interface name")
    if not facts.capabilities.cgroup_v2 or not facts.capabilities.nftables:
        raise ValueError("Host requires cgroup v2 and nftables")
    if (
        node.ingress.wireguard.enabled
        or any(isinstance(e, WGEgress) for e in node.egresses.values())
    ) and not facts.capabilities.wireguard:
        raise ValueError("Host does not support kernel WireGuard")
    if node.ingress.tailscale.enabled and not facts.capabilities.tun:
        raise ValueError("Tailscale kernel mode requires TUN")
    if node.public.ipv6 and not (facts.public_ipv6 and facts.wan_route_mtu_v6):
        raise ValueError("Declared public IPv6 requires a host IPv6 source and underlay route")
    for local in (ipaddress.ip_network(value, strict=False) for value in facts.local_route_cidrs):
        if any(
            local.version == network.version and local.overlaps(network)
            for network in _project_networks(node)
        ):
            raise ValueError("A project network pool overlaps an existing host route")
    if any(
        policy.ipv6 and isinstance(node.egresses[policy.egress], DirectEgress)
        for policy in node.policies.values()
    ) and not (facts.public_ipv6 and facts.wan_route_mtu_v6):
        raise ValueError("IPv6 direct egress requires a host IPv6 source and underlay route")
    revoked = {e.device_id for e in snapshot.secrets.revocations if e.kind == "device"}
    devices = tuple(
        sorted(
            (
                d
                for d in snapshot.secrets.devices.values()
                if d.node_id == node_id and d.status == "active" and d.id not in revoked
            ),
            key=lambda d: str(d.id),
        )
    )
    paths, exposures, services, rules, routes, interfaces, snats = [], [], [], [], [], [], []
    native_sources: list[NativeSource] = []
    links = []
    ipv6 = node.public.ipv6 is not None
    listen = "::" if ipv6 else "0.0.0.0"
    public_enabled = any(
        i.enabled for i in (node.ingress.reality, node.ingress.hysteria2, node.ingress.anytls)
    )
    exposure_keys = set()

    def expose(service, address, protocol, port, cidrs=(), *, public=True):
        key = (address, protocol, port)
        if any(
            other_proto == protocol
            and other_port == port
            and (
                other_address == address
                or "::" in (other_address, address)
                or "0.0.0.0" in (other_address, address)
            )
            for other_address, other_proto, other_port in exposure_keys
        ):
            raise ValueError("Two services claim the same listener")
        exposure_keys.add(key)
        for occupied in facts.listeners:
            if (
                occupied.protocol == protocol
                and occupied.port == port
                and (
                    occupied.address == address
                    or occupied.address in ("0.0.0.0", "::")
                    or address == "::"
                    or address == "0.0.0.0"
                    and ":" not in occupied.address
                )
                and occupied.owner != service
            ):
                raise ValueError(f"Port {port}/{protocol} is already owned by {occupied.owner}")
        exposures.append(
            ExposureSpec(
                service=service,
                listen=address,
                protocol=protocol,
                port=port,
                source_cidrs=tuple(cidrs),
                owner=service,
                public=public,
            )
        )

    current_ssh_ports = sorted(
        {
            socket.port
            for socket in facts.listeners
            if socket.protocol == "tcp" and socket.owner == "ssh.service"
        }
    )
    if current_ssh_ports and node.ssh.port not in current_ssh_ports:
        raise ValueError(
            f"Configured SSH port {node.ssh.port} differs from host listener(s) "
            + ", ".join(map(str, current_ssh_ports))
        )
    expose(
        "ssh.service",
        listen,
        "tcp",
        node.ssh.port,
        (
            *node.management.emergency_ipv4_cidrs,
            *node.management.emergency_ipv6_cidrs,
            *node.management.tailscale_admin_ipv4_cidrs,
            *node.management.tailscale_admin_ipv6_cidrs,
        ),
    )
    for protocol, ingress in (
        ("tcp", node.ingress.reality),
        ("udp", node.ingress.hysteria2),
        ("tcp", node.ingress.anytls),
    ):
        if ingress.enabled:
            expose("vps-public.service", listen, protocol, ingress.port)
    if public_enabled:
        expose("vps-cover.service", "127.0.0.1", "tcp", 10443, public=False)
        expose("vps-cover.service", "127.0.0.1", "tcp", 10480, public=False)
        services.extend(
            (
                _service("vps-cover.service", "vps-cover", configs=("caddy/cover.json",)),
                _service(
                    "vps-public.service",
                    "vps-proxy",
                    ("CAP_NET_BIND_SERVICE",),
                    ("vps-cover.service",),
                    ("vps-cover.service",),
                    ("singbox/public.json",),
                ),
            )
        )
    if node.ingress.subscription.enabled:
        expose("vps-sub.service", listen, "tcp", node.ingress.subscription.port)
        services.append(_service("vps-sub.service", "vps-sub", configs=("caddy/sub.json",)))
    if node.ingress.tailscale.enabled:
        expose("tailscaled.service", listen, "udp", 41641)
        services.append(
            _service(
                "tailscaled.service",
                "root",
                configs=("tailscale/settings.json",),
            )
        )
    if node.ingress.wireguard.enabled:
        expose("wg-clients", listen, "udp", node.ingress.wireguard.port)
        pools = (node.ingress.wireguard.ipv4_pool, node.ingress.wireguard.ipv6_pool)
        addresses = [
            f"{pool.network_address + 1}/{pool.prefixlen}"
            for pool in map(ipaddress.ip_network, filter(None, pools))
        ]
        ingress_underlay_mtu, outer_family = facts.wan_route_mtu_v4, 4
        if ipv6:
            assert facts.wan_route_mtu_v6 is not None
            ingress_underlay_mtu = min(ingress_underlay_mtu, facts.wan_route_mtu_v6)
            outer_family = 6
        mtu = calculate_mtu(
            ingress_underlay_mtu,
            outer_family,
            node.ingress.wireguard.mtu if isinstance(node.ingress.wireguard.mtu, int) else None,
            ipv6=bool(node.ingress.wireguard.ipv6_pool),
        )
        interfaces.append(
            InterfacePlan(
                name="wg-clients",
                kind="wireguard",
                addresses=tuple(addresses),
                mtu=mtu,
                configuration_artifact="wireguard/clients-model.json",
            )
        )
    for device in devices:
        policy = node.policies[device.policy_id]
        egress = node.egresses[policy.egress]
        dns_value = {
            "egress": policy.egress,
            "resolver": node.dns.resolvers[policy.resolver].model_dump(),
            "session": egress.identity.provider_session_id
            if isinstance(egress, CommercialEgress)
            else "",
        }
        dns_tag = "dns_" + hashlib.sha256(canonical_json(dns_value)).hexdigest()[:20]
        public_ingress: tuple[
            tuple[Literal["reality", "hysteria2", "anytls"], RealityIngress | TLSIngress], ...
        ] = (
            ("reality", node.ingress.reality),
            ("hysteria2", node.ingress.hysteria2),
            ("anytls", node.ingress.anytls),
        )
        for variant in device.variants:
            for name, ingress in public_ingress:
                if ingress.enabled:
                    paths.append(
                        ResolvedPath(
                            device_id=device.id,
                            variant_id=variant.id,
                            ingress=name,
                            egress_id=policy.egress,
                            profile=variant.profile,
                            tcp_origin="provider"
                            if isinstance(egress, CommercialEgress)
                            else "vps",
                            packet_forwarding=False,
                            dns_tag=dns_tag,
                            udp_allowed=policy.udp and not isinstance(egress, CommercialEgress),
                            ipv6_allowed=policy.ipv6,
                            encrypted_hops=(name, "wireguard")
                            if isinstance(egress, WGEgress)
                            else (name, "https-connect")
                            if isinstance(egress, CommercialEgress)
                            and egress.protocol == "https-connect"
                            else (name,),
                        )
                    )
        native_ingress: tuple[
            tuple[
                Literal["wireguard", "tailscale"],
                WireGuardDevice | TailscaleDevice | None,
                bool,
                Literal["wg-clients", "tailscale0"],
            ],
            ...,
        ] = (
            ("wireguard", device.wireguard, node.ingress.wireguard.enabled, "wg-clients"),
            (
                "tailscale",
                device.tailscale,
                node.ingress.tailscale.advertise_exit_node,
                "tailscale0",
            ),
        )
        for name, binding, enabled, interface in native_ingress:
            if not binding or not enabled:
                continue
            for address in (binding.ipv4, binding.ipv6):
                if address:
                    native_sources.append(
                        NativeSource(
                            device_id=device.id,
                            slot=device.slot,
                            interface=interface,
                            cidr=host_cidr(address),
                            egress_id=policy.egress,
                            dns_tag=dns_tag,
                            udp=policy.udp,
                            ipv6=policy.ipv6,
                        )
                    )
            paths.append(
                ResolvedPath(
                    device_id=device.id,
                    variant_id=None,
                    ingress=name,
                    egress_id=policy.egress,
                    profile="native",
                    tcp_origin="provider"
                    if isinstance(egress, CommercialEgress)
                    else "client_kernel",
                    packet_forwarding=not isinstance(egress, CommercialEgress),
                    dns_tag=dns_tag,
                    udp_allowed=policy.udp,
                    ipv6_allowed=policy.ipv6,
                    encrypted_hops=(name, "wireguard")
                    if isinstance(egress, WGEgress)
                    else (name, "https-connect")
                    if isinstance(egress, CommercialEgress) and egress.protocol == "https-connect"
                    else (name,),
                )
            )
    owned_priorities = set(
        facts.managed_network_objects.rule_priorities if facts.managed_network_objects else ()
    )
    owned_tables = set(
        facts.managed_network_objects.route_tables if facts.managed_network_objects else ()
    )
    link_addresses: set[str] = set()
    for egress_id, egress in node.egresses.items():
        if not isinstance(egress, WGEgress):
            continue
        peer = snapshot.secrets.devices[egress.peer_device_id].wireguard
        assert peer is not None
        table, interface = 10100 + egress.route_slot, "wg-eg" + str(egress.route_slot)
        remote = snapshot.fleet.nodes[egress.peer_node_id]
        remote_keys = snapshot.secrets.node_secrets[egress.peer_node_id]
        peer_endpoint = str(ipaddress.ip_interface(remote.public.ipv4).ip)
        local_port = 51900 + egress.route_slot
        expose(interface, listen, "udp", local_port, public=False)
        if not remote_keys.wireguard_public_key:
            raise ValueError("Controlled WireGuard relay has no server key")
        links.append(
            ResolvedWGLink(
                egress_id=egress_id,
                interface=interface,
                endpoint=Endpoint(host=peer_endpoint, port=remote.ingress.wireguard.port),
                local_port=local_port,
                peer_public_key=remote_keys.wireguard_public_key,
                secret_ref=egress.secret_ref,
                endpoint_addresses=tuple(
                    str(ipaddress.ip_interface(a).ip)
                    for a in (remote.public.ipv4, remote.public.ipv6)
                    if a
                ),
            )
        )
        addresses = tuple(a for a in (peer.ipv4, peer.ipv6) if a)
        for address in addresses:
            if address in link_addresses:
                raise ValueError("Controlled WireGuard links must have distinct local addresses")
            link_addresses.add(address)
        mtu = calculate_mtu(
            facts.wan_route_mtu_v4,
            4,
            egress.mtu if isinstance(egress.mtu, int) else None,
            ipv6=bool(peer.ipv6),
        )
        interfaces.append(
            InterfacePlan(
                name=interface,
                kind="wireguard",
                addresses=addresses,
                mtu=mtu,
                configuration_artifact=f"wireguard/{interface}-model.json",
            )
        )
        for address in addresses:
            family = ipaddress.ip_interface(address).version
            routes.extend(
                (
                    RoutePlan(
                        family=family,
                        table=table,
                        destination="default",
                        kind="unreachable",
                        metric=32760,
                    ),
                    RoutePlan(
                        family=family,
                        table=table,
                        destination="default",
                        kind="unicast",
                        device=interface,
                        preferred_source=str(ipaddress.ip_interface(address).ip),
                        metric=100,
                    ),
                )
            )
            rules.append(
                RulePlan(
                    family=family,
                    priority=1100 + egress.route_slot,
                    table=table,
                    source_cidr=address,
                )
            )
        v4, v6 = [], []
        for source in native_sources:
            if source.egress_id != egress_id:
                continue
            family = ipaddress.ip_network(source.cidr).version
            if family == 6 and not source.ipv6:
                continue
            (v4 if family == 4 else v6).append(source.cidr)
            rules.append(
                RulePlan(
                    family=family,
                    priority=(2000 if source.interface == "wg-clients" else 3000) + source.slot,
                    table=table,
                    source_cidr=source.cidr,
                )
            )
        snats.append(
            RelaySNATPlan(
                egress_id=egress_id,
                out_interface=interface,
                authorized_sources_v4=tuple(v4),
                authorized_sources_v6=tuple(v6),
                snat_ipv4=str(ipaddress.ip_interface(peer.ipv4).ip),
                snat_ipv6=str(ipaddress.ip_interface(peer.ipv6).ip) if peer.ipv6 else None,
                peer_node_id=egress.peer_node_id,
                peer_device_id=egress.peer_device_id,
            )
        )
    if native_sources:
        if not facts.capabilities.tproxy:
            raise ValueError("Native DNS requires kernel TProxy support")
        services.append(
            _service(
                "vps-transit.service",
                "vps-transit",
                # UDP TProxy replies bind the original destination port, including DNS/53.
                ("CAP_NET_RAW", "CAP_NET_BIND_SERVICE"),
                configs=("singbox/transit.json",),
            )
        )
        for family in (4, 6):
            if family == 6 and not any(":" in s.cidr for s in native_sources):
                continue
            for protocol in ("tcp", "udp"):
                expose(
                    "vps-transit.service",
                    "0.0.0.0" if family == 4 else "::",
                    protocol,
                    15080 if family == 4 else 15081,
                    public=False,
                )
            routes.append(
                RoutePlan(
                    family=family, table=10000, destination="default", kind="local", device="lo"
                )
            )
            rules.append(
                RulePlan(
                    family=family, priority=1000, table=10000, fwmark=0x01000000, fwmask=0xFF000000
                )
            )
    profiles = {path.profile for path in paths}
    active_profiles: tuple[AppearanceProfile, ...] = tuple(
        profile for profile in APPEARANCE_NETWORKS if profile in profiles
    )
    for profile in active_profiles:
        if (
            not facts.capabilities.network_namespaces
            or profile not in node_secrets.helper_passwords
        ):
            raise ValueError(
                f"TCP appearance {profile} requires netns support and a helper password"
            )
        appearance = APPEARANCE_NETWORKS[profile]
        slug = appearance.unit_slug
        consumer = f"vps-syn-{slug}.service"
        capture = f"vps-capture-{slug}.service"
        helper = f"vps-tcp-{slug}.service"
        services.extend(
            (
                _service(consumer, "vps-syn", ("CAP_NET_ADMIN",), configs=(f"tcp/{slug}.json",)),
                _service(
                    capture,
                    "root",
                    ("CAP_NET_ADMIN",),
                    after=(consumer,),
                    requires=(consumer,),
                    configs=(f"tcp/{slug}.nft",),
                ),
                _service(
                    helper, f"vps-tcp-{slug}", after=(capture,), configs=(f"singbox/{slug}.json",)
                ),
            )
        )
    if active_profiles:
        public = next(service for service in services if service.unit == "vps-public.service")
        services[services.index(public)] = public.model_copy(
            update={
                "after": (
                    *public.after,
                    *(
                        f"vps-tcp-{APPEARANCE_NETWORKS[p].unit_slug}.service"
                        for p in active_profiles
                    ),
                ),
            }
        )
    for table in {route.table for route in routes}:
        if table in facts.occupied_route_tables and table not in owned_tables:
            raise ValueError("A project route table is already owned by another service")
    for rule in rules:
        occupied = (
            facts.occupied_rule_priorities_v4
            if rule.family == 4
            else facts.occupied_rule_priorities_v6
        )
        if rule.priority in occupied and rule.priority not in owned_priorities:
            raise ValueError("A project rule priority is already owned by another service")
    table_plans = [
        NftTablePlan(
            family="inet", name="vps_guard", artifact="network/guard.nft", rollback_allowed=True
        ),
        NftTablePlan(
            family="ip", name="vps_nat", artifact="network/nat4.nft", rollback_allowed=True
        ),
    ]
    if native_sources:
        table_plans.append(
            NftTablePlan(
                family="inet",
                name="vps_tproxy",
                artifact="network/tproxy.nft",
                rollback_allowed=True,
            )
        )
    if (
        ipv6
        or any(":" in s.cidr and s.ipv6 for s in native_sources)
        or any(link.snat_ipv6 for link in snats)
    ):
        table_plans.append(
            NftTablePlan(
                family="ip6", name="vps_nat", artifact="network/nat6.nft", rollback_allowed=True
            )
        )
    owned_nft = set(
        facts.managed_network_objects.nft_tables if facts.managed_network_objects else ()
    )
    for table in table_plans:
        name = f"{table.family} {table.name}"
        if name in facts.nft_tables and name not in owned_nft:
            raise ValueError(
                f"Project nftables table already exists without a managed owner: {name}"
            )
    index = {}
    for device in devices:
        users = tuple(
            UserLocation(
                file="singbox/public.json",
                inbound_tag="in_" + protocol,
                auth_name=variant.auth_name,
            )
            for variant in device.variants
            for protocol, ingress in (
                ("reality", node.ingress.reality),
                ("hy2", node.ingress.hysteria2),
                ("anytls", node.ingress.anytls),
            )
            if ingress.enabled
        )
        token = device.subscription
        index[device.id] = ReleaseDeviceEntry(
            device_id=device.id,
            auth_names=tuple(v.auth_name for v in device.variants),
            singbox_users=users,
            caddy_routes=(
                CaddyRouteLocation(
                    file="caddy/sub.json",
                    id="sub_" + device.id.hex,
                    token_sha256=token.token_sha256,
                ),
            )
            if token and node.ingress.subscription.enabled
            else (),
            subscription_root="subscriptions/" + str(device.id),
            subscription_dependencies=tuple(
                alternate.id for alternate in subscription_alternates(devices, device)
            ),
            wireguard_peers=(
                WGPeerLocation(
                    file="wireguard/clients-model.json", public_key=device.wireguard.public_key
                ),
            )
            if device.wireguard and node.ingress.wireguard.enabled
            else (),
            source_cidrs=tuple(s.cidr for s in native_sources if s.device_id == device.id),
            instances=tuple(
                s
                for s in (
                    "vps-public.service" if users else None,
                    "vps-transit.service"
                    if any(s.device_id == device.id for s in native_sources)
                    else None,
                )
                if s
            ),
        )
    digest = hashlib.sha256(
        canonical_json(
            {
                "snapshot": snapshot.input_digest,
                "node": node_id,
                "facts": facts.model_dump(
                    mode="json",
                    include={
                        "architecture",
                        "wan_interface",
                        "wan_route_mtu_v4",
                        "wan_route_mtu_v6",
                        "public_ipv4",
                        "public_ipv6",
                        "tailscale_ipv4",
                        "tailscale_ipv6",
                        "local_route_cidrs",
                    },
                ),
            }
        )
    ).hexdigest()
    used_egresses = {path.egress_id for path in paths}
    device_ids = {device.id for device in devices}
    wireguard_peer_psks: dict[UUID, SecretStr] = {}
    for remote in snapshot.fleet.nodes.values():
        for egress in remote.egresses.values():
            if isinstance(egress, WGEgress) and egress.peer_device_id in device_ids:
                material = snapshot.secrets.upstream_secrets[egress.secret_ref]
                if isinstance(material, WGSecret) and material.preshared_key:
                    wireguard_peer_psks[egress.peer_device_id] = material.preshared_key
    commercial_capabilities: dict[str, CapabilityResult] = {}
    commercial_servers = {}
    upstream_refs = {link.secret_ref for link in links}
    for egress_id in sorted(used_egresses):
        egress = node.egresses[egress_id]
        if isinstance(egress, CommercialEgress):
            capability = _capability(snapshot, egress)
            assert capability is not None
            available = _commercial_servers(egress, capability)
            server = next((address for address in available if ":" not in address), available[0])
            if ":" in server and not facts.wan_route_mtu_v6:
                raise ValueError("IPv6 provider endpoint needs IPv6 underlay connectivity")
            commercial_servers[egress_id] = server
            commercial_capabilities[egress_id] = capability
            if egress.authentication.secret_ref:
                upstream_refs.add(egress.authentication.secret_ref)
    return CompiledNode(
        node_id=node_id,
        input_digest=digest,
        security_epoch=max(
            (e.security_epoch for e in snapshot.secrets.revocations if e.node_id == node_id),
            default=0,
        ),
        node=node,
        facts=facts,
        node_secrets=node_secrets,
        upstream_secrets={
            ref: snapshot.secrets.upstream_secrets[ref] for ref in sorted(upstream_refs)
        },
        devices=devices,
        paths=tuple(paths),
        native_sources=tuple(native_sources),
        wireguard_peer_psks=wireguard_peer_psks,
        commercial_servers=commercial_servers,
        commercial_capabilities=commercial_capabilities,
        exposures=tuple(exposures),
        wireguard_links=tuple(links),
        network_plan=NetworkPlan(
            nft_tables=tuple(table_plans),
            routes=tuple(routes),
            rules=tuple(rules),
            interfaces=tuple(interfaces),
            relay_snat=tuple(snats),
            native_dns_source_cidrs=tuple(source.cidr for source in native_sources),
            commercial_source_cidrs=tuple(
                source.cidr for source in native_sources if source.egress_id in commercial_servers
            ),
            namespaces=tuple(APPEARANCE_NETWORKS[p].namespace for p in active_profiles),
        ),
        services=tuple(services),
        device_index=ReleaseDeviceIndex(entries=index),
        health_checks=(
            HealthCheckSpec(kind="ssh_admin"),
            *(HealthCheckSpec(kind="service_state", target=s.unit) for s in services),
        ),
    )
