"""Addresses and resources owned by the VPS data plane."""

import ipaddress
from typing import Literal, NamedTuple

from .models import CompiledNode, Device

AppearanceProfile = Literal["Windows", "Apple"]


class AppearanceNetwork(NamedTuple):
    unit_slug: str
    namespace: Literal["vps-win", "vps-apple"]
    host_interface: str
    address: str


APPEARANCE_NETWORKS: dict[AppearanceProfile, AppearanceNetwork] = {
    "Windows": AppearanceNetwork("win", "vps-win", "vp-win0", "10.89.1.2"),
    "Apple": AppearanceNetwork("apple", "vps-apple", "vp-apl0", "10.89.2.2"),
}


def subscription_alternates(devices: tuple[Device, ...], owner: Device) -> tuple[Device, ...]:
    if owner.subscription is None:
        return ()
    active = {device.id: device for device in devices}
    return tuple(active[key] for key in owner.mihomo_alternates if key in active)


DENIED_V4 = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
)
DENIED_V6 = (
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)


def host_cidr(address: str) -> str:
    parsed = ipaddress.ip_interface(address)
    return f"{parsed.ip}/{parsed.max_prefixlen}"


def destination_acl(node: CompiledNode) -> tuple[str, ...]:
    management = node.node.management
    addresses = (
        node.node.public.ipv4,
        node.node.public.ipv6,
        node.facts.public_ipv4,
        node.facts.public_ipv6,
        node.facts.tailscale_ipv4,
        node.facts.tailscale_ipv6,
        *node.commercial_servers.values(),
        *(
            address
            for capability in node.commercial_capabilities.values()
            for address in capability.endpoint_addresses
        ),
        *(
            relay.host
            for capability in node.commercial_capabilities.values()
            for relay in capability.udp_relays
        ),
        *(address for link in node.wireguard_links for address in link.endpoint_addresses),
    )
    return tuple(
        sorted(
            {
                *DENIED_V4,
                *DENIED_V6,
                *management.emergency_ipv4_cidrs,
                *management.emergency_ipv6_cidrs,
                *management.tailscale_admin_ipv4_cidrs,
                *management.tailscale_admin_ipv6_cidrs,
                *(host_cidr(address) for address in addresses if address),
                *(
                    str(ipaddress.ip_network(cidr, strict=False))
                    for cidr in node.facts.local_route_cidrs
                    if ipaddress.ip_network(cidr, strict=False).prefixlen
                ),
            }
        )
    )
