"""Generate the edge node's nftables table."""

from .appearance import queue_rules
from .fleet import Fleet, Registry
from .openvpn import firewall_rules

TABLE = "vps_ops"


def revoked_marks(registry: Registry) -> set[int]:
    return {
        device.egress_mark(appearance)
        for device in registry.devices
        if device.revoked
        for appearance, _ in device.appearances()
    } | {device.mark for device in registry.devices if device.revoked}


def server_firewall(fleet: Fleet, registry: Registry) -> str:
    def elements(marks: set[int]) -> str:
        return f"elements = {{ {', '.join(map(str, sorted(marks)))} }};" if marks else ""

    owned = {
        device.egress_mark(appearance)
        for device in registry.devices
        for appearance, _ in device.appearances()
    }
    ports = ", ".join(str(port) for port in sorted(fleet.ports.hy2))
    vpn = firewall_rules(fleet, registry)
    return f"""table inet {TABLE} {{
  set revoked {{ type mark; {elements(revoked_marks(registry))} }}
  set owned {{ type mark; {elements(owned)} }}
  chain ingress {{
    type filter hook input priority -15; policy accept;
    ct mark @revoked counter drop
{vpn.ingress}  }}
  chain egress {{
    type filter hook output priority -15; policy accept;
    meta mark @revoked counter drop
    meta mark @owned meta nfproto ipv6 oifname != "lo" counter reject
    meta mark @owned ct mark set meta mark
{queue_rules()}  }}
  chain forward {{
    type filter hook forward priority -15; policy accept;
    ct mark @revoked counter drop
{vpn.forward}  }}
  chain udp_pool {{
    type nat hook prerouting priority dstnat; policy accept;
    ip daddr {fleet.address} udp dport {{ {ports} }} redirect to :{fleet.ports.hy2[0]}
  }}
{vpn.postrouting}}}
"""
