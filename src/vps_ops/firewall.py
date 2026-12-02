"""Generate the server's VPS-OPS nftables table."""

from .fleet import Fleet, Registry
from .openvpn import firewall_rules
from .syn import QUEUE

TABLE = "vps_ops"


def server_firewall(fleet: Fleet, registry: Registry) -> str:
    ports = ", ".join(str(port) for port in sorted(fleet.ports.hy2))
    marks = ", ".join(str(device.mark) for device in registry.devices if device.revoked)
    own_marks = ", ".join(str(device.mark) for device in registry.devices)
    owned = f"elements = {{ {own_marks} }};" if own_marks else ""
    revoked = f"elements = {{ {marks} }};" if marks else ""
    shaped: list[str] = []
    for device in registry.active:
        profile = fleet.tcp_egress.get(device.id)
        if profile is None:
            continue
        if profile.ttl is not None:
            shaped.append(
                f"    meta mark {device.mark} meta nfproto ipv4 meta l4proto tcp ip ttl set {profile.ttl}\n"
            )
        if profile.reshape:
            shaped.append(
                f"    meta mark {device.mark} meta nfproto ipv4 "
                f"tcp flags & (syn | ack) == syn counter queue num {QUEUE}\n"
            )
    egress_rules = "".join(shaped)
    vpn = firewall_rules(fleet, registry)
    return f"""table inet {TABLE} {{
  set revoked {{ type mark; {revoked} }}
  set owned {{ type mark; {owned} }}
  chain ingress {{
    type filter hook input priority -15; policy accept;
    ct mark @revoked counter drop
{vpn.ingress}  }}
  chain egress {{
    type filter hook output priority -15; policy accept;
    meta mark @revoked counter drop
    meta mark @owned meta nfproto ipv6 oifname != "lo" counter reject
    meta mark @owned ct mark set meta mark
{egress_rules}  }}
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
