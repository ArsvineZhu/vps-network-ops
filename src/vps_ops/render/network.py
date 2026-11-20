"""Owned nftables, kernel WireGuard, and standalone WireGuard client configuration."""

import ipaddress
from urllib.parse import urlsplit
from uuid import UUID

from ..models import CommercialEgress, CompiledNode, DirectEgress, WGEgress, WGSecret
from ..topology import APPEARANCE_NETWORKS, destination_acl, host_cidr

_MARK = "0x01000000"
_MARK_MATCH = f"meta mark & 0xff000000 == {_MARK}"
_MARK_SET = f"meta mark set (meta mark & 0x00ffffff) | {_MARK}"
_TRANSPORT = "meta l4proto { tcp, udp }"
_NATIVE_INTERFACES = '{ "wg-clients", "tailscale0" }'


def _set(values):
    return "{ " + ", ".join(values) + " }"


def _family(cidr):
    return "ip6" if ":" in cidr else "ip"


def _endpoint(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def wireguard_models(node: CompiledNode) -> dict:
    models = {}
    ingress = next(
        (item for item in node.network_plan.interfaces if item.name == "wg-clients"), None
    )
    if ingress:
        private_key = node.node_secrets.wireguard_private_key
        assert private_key is not None
        models["clients-model.json"] = {
            "Interface": {
                "PrivateKey": private_key.get_secret_value(),
                "Address": list(ingress.addresses),
                "ListenPort": node.node.ingress.wireguard.port,
                "MTU": ingress.mtu,
            },
            "Peer": [
                {
                    "PublicKey": device.wireguard.public_key,
                    "AllowedIPs": [
                        address
                        for address in (device.wireguard.ipv4, device.wireguard.ipv6)
                        if address
                    ],
                    **(
                        {"PresharedKey": node.wireguard_peer_psks[device.id].get_secret_value()}
                        if device.id in node.wireguard_peer_psks
                        else {}
                    ),
                }
                for device in node.devices
                if device.wireguard
            ],
        }
    for link in node.wireguard_links:
        interface = next(
            item for item in node.network_plan.interfaces if item.name == link.interface
        )
        secret = node.upstream_secrets[link.secret_ref]
        assert isinstance(secret, WGSecret)
        peer = {
            "PublicKey": link.peer_public_key,
            "Endpoint": _endpoint(link.endpoint.host, link.endpoint.port),
            "AllowedIPs": [
                "0.0.0.0/0",
                *(["::/0"] if any(":" in address for address in interface.addresses) else []),
            ],
            "PersistentKeepalive": 25,
        }
        if secret.preshared_key:
            peer["PresharedKey"] = secret.preshared_key.get_secret_value()
        models[link.interface + "-model.json"] = {
            "Interface": {
                "PrivateKey": secret.private_key.get_secret_value(),
                "Address": list(interface.addresses),
                "ListenPort": link.local_port,
                "MTU": interface.mtu,
                "Table": "off",
            },
            "Peer": [peer],
        }
    return models


def render_wireguard_client(node: CompiledNode, device_id: UUID) -> bytes:
    device = next((device for device in node.devices if device.id == device_id), None)
    if device is None or device.kind != "client" or not device.wireguard:
        raise ValueError("No active client WireGuard binding was found")
    if device.wireguard.private_key is None:
        raise ValueError("This client keeps its own WireGuard private key")
    server = next(
        (item for item in node.network_plan.interfaces if item.name == "wg-clients"), None
    )
    if server is None:
        raise ValueError("WireGuard ingress is disabled")
    policy = node.node.policies[device.policy_id]
    addresses = [device.wireguard.ipv4]
    allowed = ["0.0.0.0/0"]
    if device.wireguard.ipv6 and policy.ipv6:
        addresses.append(device.wireguard.ipv6)
        allowed.append("::/0")
    resolvers = [
        str(ipaddress.ip_interface(address).ip)
        for address in server.addresses
        if ":" not in address or device.wireguard.ipv6 and policy.ipv6
    ]
    return (
        "[Interface]\n"
        f"PrivateKey = {device.wireguard.private_key.get_secret_value()}\n"
        f"Address = {', '.join(addresses)}\n"
        f"DNS = {', '.join(resolvers)}\n"
        f"MTU = {server.mtu}\n\n"
        "[Peer]\n"
        f"PublicKey = {node.node_secrets.wireguard_public_key}\n"
        f"Endpoint = {_endpoint(node.node.public.endpoint_host, node.node.ingress.wireguard.port)}\n"
        f"AllowedIPs = {', '.join(allowed)}\n"
        "PersistentKeepalive = 25\n"
    ).encode()


def _source_match(source):
    return f'iifname "{source.interface}" {_family(source.cidr)} saddr {source.cidr}'


def _forward_egress(egress, wan):
    if isinstance(egress, DirectEgress):
        return wan
    if isinstance(egress, WGEgress):
        return f"wg-eg{egress.route_slot}"
    return None


def _acl_rules(match, acl, families=("ip", "ip6")):
    return [
        f"{match} {family} daddr {_set(cidr for cidr in acl if _family(cidr) == family)} drop"
        for family in families
    ]


def _input(node: CompiledNode):
    wan = node.facts.wan_interface
    rules = []
    for source in node.native_sources:
        match = _source_match(source)
        rules.append(f"{match} {_MARK_MATCH} {_TRANSPORT} th dport 53 accept")
        if source.egress_id in node.commercial_servers and (
            source.ipv6 or _family(source.cidr) == "ip"
        ):
            transport = _TRANSPORT if source.udp else "meta l4proto tcp"
            rules.append(f"{match} {_MARK_MATCH} {transport} accept")
    rules.append("ct state established,related accept")
    management = node.node.management
    for family, external, tailnet in (
        ("ip", management.emergency_ipv4_cidrs, management.tailscale_admin_ipv4_cidrs),
        ("ip6", management.emergency_ipv6_cidrs, management.tailscale_admin_ipv6_cidrs),
    ):
        if external:
            external = tuple(str(ipaddress.ip_network(cidr, strict=False)) for cidr in external)
            rules.append(
                f'iifname "{wan}" {family} saddr {_set(external)} tcp dport {node.node.ssh.port} accept'
            )
        if tailnet and node.node.ingress.tailscale.enabled:
            tailnet = tuple(str(ipaddress.ip_network(cidr, strict=False)) for cidr in tailnet)
            rules.append(
                f'iifname "tailscale0" {family} saddr {_set(tailnet)} tcp dport {node.node.ssh.port} accept'
            )
    rules.append(f"iifname {_NATIVE_INTERFACES} drop")
    rules.append(f'iifname "{wan}" tcp dport {node.node.ssh.port} drop')
    return rules


def _forward(node: CompiledNode, acl):
    wan = node.facts.wan_interface
    rules = []
    for interface in node.network_plan.interfaces:
        for direction in ("iifname", "oifname"):
            for version, header in ((4, 40), (6, 60)):
                limit = interface.mtu - header
                rules.append(
                    f'{direction} "{interface.name}" meta nfproto ipv{version} '
                    f"tcp flags & (syn | rst) == syn tcp option maxseg size > {limit} tcp option maxseg size set {limit}"
                )
    for source in node.native_sources:
        match = _source_match(source)
        out_interface = _forward_egress(node.node.egresses[source.egress_id], wan)
        rules.append(f"{match} {_TRANSPORT} th dport 53 drop")
        rules.extend(_acl_rules(match, acl, (_family(source.cidr),)))
        if not source.ipv6 and _family(source.cidr) == "ip6":
            continue
        if out_interface is None:
            continue
        transport = "meta l4proto != udp " if not source.udp else ""
        rules.append(f'{match} oifname "{out_interface}" {transport}accept')
    rules.append(f"iifname {_NATIVE_INTERFACES} drop")
    for appearance in APPEARANCE_NETWORKS.values():
        if appearance.namespace not in node.network_plan.namespaces:
            continue
        match = f'iifname "{appearance.host_interface}" ip saddr {appearance.address}'
        rules.extend(_acl_rules(match, acl, ("ip",)))
        rules.append(f'{match} oifname "{wan}" meta l4proto tcp accept')
        rules.append(f'iifname "{appearance.host_interface}" drop')
        rules.append(f'oifname "{appearance.host_interface}" ct state established,related accept')
        rules.append(f'oifname "{appearance.host_interface}" drop')
    rules.append("ct state established,related accept")
    rules.append(f"oifname {_NATIVE_INTERFACES} drop")
    return rules


def _output(node: CompiledNode, acl):
    wan = node.facts.wan_interface
    rules = []
    for link in node.wireguard_links:
        interface = next(
            item for item in node.network_plan.interfaces if item.name == link.interface
        )
        for address in interface.addresses:
            rules.append(f'{_family(address)} saddr {address} oifname != "{interface.name}" drop')
    for user, native in (("vps-proxy", False), ("vps-transit", True)):
        if not any(service.user == user for service in node.services):
            continue
        match = f'meta skuid "{user}"'
        rules.append(f"{match} ct direction reply accept")
        paths = [path for path in node.paths if (path.variant_id is None) == native]
        if not native:
            rules.append(f"{match} ip daddr 127.0.0.1 tcp dport {{ 10443, 10480 }} accept")
            for appearance in APPEARANCE_NETWORKS.values():
                if appearance.namespace in node.network_plan.namespaces:
                    rules.append(
                        f'{match} oifname "{appearance.host_interface}" ip daddr {appearance.address} tcp dport 1080 accept'
                    )
        for identifier in sorted({path.egress_id for path in paths}):
            egress = node.node.egresses[identifier]
            if isinstance(egress, WGEgress):
                link = next(item for item in node.wireguard_links if item.egress_id == identifier)
                endpoint = link.endpoint
                # Encrypted WireGuard packets can retain the inner socket's UID.
                rules.append(
                    f'{match} oifname "{wan}" {_family(endpoint.host)} daddr {endpoint.host} '
                    f"udp sport {link.local_port} udp dport {endpoint.port} accept"
                )
            if not isinstance(egress, CommercialEgress):
                continue
            host = node.commercial_servers[identifier]
            rules.append(
                f'{match} oifname "{wan}" {_family(host)} daddr {host} tcp dport {egress.endpoint.port} accept'
            )
            if native and any(path.egress_id == identifier and path.udp_allowed for path in paths):
                for endpoint in node.commercial_capabilities[identifier].udp_relays:
                    rules.append(
                        f'{match} oifname "{wan}" {_family(endpoint.host)} daddr {endpoint.host} udp dport {endpoint.port} accept'
                    )
        rules.extend(_acl_rules(match, acl))
        if native:
            for device in node.devices:
                policy = node.node.policies[device.policy_id]
                egress = node.node.egresses[policy.egress]
                out_interface = _forward_egress(egress, wan)
                if out_interface is None or not any(path.device_id == device.id for path in paths):
                    continue
                resolver = node.node.dns.resolvers[policy.resolver]
                host = resolver.bootstrap_ipv4[0]
                port = urlsplit(resolver.url).port or 443
                clause = (
                    f'{match} oifname "{out_interface}" ip daddr {host} tcp dport {port} accept'
                )
                if clause not in rules:
                    rules.append(clause)
            rules.append(f"{match} drop")
        else:
            if not any(path.ipv6_allowed for path in paths):
                rules.append(f"{match} meta nfproto ipv6 drop")
            rules.append(f'{match} oifname != "{wan}" oifname != "wg-eg*" drop')
    return rules


def _table(header, chains):
    lines = [header + " {"]
    for declaration, rules in chains:
        lines.append(" chain " + declaration + " {")
        lines.extend("  " + rule for rule in rules)
        lines.append(" }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def nftables(node: CompiledNode) -> dict[str, str]:
    acl = destination_acl(node)
    wan = node.facts.wan_interface
    output = {
        "guard.nft": _table(
            "table inet vps_guard",
            (
                ("input", ["type filter hook input priority 10; policy accept;", *_input(node)]),
                (
                    "forward",
                    ["type filter hook forward priority -10; policy accept;", *_forward(node, acl)],
                ),
                (
                    "output",
                    ["type filter hook output priority 10; policy accept;", *_output(node, acl)],
                ),
            ),
        )
    }
    if node.native_sources:
        rules = ["type filter hook prerouting priority -150; policy accept;"]
        for source in node.native_sources:
            family = _family(source.cidr)
            port = 15081 if family == "ip6" else 15080
            match = _source_match(source)
            redirect = f"{_MARK_SET} tproxy {family} to :{port} accept"
            rules.append(f"{match} {_TRANSPORT} th dport 53 {redirect}")
            if source.egress_id in node.commercial_servers and (source.ipv6 or family == "ip"):
                rules.append(f"{match} fib daddr type local return")
                ranges = _set(cidr for cidr in acl if _family(cidr) == family)
                rules.append(f"{match} {family} daddr {ranges} drop")
                transport = _TRANSPORT if source.udp else "meta l4proto tcp"
                rules.append(f"{match} {transport} {redirect}")
        output["tproxy.nft"] = _table("table inet vps_tproxy", (("prerouting", rules),))
    for family in (4, 6):
        keyword = "ip" if family == 4 else "ip6"
        if not any(table.family == keyword for table in node.network_plan.nft_tables):
            continue
        rules = ["type nat hook postrouting priority 100; policy accept;"]
        for snat in node.network_plan.relay_snat:
            authorized = snat.authorized_sources_v4 if family == 4 else snat.authorized_sources_v6
            address = snat.snat_ipv4 if family == 4 else snat.snat_ipv6
            if authorized and address:
                rules.append(
                    f'{keyword} saddr {_set(authorized)} oifname "{snat.out_interface}" snat to {address}'
                )
        for source in node.native_sources:
            if _family(source.cidr) != keyword or family == 6 and not source.ipv6:
                continue
            if isinstance(node.node.egresses[source.egress_id], DirectEgress):
                rules.append(f'{_source_match(source)} oifname "{wan}" masquerade')
        if family == 4:
            for appearance in APPEARANCE_NETWORKS.values():
                if appearance.namespace in node.network_plan.namespaces:
                    rules.append(
                        f'iifname "{appearance.host_interface}" ip saddr {host_cidr(appearance.address)} oifname "{wan}" masquerade'
                    )
        output[f"nat{family}.nft"] = _table(f"table {keyword} vps_nat", (("postrouting", rules),))
    return output


def syn_capture() -> bytes:
    return b"""table ip vps_capture {
 chain output {
  type filter hook output priority 0; policy accept;
  oifname "eth0" ct direction original tcp flags & (fin|syn|rst|psh|ack|urg|ecn|cwr) == syn queue num 4949 bypass
 }
}
"""
