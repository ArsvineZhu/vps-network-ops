"""sing-box 1.14.4 public, private transit, and appearance helper instances."""

import ipaddress
from urllib.parse import urlsplit

from ..models import CommercialEgress, CompiledNode, DirectEgress, ProxySecret, WGEgress
from ..topology import APPEARANCE_NETWORKS, destination_acl


def _reject(**match):
    return dict(match, action="reject", no_drop=True)


def _outbound(node: CompiledNode, identifier: str, *, udp: bool = False) -> dict:
    egress = node.node.egresses[identifier]
    tag = "out_" + identifier
    if isinstance(egress, DirectEgress):
        outbound = {
            "type": "direct",
            "tag": tag,
            "inet4_bind_address": str(ipaddress.ip_interface(node.facts.public_ipv4).ip),
        }
        if egress.ipv6 and node.facts.public_ipv6:
            outbound["inet6_bind_address"] = str(ipaddress.ip_interface(node.facts.public_ipv6).ip)
        return outbound
    if isinstance(egress, WGEgress):
        interface = next(
            item
            for item in node.network_plan.interfaces
            if item.name == f"wg-eg{egress.route_slot}"
        )
        result = {"type": "direct", "tag": tag}
        for address in interface.addresses:
            parsed = ipaddress.ip_interface(address)
            result[f"inet{parsed.version}_bind_address"] = str(parsed.ip)
        return result
    result = {
        "type": "socks" if egress.protocol == "socks5" else "http",
        "tag": tag,
        "server": node.commercial_servers[identifier],
        "server_port": egress.endpoint.port,
    }
    if egress.protocol == "socks5":
        result.update(version="5", network=["tcp", "udp"] if udp else "tcp")
    if egress.authentication.kind == "password":
        secret = node.upstream_secrets[egress.authentication.secret_ref or ""]
        if not isinstance(secret, ProxySecret):
            raise ValueError("Commercial authentication requires a proxy secret")
        result.update(
            username=secret.username.get_secret_value(), password=secret.password.get_secret_value()
        )
    if egress.protocol == "https-connect":
        result["tls"] = {
            "enabled": True,
            "server_name": egress.tls_server_name or egress.endpoint.host,
        }
    return result


def _dns_server(node, egress_id, tag, policy):
    resolver = node.node.dns.resolvers[policy.resolver]
    url = urlsplit(resolver.url)
    path = url.path or "/dns-query"
    if url.query:
        path += "?" + url.query
    return {
        "type": "https",
        "tag": tag,
        "server": resolver.bootstrap_ipv4[0],
        "server_port": url.port or 443,
        "path": path,
        "tls": {"enabled": True, "server_name": url.hostname},
        "detour": "out_" + egress_id,
    }


def _policy_rules(match, egress_id, dns_tag, policy, denied, *, native, commercial, udp, profile):
    routes = []
    if not udp and not native:
        routes.append(_reject(**match, network="udp"))
    routes.append(dict(match, port=[53], action="hijack-dns"))
    if not policy.ipv6:
        routes.append(_reject(**match, ip_version=6))
    routes.append(_reject(**match, ip_cidr=denied))
    if native and not commercial:
        return routes
    if native and not udp:
        routes.append(_reject(**match, network="udp"))
    routes.extend(
        (
            dict(
                match,
                action="resolve",
                server=dns_tag,
                strategy="prefer_ipv4" if policy.ipv6 else "ipv4_only",
            ),
            _reject(**match, ip_cidr=denied),
        )
    )
    outbound = "out_" + egress_id
    if commercial:
        routes.append(dict(match, network="tcp", action="route", outbound=outbound))
        if native and udp:
            routes.append(
                dict(match, network="udp", action="route", outbound=outbound, udp_connect=True)
            )
    elif profile != "native":
        helper_route: dict[str, object] = dict(
            match, network="tcp", action="route", outbound="helper_" + profile
        )
        if policy.ipv6:
            # Domain resolution leaves Destination as a name. Match its resolved addresses.
            helper_route["ip_cidr"] = ["0.0.0.0/0"]
        routes.append(helper_route)
        if policy.ipv6:
            routes.append(
                dict(match, ip_cidr=["::/0"], network="tcp", action="route", outbound=outbound)
            )
        if udp:
            routes.append(dict(match, network="udp", action="route", outbound=outbound))
    else:
        routes.append(dict(match, action="route", outbound=outbound))
    return routes


def _routing(node: CompiledNode, *, native: bool):
    devices = {device.id: device for device in node.devices}
    cohorts = {}
    if native:
        for source in node.native_sources:
            family = ipaddress.ip_network(source.cidr).version
            key = (source.device_id, source.egress_id, source.dns_tag, "native", family)
            cohorts.setdefault(key, []).append(source.cidr)
    else:
        variants = {variant.id: variant for device in node.devices for variant in device.variants}
        for path in node.paths:
            if path.variant_id is not None:
                key = (path.device_id, path.egress_id, path.dns_tag, path.profile, 0)
                auth = variants[path.variant_id].auth_name
                cohorts.setdefault(key, [])
                if auth not in cohorts[key]:
                    cohorts[key].append(auth)
    rules = []
    if not native:
        auth_names = sorted({name for values in cohorts.values() for name in values})
        rules.append(_reject(auth_user=auth_names, invert=True) if auth_names else _reject())
    dns_rules = [{"action": "route-options", "remove_client_subnet": True}]
    servers, outbounds = {}, {}
    denied = destination_acl(node)
    for (device_id, egress_id, dns_tag, profile, family), identities in cohorts.items():
        policy = node.node.policies[devices[device_id].policy_id]
        commercial = isinstance(node.node.egresses[egress_id], CommercialEgress)
        match = (
            {"inbound": [f"in_tproxy{family}"], "source_ip_cidr": identities}
            if native
            else {"auth_user": identities}
        )
        udp = policy.udp and (native or not commercial)
        servers[dns_tag] = _dns_server(node, egress_id, dns_tag, policy)
        if not policy.ipv6:
            dns_rules.append(dict(match, query_type=["AAAA"], action="predefined", rcode="NOERROR"))
        dns_rules.append(dict(match, action="route", server=dns_tag))
        rules.extend(
            _policy_rules(
                match,
                egress_id,
                dns_tag,
                policy,
                denied,
                native=native,
                commercial=commercial,
                udp=udp,
                profile=profile,
            )
        )
        outbounds[egress_id] = _outbound(
            node,
            egress_id,
            udp=commercial
            and native
            and any(source.egress_id == egress_id and source.udp for source in node.native_sources),
        )
        if outbounds[egress_id]["type"] == "direct":
            outbounds[egress_id]["domain_resolver"] = dns_tag
    rules.append(_reject())
    dns_rules.append(_reject())
    config = {
        "outbounds": list(outbounds.values()),
        "route": {"rules": rules},
    }
    if servers:
        config["dns"] = {"servers": list(servers.values()), "rules": dns_rules}
    return config


def public(node: CompiledNode) -> dict:
    ingress = node.node.ingress
    listen = "::" if node.node.public.ipv6 else "0.0.0.0"
    variants = [variant for device in node.devices for variant in device.variants]
    inbounds = []
    certificate = "/etc/vps-ops/tls/cover/"
    if variants and ingress.reality.enabled:
        private_key = node.node_secrets.reality_private_key
        assert private_key is not None
        inbounds.append(
            {
                "type": "vless",
                "tag": "in_reality",
                "listen": listen,
                "listen_port": ingress.reality.port,
                "users": [
                    {
                        "name": variant.auth_name,
                        "uuid": variant.vless_uuid.get_secret_value(),
                        "flow": "xtls-rprx-vision",
                    }
                    for variant in variants
                ],
                "tls": {
                    "enabled": True,
                    "server_name": ingress.reality.cover_host,
                    "reality": {
                        "enabled": True,
                        "handshake": {"server": "127.0.0.1", "server_port": 10443},
                        "private_key": private_key.get_secret_value(),
                        "short_id": [node.node_secrets.reality_short_id],
                        "max_time_difference": "1m",
                    },
                },
            }
        )
    for kind, tag, endpoint in (
        ("hysteria2", "in_hy2", ingress.hysteria2),
        ("anytls", "in_anytls", ingress.anytls),
    ):
        if not variants or not endpoint.enabled:
            continue
        inbound = {
            "type": kind,
            "tag": tag,
            "listen": listen,
            "listen_port": endpoint.port,
            "users": [
                {
                    "name": variant.auth_name,
                    "password": (
                        variant.hy2_password if kind == "hysteria2" else variant.anytls_password
                    ).get_secret_value(),
                }
                for variant in variants
            ],
            "tls": {
                "enabled": True,
                "server_name": endpoint.server_name,
                "certificate_path": certificate + "fullchain.pem",
                "key_path": certificate + "key.pem",
            },
        }
        if kind == "hysteria2":
            inbound.update(
                ignore_client_bandwidth=True,
                masquerade={
                    "type": "proxy",
                    "url": "http://127.0.0.1:10480/",
                    "rewrite_host": True,
                },
            )
        inbounds.append(inbound)
    config = _routing(node, native=False)
    active_profiles = {path.profile for path in node.paths}
    for profile in APPEARANCE_NETWORKS:
        if profile not in active_profiles:
            continue
        config["outbounds"].append(
            {
                "type": "socks",
                "tag": "helper_" + profile,
                "server": APPEARANCE_NETWORKS[profile].address,
                "server_port": 1080,
                "version": "5",
                "username": profile,
                "password": node.node_secrets.helper_passwords[profile].get_secret_value(),
                "network": "tcp",
            }
        )
    return {"log": {"disabled": True}, "inbounds": inbounds, **config}


def transit(node: CompiledNode) -> dict:
    families = sorted({ipaddress.ip_network(source.cidr).version for source in node.native_sources})
    inbounds = [
        {
            "type": "tproxy",
            "tag": f"in_tproxy{family}",
            "listen": "0.0.0.0" if family == 4 else "::",
            "listen_port": 15080 if family == 4 else 15081,
            "network": ["tcp", "udp"],
            "udp_mapping": "address_and_port_dependent",
            "udp_filtering": "address_and_port_dependent",
            "udp_timeout": "2m",
            "udp_nat_max": 4096,
        }
        for family in families
    ]
    return {"log": {"disabled": True}, "inbounds": inbounds, **_routing(node, native=True)}


def helper(node: CompiledNode, profile) -> dict:
    return {
        "log": {"disabled": True},
        "inbounds": [
            {
                "type": "socks",
                "tag": "in_helper",
                "listen": APPEARANCE_NETWORKS[profile].address,
                "listen_port": 1080,
                "users": [
                    {
                        "username": profile,
                        "password": node.node_secrets.helper_passwords[profile].get_secret_value(),
                    }
                ],
            }
        ],
        "outbounds": [{"type": "direct", "tag": "out_native"}],
        "route": {
            "rules": [
                _reject(ip_version=6),
                _reject(ip_cidr=destination_acl(node)),
                _reject(network="udp"),
                {"action": "route", "outbound": "out_native"},
            ]
        },
    }
