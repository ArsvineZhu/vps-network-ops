"""A complete Mihomo client profile with inline, locked routing rules."""

from copy import deepcopy

import yaml

from ..models import CommercialEgress, DirectEgress
from ..topology import subscription_alternates
from .subscription_policy import personal_policy, rule_snapshot


def _preferred_proxy(choices, protocol):
    return next(
        (choice["name"] for choice in choices if choice["type"] == protocol), choices[0]["name"]
    )


def _proxies(node, variant, client_hint, prefix):
    ingress = node.node.ingress
    server = node.node.public.ipv4
    fingerprint = "ios" if client_hint == "Apple" else "chrome"
    udp = any(path.udp_allowed for path in node.paths if path.variant_id == variant.id)
    proxies = []
    if ingress.reality.enabled:
        proxies.append(
            {
                "name": prefix + "VLESS",
                "type": "vless",
                "server": server,
                "port": ingress.reality.port,
                "uuid": variant.vless_uuid.get_secret_value(),
                "network": "tcp",
                "tls": True,
                "flow": "xtls-rprx-vision",
                "servername": ingress.reality.cover_host,
                "client-fingerprint": fingerprint,
                "udp": udp,
                "reality-opts": {
                    "public-key": node.node_secrets.reality_public_key,
                    "short-id": node.node_secrets.reality_short_id,
                },
            }
        )
    for label, kind, endpoint, password in (
        ("HY2", "hysteria2", ingress.hysteria2, variant.hy2_password),
        ("AnyTLS", "anytls", ingress.anytls, variant.anytls_password),
    ):
        if endpoint.enabled:
            proxies.append(
                {
                    "name": prefix + label,
                    "type": kind,
                    "server": server,
                    "port": endpoint.port,
                    "password": password.get_secret_value(),
                    "sni": endpoint.server_name,
                    "skip-cert-verify": False,
                    "udp": udp,
                }
            )
    return proxies


def _routing(node, group, exits, udp):
    base = personal_policy()
    sources = rule_snapshot()
    extra_reject = set(group.reject_services) - {"openai", "anthropic"}
    if extra_reject - sources.keys():
        raise ValueError("Unknown client rule snapshot")
    groups = deepcopy(base["groups"])
    for proxy_group in groups:
        name = proxy_group["name"]
        if name in {"China", "Bilibili"} and not group.domestic_direct:
            proxy_group["proxies"] = ["Nodes", "DIRECT"]
        if name == "OpenAI" and "openai" in group.reject_services:
            proxy_group["proxies"].insert(0, "REJECT")
            proxy_group["default-selected"] = "REJECT"
        if name == "Anthropic" and "anthropic" not in group.reject_services:
            proxy_group["default-selected"] = "Nodes"
        if exits and "Nodes" in proxy_group["proxies"]:
            position = proxy_group["proxies"].index("Nodes") + 1
            proxy_group["proxies"][position:position] = exits
    ingress = node.node.ingress.subscription
    origin = f"https://{ingress.host}:{ingress.port}/rules"
    providers = base["inline"] | {
        name: {
            "type": "http",
            "behavior": source.behavior,
            "format": source.format,
            "url": f"{origin}/{source.filename}",
            "path": f"./rules/{ingress.host}/{source.filename}",
            "interval": 86400,
            "proxy": "DIRECT",
        }
        for name, source in sources.items()
    }
    rules = [f"RULE-SET,{name},REJECT" for name in sorted(extra_reject)]
    for rule in base["rules"]:
        if rule == "NETWORK,udp,Nodes" or (rule == "NETWORK,udp,REJECT" and udp):
            continue
        if rule == "RULE-SET,ads,REJECT" and not group.adblock:
            continue
        if not group.domestic_direct and rule in {
            "RULE-SET,apple-cn,DIRECT",
            "RULE-SET,microsoft-cn,DIRECT",
        }:
            rule = rule.removesuffix("DIRECT") + "Nodes"
        if rule.startswith("AND,((IP-CIDR,${server_ipv4}"):
            if node.node.public.ipv6:
                rules.append(
                    rule.replace(
                        "IP-CIDR,${server_ipv4}/32", f"IP-CIDR6,{node.node.public.ipv6}/128"
                    )
                    .replace("${ssh_port}", str(node.node.ssh.port))
                    .replace("${subscription_port}", str(ingress.port))
                )
            rule = (
                rule.replace("${server_ipv4}", node.node.public.ipv4)
                .replace("${ssh_port}", str(node.node.ssh.port))
                .replace("${subscription_port}", str(ingress.port))
            )
        rules.append(rule)
        if udp and rule.startswith("RULE-SET,"):
            kind, source, destination, *options = rule.split(",")
            if destination not in {"DIRECT", "REJECT"}:
                # Mihomo skips matching policies whose selected node cannot carry UDP.
                rules.append(",".join((kind, source, "REJECT", *options)))
    return groups, providers, rules


def _authorized_proxies(node, device, egress, label, profile, client_hint, mixed):
    authorized = {variant.profile: variant for variant in device.variants}
    preferred = client_hint if client_hint in authorized else "native"
    selected = (
        (preferred, *(p for p in authorized if p != preferred)) if profile == "auto" else (profile,)
    )
    proxies = []
    for name in selected:
        appearance = "Default" if name == "native" else name
        if isinstance(egress, DirectEgress):
            prefix = appearance if mixed or len(authorized) > 1 else None
            if mixed and label != "VPS":
                prefix = f"{label} · {appearance}"
        else:
            prefix = label
        proxies.extend(
            _proxies(node, authorized[name], client_hint, prefix + " · " if prefix else "")
        )
    return proxies


def render(node, device, profile, client_hint="neutral") -> bytes:
    alternates = subscription_alternates(node.devices, device) if profile == "auto" else ()
    policies = node.node.policies
    egresses = node.node.egresses
    policy = policies[device.policy_id]
    group = node.node.client_rule_groups[policy.client_rule_group]
    candidates = (device, *alternates)
    identifiers = [policies[candidate.policy_id].egress for candidate in candidates]
    labels = []
    for identifier in identifiers:
        egress = egresses[identifier]
        label = identifier
        if isinstance(egress, DirectEgress):
            label = "VPS"
        elif isinstance(egress, CommercialEgress) and egress.label:
            label = egress.label
        labels.append(label)
    proxies = []
    exit_groups = []
    preferred_proxy = None
    for candidate, identifier, label in zip(candidates, identifiers, labels, strict=True):
        egress = egresses[identifier]
        if labels.count(label) > 1:
            label = f"{label} ({identifier})"
        choices = _authorized_proxies(
            node, candidate, egress, label, profile, client_hint, bool(alternates)
        )
        preferred = _preferred_proxy(choices, group.preferred_protocol)
        if preferred_proxy is None:
            preferred_proxy = preferred
        proxies.extend(choices)
        if alternates:
            exit_groups.append(
                {
                    "name": label if isinstance(egress, DirectEgress) else f"Chain · {label}",
                    "type": "select",
                    "proxies": [choice["name"] for choice in choices],
                    "default-selected": preferred,
                    "disable-udp": not any(choice.get("udp") for choice in choices),
                }
            )
    udp = any(proxy.get("udp") for proxy in proxies)
    server = node.node.public.endpoint_host
    resolver = node.node.dns.resolvers[policy.resolver]
    groups, providers, rules = _routing(node, group, [entry["name"] for entry in exit_groups], udp)
    if group.tun_enabled and not policy.ipv6:
        rules.insert(0, "IP-CIDR6,::/0,REJECT,no-resolve")
    config = {
        "mixed-port": 7897,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": "warning",
        "ipv6": policy.ipv6 or group.tun_enabled,
        "tun": {"enable": group.tun_enabled},
        "dns": {
            "enable": True,
            "ipv6": policy.ipv6,
            "enhanced-mode": "fake-ip",
            **({"fake-ip-range6": "fdfe:dcba:9876::1/64"} if policy.ipv6 else {}),
            "use-hosts": True,
            "use-system-hosts": False,
            "nameserver": [f"tcp://{resolver.bootstrap_ipv4[0]}#Nodes"],
        },
        "hosts": {
            server: node.node.public.ipv4,
            node.node.ingress.subscription.host: node.node.public.ipv4,
        },
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "Nodes",
                "type": "select",
                "proxies": [proxy["name"] for proxy in proxies],
                "default-selected": preferred_proxy,
                "disable-udp": not udp,
            },
            *exit_groups,
            *groups,
        ],
        "rule-providers": providers,
        "rules": rules,
    }
    if group.tun_enabled:
        config["tun"].update(
            {
                "stack": "mixed",
                "auto-route": True,
                "auto-detect-interface": True,
                "strict-route": True,
                "dns-hijack": ["any:53", "tcp://any:53"],
            }
        )
    return yaml.safe_dump(config, sort_keys=False, allow_unicode=True).encode()
