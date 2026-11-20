"""Standard client URIs with exact authentication, IPv6 and UTF-8 escaping."""

import base64
from urllib.parse import quote, urlencode


def uri_lines(node, device, profile, client_hint="neutral"):
    variant = next(v for v in device.variants if v.profile == profile)
    host = node.node.public.endpoint_host
    if ":" in host:
        host = "[" + host.strip("[]") + "]"
    ingress = node.node.ingress
    lines = []
    if ingress.reality.enabled:
        query = dict(
            encryption="none",
            type="tcp",
            security="reality",
            sni=ingress.reality.cover_host,
            fp="ios" if client_hint == "Apple" else "chrome",
            pbk=node.node_secrets.reality_public_key,
            sid=node.node_secrets.reality_short_id,
            flow="xtls-rprx-vision",
        )
        lines.append(
            "vless://"
            + variant.vless_uuid.get_secret_value()
            + "@"
            + host
            + ":"
            + str(ingress.reality.port)
            + "?"
            + urlencode(query, quote_via=quote)
            + "#"
            + quote(device.name + " · VLESS", safe="")
        )
    for name, scheme, protocol, password in (
        ("HY2", "hysteria2", ingress.hysteria2, variant.hy2_password),
        ("AnyTLS", "anytls", ingress.anytls, variant.anytls_password),
    ):
        if protocol.enabled:
            query = urlencode({"sni": protocol.server_name, "insecure": "0"}, quote_via=quote)
            lines.append(
                scheme
                + "://"
                + quote(password.get_secret_value(), safe="")
                + "@"
                + host
                + ":"
                + str(protocol.port)
                + "/?"
                + query
                + "#"
                + quote(device.name + " · " + name, safe="")
            )
    return tuple(lines)


def render(node, device, profile, client_hint="neutral") -> bytes:
    return (
        base64.b64encode(("\n".join(uri_lines(node, device, profile, client_hint)) + "\n").encode())
        + b"\n"
    )
