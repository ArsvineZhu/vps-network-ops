"""Isolated Caddy cover and private static subscription routes."""

from collections.abc import Callable
from typing import Literal
from uuid import UUID

from ..compile import cover_name
from ..models import CompiledNode, SubscriptionArtifact, TcpProfile
from . import mihomo, uri
from .subscription_policy import rule_snapshot

APPLE = "(?i)(shadowrocket|iphone|ipad|darwin|cfnetwork|macintosh|mac os x)"
WINDOWS = "(?i)(windows|win64)"
ROCKET = "(?i)shadowrocket"
QUERY = (
    "^(format=(mihomo|shadowrocket)(&profile=(auto|native|Windows|Apple))?"
    "|profile=(auto|native|Windows|Apple)(&format=(mihomo|shadowrocket))?)?$"
)


def render_subscription_set(
    node: CompiledNode, device_id: UUID | None = None
) -> tuple[SubscriptionArtifact, ...]:
    artifacts = []
    if not node.node.ingress.subscription.enabled:
        return ()
    renderers: tuple[tuple[Literal["mihomo", "shadowrocket"], Callable[..., bytes]], ...] = (
        ("mihomo", mihomo.render),
        ("shadowrocket", uri.render),
    )
    for device in node.devices:
        if device.subscription is None or device_id is not None and device.id != device_id:
            continue
        for kind, renderer in renderers:
            for hint in ("neutral", "Windows", "Apple"):
                profiles: tuple[TcpProfile | Literal["auto"], ...] = tuple(
                    variant.profile for variant in device.variants
                )
                if kind == "mihomo":
                    profiles = (*profiles, "auto")
                for profile in profiles:
                    artifacts.append(
                        SubscriptionArtifact(
                            device_id=device.id,
                            format=kind,
                            client_hint=hint,
                            profile=profile,
                            relative_path=f"subscriptions/{device.id}/{kind}/{hint}/{profile}.txt",
                            content=renderer(node, device, profile, hint),
                            token_sha256=device.subscription.token_sha256,
                            route_id="sub_" + device.id.hex,
                        )
                    )
    return tuple(artifacts)


def _response(status, headers=None):
    return {"handler": "static_response", "status_code": status, "headers": headers or {}}


def _combine(*matchers):
    result = {}
    for matcher in matchers:
        for key, value in matcher.items():
            if key == "not":
                result.setdefault(key, []).extend(value)
            elif key == "query":
                result.setdefault(key, {}).update(value)
            else:
                result[key] = value
    return result


def _agent(pattern):
    return {"header_regexp": {"User-Agent": {"pattern": pattern}}}


def _hint(hint):
    apple, windows = _agent(APPLE), _agent(WINDOWS)
    if hint == "Apple":
        return apple
    if hint == "Windows":
        return _combine(windows, {"not": [apple]})
    return {"not": [apple, windows]}


def _formats(kind, hint):
    yield _combine({"query": {"format": [kind]}}, _hint(hint))
    missing = {"not": [{"query": {"format": ["*"]}}]}
    rocket = _agent(ROCKET)
    if kind == "mihomo":
        yield _combine(missing, _hint(hint), {"not": [rocket]})
    elif hint == "Apple":
        yield _combine(missing, rocket)


def _subscription_route(device):
    profiles = {variant.profile for variant in device.variants}
    path = "/s/" + device.subscription.token.get_secret_value() + ".yaml"
    nested = [
        {
            "match": [{"not": [{"method": ["GET", "HEAD"]}]}],
            "handle": [_response(405, {"Allow": ["GET, HEAD"]})],
        },
        {
            "match": [{"expression": f"!{{http.request.uri.query}}.matches('{QUERY}')"}],
            "handle": [_response(400)],
        },
    ]
    unavailable = sorted({"native", "Windows", "Apple"} - profiles)
    if unavailable:
        nested.append({"match": [{"query": {"profile": unavailable}}], "handle": [_response(404)]})
    for kind in ("mihomo", "shadowrocket"):
        content_type = (
            "application/yaml; charset=utf-8" if kind == "mihomo" else "text/plain; charset=utf-8"
        )
        for hint in ("neutral", "Windows", "Apple"):
            automatic = "auto" if kind == "mihomo" else hint if hint in profiles else "native"
            for profile in sorted(profiles | {automatic}):
                selectors: list[dict] = (
                    [] if profile == "auto" else [{"query": {"profile": [profile]}}]
                )
                if profile == automatic:
                    selectors.append(
                        {"not": [{"query": {"profile": ["native", "Windows", "Apple"]}}]}
                    )
                matches = [
                    _combine(fmt, selected)
                    for fmt in _formats(kind, hint)
                    for selected in selectors
                ]
                nested.append(
                    {
                        "match": matches,
                        "handle": [
                            {
                                "handler": "headers",
                                "response": {"set": {"Content-Type": [content_type]}},
                            },
                            {
                                "handler": "rewrite",
                                "uri": f"/{device.id}/{kind}/{hint}/{profile}.txt",
                            },
                            {"handler": "file_server", "root": "/srv/vps-subscriptions/current"},
                        ],
                        "terminal": True,
                    }
                )
    nested.append({"handle": [_response(404)]})
    return {
        "@id": "sub_" + device.id.hex,
        "match": [
            {
                "path": [path],
                "expression": f"{{http.request.uri}} == '{path}' || {{http.request.uri}}.startsWith('{path}?')",
            }
        ],
        "handle": [{"handler": "subroute", "routes": nested}],
        "terminal": True,
    }


def subscription(node):
    ingress = node.node.ingress.subscription
    routes = [
        {
            "handle": [
                {
                    "handler": "headers",
                    "response": {
                        "set": {
                            "Cache-Control": ["no-store"],
                            "Vary": ["User-Agent"],
                            "Referrer-Policy": ["no-referrer"],
                        }
                    },
                }
            ],
        },
        *[_subscription_route(device) for device in node.devices if device.subscription],
        *(
            {
                "match": [{"path": [f"/rules/{source.filename}"], "method": ["GET", "HEAD"]}],
                "handle": [
                    {"handler": "rewrite", "uri": f"/_rules/{source.filename}"},
                    {"handler": "file_server", "root": "/srv/vps-subscriptions/current"},
                ],
                "terminal": True,
            }
            for source in rule_snapshot().values()
        ),
        {"handle": [_response(404)]},
    ]
    address = "[::]" if node.node.public.ipv6 else "0.0.0.0"
    return _config(
        "sub",
        {
            "sub": {
                "listen": [f"{address}:{ingress.port}"],
                "automatic_https": {"disable": True},
                "protocols": ["h1", "h2"],
                "tls_connection_policies": [{"match": {"sni": [ingress.host]}}],
                "routes": routes,
            }
        },
        "subscription",
        private=True,
    )


def _config(role, servers, certificate=None, *, private=False):
    result = {
        "admin": {"listen": f"unix//run/vps-{role}/admin.sock"},
        "apps": {"http": {"servers": servers}},
    }
    if certificate:
        path = f"/etc/vps-ops/tls/{certificate}/"
        result["apps"]["tls"] = {
            "certificates": {
                "load_files": [{"certificate": path + "fullchain.pem", "key": path + "key.pem"}]
            }
        }
    if private:
        result["logging"] = {
            "logs": {"default": {"exclude": ["http.log.access", "http.log.error"]}}
        }
    return result


def cover(node):
    hostname = cover_name(node.node)
    server = {
        "automatic_https": {"disable": True},
        "protocols": ["h1", "h2"],
        "routes": [
            {
                "match": [{"path": ["/", "/index.html"]}],
                "handle": [
                    {"handler": "rewrite", "uri": "/"},
                    {"handler": "file_server", "root": "/srv/vps-cover"},
                ],
            },
            {"handle": [_response(404)]},
        ],
    }
    return _config(
        "cover",
        {
            "cover_tls": dict(
                server,
                listen=["127.0.0.1:10443"],
                tls_connection_policies=[
                    {
                        "match": {"sni": [hostname]},
                        "protocol_min": "tls1.3",
                        "protocol_max": "tls1.3",
                    }
                ],
            ),
            "cover_http": dict(server, listen=["127.0.0.1:10480"]),
        },
        "cover",
    )
