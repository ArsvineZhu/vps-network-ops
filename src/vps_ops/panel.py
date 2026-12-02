"""Use the pinned panel's loopback API to own only the generated Xray entries."""

import copy
import http.client
import json
from collections.abc import Mapping
from typing import cast
from urllib.parse import urlencode, urlsplit

from .files import object_fields

PREFIX = "vps-ops-"


def template_entries(value: object, key: str) -> list[dict[str, object]]:
    if not isinstance(value, list):
        raise ValueError(f"expected a list for Xray {key}")
    return [object_fields(entry, f"Xray {key}") for entry in cast(list[object], value)]


def merge_template(saved: Mapping[str, object], managed: Mapping[str, object]) -> dict[str, object]:
    output = copy.deepcopy(dict(saved))

    def owns(name: object) -> bool:
        return isinstance(name, str) and name.startswith(PREFIX)

    managed_entries = {
        key: template_entries(managed.get(key), key) for key in ("inbounds", "outbounds")
    }
    for key, entries in managed_entries.items():
        current_entries = template_entries(output.get(key, []), key)
        output[key] = [item for item in current_entries if not owns(item.get("tag"))] + entries
    routing = object_fields(output.setdefault("routing", {}), "Xray routing")
    current = [
        rule
        for rule in template_entries(routing.get("rules", []), "rules")
        if not owns(rule.get("outboundTag"))
    ]
    managed_tags = [item.get("tag") for item in managed_entries["inbounds"]]
    if any(not isinstance(tag, str) for tag in managed_tags):
        raise ValueError("managed Xray inbound must have a string tag")
    if managed_tags:
        managed_routing = object_fields(managed.get("routing"), "managed Xray routing")
        rules = copy.deepcopy(template_entries(managed_routing.get("rules"), "managed rules"))
        if not rules:
            raise ValueError("managed Xray inbounds require a routing rule")
        rules[0]["inboundTag"] = managed_tags
        api_tag = object_fields(output.get("api", {}), "Xray API").get("tag", "api")
        api_rules = [rule for rule in current if rule.get("outboundTag") == api_tag]
        routing["rules"] = api_rules + rules + [rule for rule in current if rule not in api_rules]
    else:
        routing["rules"] = current
    return output


class Panel:
    def __init__(self, url: str, token: str) -> None:
        parsed = urlsplit(url)
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or not parsed.port
            or parsed.username
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Panel API must be an explicit IPv4 loopback HTTP URL")
        if not token:
            raise ValueError("Panel authentication token is required")
        self.port = parsed.port
        self.prefix = parsed.path.rstrip("/") + "/panel/api/xray"
        self.token = token

    def _call(self, suffix: str, values: dict[str, str] | None = None) -> object:
        con = http.client.HTTPConnection("127.0.0.1", self.port, timeout=16)
        try:
            con.request(
                "POST",
                self.prefix + suffix,
                body=urlencode(values or {}),
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            result = con.getresponse()
            if result.status != 200:
                raise RuntimeError(f"3X-UI returned HTTP {result.status}")
            data = object_fields(json.loads(result.read()), "3X-UI response")
            if data.get("success") is not True:
                raise RuntimeError("3X-UI refused the Xray template operation")
            return data.get("obj")
        finally:
            con.close()

    def read(self) -> tuple[dict[str, object], str]:
        content = self._call("/")
        envelope = object_fields(
            json.loads(content) if isinstance(content, str) else content, "3X-UI settings"
        )
        template = envelope.get("xraySetting")
        if isinstance(template, str):
            template = json.loads(template)
        test_url = envelope.get("outboundTestUrl")
        if not isinstance(test_url, str):
            raise ValueError("3X-UI settings must include an outbound test URL")
        return object_fields(template, "Xray settings"), test_url

    def write(self, template: dict[str, object], test_url: str) -> None:
        self._call("/update", {"xraySetting": json.dumps(template), "outboundTestUrl": test_url})
        current, _ = self.read()
        if template != current:
            raise RuntimeError("3X-UI did not persist the supplied Xray template")
