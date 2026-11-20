"""Endpoint traffic accounting survives releases, independent of proxy credentials."""

import hashlib
import ipaddress
import json
import re
from datetime import UTC, datetime
from pathlib import Path

from ..files import atomic_write, canonical_json
from . import kernel

SETTINGS = "quota/settings.json"
SUB_CONFIG = "caddy/sub.json"


def settings(files):
    result = json.loads(files.get(SETTINGS, b"{}"))
    endpoints = set()
    for identifier, entry in result.items():
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", identifier):
            raise ValueError("Invalid quota identifier")
        if set(entry) != {"address", "port", "interface", "limit", "routes"}:
            raise ValueError("Invalid quota settings")
        address = str(ipaddress.IPv4Address(entry["address"]))
        port, limit = entry["port"], entry["limit"]
        if type(port) is not int or not 1 <= port <= 65535 or type(limit) is not int or limit <= 0:
            raise ValueError("Invalid quota port or allowance")
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", entry["interface"]):
            raise ValueError("Invalid quota interface")
        if (address, port) in endpoints:
            raise ValueError("A provider endpoint may only have one quota counter")
        endpoints.add((address, port))
        if any(not re.fullmatch(r"sub_[0-9a-f]{32}", route) for route in entry["routes"]):
            raise ValueError("Invalid quota subscription ID")
    return result


def table_name(identifier, entry):
    key = [identifier, entry["address"], entry["port"], entry["interface"]]
    return "vps_quota_" + hashlib.sha256(canonical_json(key)).hexdigest()[:16]


def rules(name, entry):
    address, port, wan = entry["address"], entry["port"], entry["interface"]
    return f'''table inet {name} {{
  counter upload {{ }}
  counter download {{ }}
  chain sent {{ type filter hook output priority 20; policy accept;
    oifname "{wan}" ip daddr {address} tcp dport {port} ct direction original counter name upload
  }}
  chain received {{ type filter hook input priority 20; policy accept;
    iifname "{wan}" ip saddr {address} tcp sport {port} ct direction reply ct state established counter name download
  }}
}}
'''


def _state_path(identifier):
    return kernel.ROOT / "quota" / (identifier + ".json")


def _state(identifier):
    path = _state_path(identifier)
    return json.loads(path.read_bytes()) if path.is_file() else {}


def _save(identifier, state):
    path = _state_path(identifier)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_write(path, canonical_json(state))


def _date(value):
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError("Quota dates require a timezone")
    return parsed.astimezone(UTC)


def advance(state, epoch, observed, now):
    """Accumulate counter deltas; recognize reboot and kernel counter reset."""
    previous = state.get("watermark", {}) if state.get("epoch") == epoch else {}
    delta = {}
    for direction, count in observed.items():
        old = previous.get(direction, 0)
        delta[direction] = count - old if count >= old else count
    total = state.get("used_bytes", 0)
    period = state.get("period")
    if period and now >= _date(period["end"]):
        start, end = (_date(period[field]) for field in ("start", "end"))
        cycle = end - start
        start += cycle * ((now - start) // cycle)
        period = {"start": start.isoformat(), "end": (start + cycle).isoformat()}
        total = 0
    return state | {
        "epoch": epoch,
        "watermark": observed,
        "period": period,
        "sampled_at": now.isoformat(),
        "node_uploaded_bytes": state.get("node_uploaded_bytes", 0) + delta["upload"],
        "node_downloaded_bytes": state.get("node_downloaded_bytes", 0) + delta["download"],
        "used_bytes": total + sum(delta.values()),
    }


def sample(identifier, entry):
    name = table_name(identifier, entry)
    result = kernel.run(["nft", "-j", "list", "table", "inet", name])
    observed = {
        row["counter"]["name"]: row["counter"]["bytes"]
        for row in json.loads(result.stdout)["nftables"]
        if "counter" in row
    }
    if observed.keys() != {"upload", "download"}:
        raise RuntimeError("Provider quota counters are unavailable")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    state = advance(_state(identifier), f"{boot}/{name}", observed, datetime.now(UTC))
    _save(identifier, state)
    return state


def reconcile(files, previous, *, boot=False):
    current, old = settings(files), settings(previous)
    if not current and not old:
        return
    for identifier, entry in old.items():
        name = table_name(identifier, entry)
        if identifier in current and name == table_name(identifier, current[identifier]):
            continue
        if kernel.run(["nft", "list", "table", "inet", name], check=False).returncode == 0:
            sample(identifier, entry)
            kernel.run(["nft", "delete", "table", "inet", name])
    for identifier, entry in current.items():
        name = table_name(identifier, entry)
        if kernel.run(["nft", "list", "table", "inet", name], check=False).returncode:
            kernel.run(["nft", "-f", "-"], data=rules(name, entry))
            state = _state(identifier)
            _save(identifier, state | {"epoch": "", "watermark": {}})
    if not boot:
        args = ["enable", "--now"] if current else ["disable", "--now"]
        kernel.run(["systemctl", *args, "vps-quota.timer"])


def subscription_bytes(files):
    original = files[SUB_CONFIG]
    entries = settings(files)
    if not entries:
        return original
    config = json.loads(original)
    routes = config["apps"]["http"]["servers"]["sub"]["routes"]
    for identifier, entry in entries.items():
        state = _state(identifier)
        used = state.get("used_bytes", 0)
        info = f"upload=0; download={used}; total={entry['limit']}"
        if state.get("order_expiry"):
            info += f"; expire={int(_date(state['order_expiry']).timestamp())}"
        for route in routes:
            if route.get("@id") not in entry["routes"]:
                continue
            for outcome in route["handle"][0]["routes"]:
                for handler in outcome["handle"]:
                    if handler.get("handler") != "headers":
                        continue
                    headers = handler["response"]["set"]
                    if not headers.get("Content-Type", [""])[0].startswith("application/yaml"):
                        continue
                    headers.update(
                        {
                            "Subscription-Userinfo": [info],
                            "Profile-Update-Interval": ["1"],
                            "Content-Disposition": [f'attachment; filename="{identifier}.yaml"'],
                        }
                    )
    return canonical_json(config)


def publish(files):
    if SUB_CONFIG not in files:
        return
    output = kernel.ETC / SUB_CONFIG
    content = subscription_bytes(files)
    previous = output.read_bytes()
    if previous != content:
        atomic_write(output, content, 0o640)
        kernel.set_owner(output, "vps-sub")
        try:
            kernel.reload_caddy("vps-sub.service")
        except RuntimeError:
            atomic_write(output, previous, 0o640)
            kernel.set_owner(output, "vps-sub")
            raise


def handle(node, action, request):
    from .transaction import locked

    with locked():
        if action != "quota-sample" and request["node_id"] != node.known_node():
            raise ValueError("Quota request belongs to another node")
        if node.pending_file.exists():
            if action == "quota-sample":
                return {}
            raise ValueError("Quota operations wait for the pending release to finish")
        _, _, files = node.load(node.current())
        entries = settings(files)
        if action == "quota-sample":
            for identifier, entry in entries.items():
                sample(identifier, entry)
            if entries:
                publish(files)
            return {}
        identifier = request["egress"]
        if identifier not in entries:
            raise ValueError("Quota is not configured for this provider exit")
        entry = entries[identifier]
        if action == "quota-calibrate":
            start, end = (_date(request[field]) for field in ("cycle_start", "cycle_end"))
            used = request["used_bytes"]
            if type(used) is not int or used < 0 or not start <= datetime.now(UTC) < end:
                raise ValueError("Enter current billing cycle dates and nonnegative provider usage")
            expiry = (
                _date(request["order_expiry"]).isoformat() if request.get("order_expiry") else None
            )
            state = sample(identifier, entry)
            state.update(
                used_bytes=used,
                period={"start": start.isoformat(), "end": end.isoformat()},
                order_expiry=expiry,
            )
            _save(identifier, state)
            publish(files)
        state = _state(identifier)
        return {
            "source": "provider-baseline-plus-node" if state.get("period") else "node-estimate",
            "limit_bytes": entry["limit"],
            **{
                key: state.get(key)
                for key in (
                    "used_bytes",
                    "sampled_at",
                    "period",
                    "node_uploaded_bytes",
                    "node_downloaded_bytes",
                    "order_expiry",
                )
            },
        }
