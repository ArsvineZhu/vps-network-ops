"""Structured release validation and revocation filtering, shared with the controller."""

import copy
import hashlib
import json
from pathlib import PurePosixPath
from uuid import UUID


def _json(content):
    return json.loads(content)


def _encoded(value):
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode()


def _subscription_routes(config):
    return config["apps"]["http"]["servers"]["sub"]["routes"]


def _route_digest(route):
    paths = route.get("match", [{}])[0].get("path", [])
    if len(paths) != 1 or not paths[0].startswith("/s/") or not paths[0].endswith(".yaml"):
        raise ValueError("Subscription index does not identify an exact token path")
    return hashlib.sha256(paths[0][3:-5].encode()).hexdigest()


def validate_index(index, files):
    if set(index) != {"entries"} or not isinstance(index["entries"], dict):
        raise ValueError("Unknown release index structure")
    indexed_users, actual_users = set(), set()
    indexed_routes, actual_routes = set(), set()
    indexed_peers, actual_peers = set(), set()
    indexed_names, indexed_sources = set(), set()
    for device_id, entry in index["entries"].items():
        if str(UUID(device_id)) != device_id or entry["device_id"] != device_id:
            raise ValueError("Release device index ID mismatch")
        root = PurePosixPath(entry["subscription_root"])
        if root != PurePosixPath("subscriptions") / device_id:
            raise ValueError("Subscription root does not belong to the indexed device")
        dependencies = entry.get("subscription_dependencies", [])
        if (
            len(set(dependencies)) != len(dependencies)
            or device_id in dependencies
            or not set(dependencies) <= index["entries"].keys()
        ):
            raise ValueError("Invalid subscription credential dependencies")
        names = set(entry["auth_names"])
        sources = set(entry["source_cidrs"])
        if indexed_names & names or indexed_sources & sources:
            raise ValueError("Identity ownership overlaps between devices")
        indexed_names.update(names)
        indexed_sources.update(sources)
        for user in entry["singbox_users"]:
            key = (user["file"], user["inbound_tag"], user["auth_name"])
            if user["auth_name"] not in entry["auth_names"] or key in indexed_users:
                raise ValueError("Ambiguous authentication index ownership")
            indexed_users.add(key)
        for route in entry["caddy_routes"]:
            key = (route["file"], route["id"], route["token_sha256"])
            if key in indexed_routes or route["id"] != "sub_" + device_id.replace("-", ""):
                raise ValueError("Ambiguous subscription route ownership")
            indexed_routes.add(key)
        for peer in entry["wireguard_peers"]:
            key = (peer["file"], peer["public_key"])
            if key in indexed_peers:
                raise ValueError("Ambiguous WireGuard peer ownership")
            indexed_peers.add(key)
    if "singbox/public.json" in files:
        public = _json(files["singbox/public.json"])
        for inbound in public.get("inbounds", []):
            for user in inbound.get("users", []):
                if not user.get("name"):
                    raise ValueError("Public protocol users require authentication names")
                key = ("singbox/public.json", inbound["tag"], user["name"])
                if key in actual_users:
                    raise ValueError("Duplicate protocol authentication name")
                actual_users.add(key)
    if "caddy/sub.json" in files:
        for route in _subscription_routes(_json(files["caddy/sub.json"])):
            if "@id" in route:
                key = ("caddy/sub.json", route["@id"], _route_digest(route))
                if key in actual_routes:
                    raise ValueError("Duplicate subscription route")
                actual_routes.add(key)
    if "wireguard/clients-model.json" in files:
        peers = _json(files["wireguard/clients-model.json"])["Peer"]
        actual_peers = {("wireguard/clients-model.json", p["PublicKey"]) for p in peers}
        if len(actual_peers) != len(peers):
            raise ValueError("Duplicate WireGuard peer key")
    if (
        actual_users != indexed_users
        or actual_routes != indexed_routes
        or actual_peers != indexed_peers
    ):
        raise ValueError("Release index does not completely and uniquely cover its credentials")


def sanitize_payload(manifest, index, files, ledger):
    """Return a fresh release; token-only events never delete protocol or native bindings."""
    validate_index(index, files)
    manifest, index, files = copy.deepcopy(manifest), copy.deepcopy(index), dict(files)
    device_events = [e for e in ledger["events"] if e["kind"] == "device"]
    revoked_devices = {e["device_id"] for e in device_events}
    event_names = {name for event in device_events for name in event["auth_names"]}
    event_peers = {peer for event in device_events for peer in event["wg_public_keys"]}
    event_sources = {source for event in device_events for source in event["source_cidrs"]}
    revoked_tokens = {digest for e in ledger["events"] for digest in e["token_sha256"]}
    changed_ids = revoked_devices.intersection(index["entries"])
    auth_names, peers, sources, deleted_routes = set(), set(), set(), set()
    for device_id, entry in tuple(index["entries"].items()):
        entry_peers = {p["public_key"] for p in entry["wireguard_peers"]}
        if device_id not in revoked_devices and (
            event_names.intersection(entry["auth_names"])
            or event_sources.intersection(entry["source_cidrs"])
            or event_peers & entry_peers
        ):
            raise ValueError("A revoked device binding appears under another identity")
        if device_id in revoked_devices:
            if not set(entry["source_cidrs"]) <= event_sources:
                raise ValueError("A revoked source is absent from the durable revocation ledger")
            auth_names.update(entry["auth_names"])
            peers.update(entry_peers)
            sources.update(entry["source_cidrs"])
            deleted_routes.update((r["file"], r["id"]) for r in entry["caddy_routes"])
            root = PurePosixPath(entry["subscription_root"])
            files = {
                name: content
                for name, content in files.items()
                if not PurePosixPath(name).is_relative_to(root)
            }
            del index["entries"][device_id]
        else:
            if revoked_devices.intersection(entry.get("subscription_dependencies", ())):
                removed = entry["caddy_routes"]
                root = PurePosixPath(entry["subscription_root"])
                files = {
                    name: content
                    for name, content in files.items()
                    if not PurePosixPath(name).is_relative_to(root)
                }
                entry["subscription_dependencies"] = []
            else:
                removed = [r for r in entry["caddy_routes"] if r["token_sha256"] in revoked_tokens]
            deleted_routes.update((r["file"], r["id"]) for r in removed)
            entry["caddy_routes"] = [r for r in entry["caddy_routes"] if r not in removed]
    if not (changed_ids or deleted_routes):
        if manifest["security_epoch"] == ledger["security_epoch"]:
            return manifest, index, files
    remaining = sorted({name for e in index["entries"].values() for name in e["auth_names"]})
    for name, content in tuple(files.items()):
        if name in {"singbox/public.json", "singbox/transit.json"} and (auth_names or sources):
            config = _json(content)
            for inbound in config.get("inbounds", []):
                if "users" in inbound:
                    inbound["users"] = [
                        u for u in inbound["users"] if u.get("name") not in auth_names
                    ]
            for section in ("route", "dns"):
                updated = []
                for rule in config.get(section, {}).get("rules", []):
                    if "auth_user" in rule and auth_names:
                        if rule.get("invert"):
                            rule["auth_user"] = remaining
                            if not remaining:
                                rule.pop("auth_user")
                                rule.pop("invert", None)
                        else:
                            rule["auth_user"] = [
                                u for u in rule["auth_user"] if u not in auth_names
                            ]
                            if not rule["auth_user"]:
                                continue
                    if "source_ip_cidr" in rule and sources:
                        rule["source_ip_cidr"] = [
                            s for s in rule["source_ip_cidr"] if s not in sources
                        ]
                        if not rule["source_ip_cidr"]:
                            continue
                    updated.append(rule)
                if section in config:
                    config[section]["rules"] = updated
            if name == "singbox/public.json" and not remaining:
                config["inbounds"] = []
            files[name] = _encoded(config)
        elif name == "caddy/sub.json" and deleted_routes:
            config = _json(content)
            server = config["apps"]["http"]["servers"]["sub"]
            server["routes"] = [
                r for r in server["routes"] if (name, r.get("@id")) not in deleted_routes
            ]
            files[name] = _encoded(config)
        elif name == "wireguard/clients-model.json" and peers:
            model = _json(content)
            model["Peer"] = [p for p in model["Peer"] if p["PublicKey"] not in peers]
            files[name] = _encoded(model)
        elif name == "network/routes.json" and sources:
            plan = _json(content)
            plan["rules"] = [r for r in plan["rules"] if r.get("source_cidr") not in sources]
            for key in ("native_dns_source_cidrs", "commercial_source_cidrs"):
                plan[key] = [s for s in plan[key] if s not in sources]
            for snat in plan["relay_snat"]:
                for key in ("authorized_sources_v4", "authorized_sources_v6"):
                    snat[key] = [s for s in snat[key] if s not in sources]
            files[name] = _encoded(plan)
    manifest["security_epoch"] = ledger["security_epoch"]
    generation = hashlib.sha256(
        _encoded(
            {
                "before": manifest["generation"],
                "ledger": ledger,
                "files": {
                    name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())
                },
            }
        )
    ).hexdigest()
    previous = manifest["generation"]
    manifest["generation"] = generation
    retained = []
    for entry in manifest["files"]:
        if entry["path"] not in files:
            continue
        entry["sha256"] = hashlib.sha256(files[entry["path"]]).hexdigest()
        if entry["kind"] == "static" and entry["path"].startswith("subscriptions/"):
            parts = list(PurePosixPath(entry["target"]).parts)
            if previous in parts:
                parts[parts.index(previous)] = generation
                entry["target"] = str(PurePosixPath(*parts))
        retained.append(entry)
    manifest["files"] = retained
    validate_index(index, files)
    return manifest, index, files
