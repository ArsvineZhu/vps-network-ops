"""Render one private, immutable release from compiled node state."""

import hashlib
from pathlib import Path, PurePosixPath

from ..artifacts import load_lock
from ..files import canonical_json
from ..models import (
    CommercialEgress,
    CompiledNode,
    ManifestFile,
    NetworkObjects,
    ReleaseBundle,
    ReleaseManifest,
    RenderedFile,
    ValidatorKind,
)
from ..topology import APPEARANCE_NETWORKS
from . import network, singbox, systemd, web
from .subscription_policy import rule_snapshot
from .web import render_subscription_set as render_subscription_set

_ASSETS = Path(__file__).with_name("assets")
_CONFIG = PurePosixPath("/etc/vps-ops")
_SUBSCRIPTIONS = PurePosixPath("/srv/vps-subscriptions/releases")


def _lock_path() -> Path:
    packaged = Path(__file__).resolve().parents[1] / "assets/artifacts.lock.yaml"
    return (
        packaged
        if packaged.is_file()
        else Path(__file__).resolve().parents[3] / "artifacts.lock.yaml"
    )


def render_bundle(
    node: CompiledNode, *, binary_versions: dict[str, str] | None = None
) -> ReleaseBundle:
    files: list[RenderedFile] = []

    def add(
        path,
        kind,
        content,
        *,
        target=None,
        group="root",
        secret=False,
        validator: ValidatorKind = "none",
        consumers=(),
    ):
        files.append(
            RenderedFile(
                relative_path=path,
                target=target or _CONFIG / path,
                kind=kind,
                content=content,
                owner="root",
                group=group,
                mode="0640" if group != "root" else "0600",
                secret=secret,
                validator=validator,
                consumers=consumers,
            )
        )

    active_units = {service.unit for service in node.services}
    quota = {}
    for identifier, address in node.commercial_servers.items():
        egress = node.node.egresses[identifier]
        if not isinstance(egress, CommercialEgress) or egress.quota_bytes is None:
            continue
        quota[identifier] = {
            "address": address,
            "port": egress.endpoint.port,
            "interface": node.facts.wan_interface,
            "limit": egress.quota_bytes,
            "routes": sorted(
                "sub_" + device.id.hex
                for device in node.devices
                if device.subscription and node.node.policies[device.policy_id].egress == identifier
            ),
        }
    if quota:
        add("quota/settings.json", "static", canonical_json(quota))
    lock_source = _lock_path()
    lock = load_lock(lock_source)
    versions = {}

    def component(name):
        versions[name] = (binary_versions or {}).get(name, lock[name]["version"])

    for service in node.services:
        add(
            f"systemd/{service.unit}",
            "systemd",
            systemd.render(service),
            target=PurePosixPath("/etc/systemd/system") / service.unit,
            consumers=(service.unit,),
        )
    for name, group, renderer in (
        ("public", "vps-proxy", singbox.public),
        ("transit", "vps-transit", singbox.transit),
    ):
        unit = f"vps-{name}.service"
        if unit in active_units:
            component("sing-box")
            add(
                f"singbox/{name}.json",
                "singbox",
                canonical_json(renderer(node)),
                group=group,
                secret=True,
                validator="singbox_check",
                consumers=(unit,),
            )
    for name, renderer in (("cover", web.cover), ("sub", web.subscription)):
        unit = f"vps-{name}.service"
        if unit not in active_units:
            continue
        component("caddy")
        component("acme.sh")
        add(
            f"caddy/{name}.json",
            "caddy",
            canonical_json(renderer(node)),
            group=f"vps-{name}",
            secret=name == "sub",
            validator="caddy_validate",
            consumers=(unit,),
        )
    if "vps-cover.service" in active_units:
        add(
            "cover/index.html",
            "static",
            (_ASSETS / "cover.html").read_bytes(),
            target=PurePosixPath("/srv/vps-cover/index.html"),
            group="vps-cover",
            consumers=("vps-cover.service",),
        )

    for profile, appearance in APPEARANCE_NETWORKS.items():
        if appearance.namespace not in node.network_plan.namespaces:
            continue
        slug = appearance.unit_slug
        versions["mirage-syn"] = (binary_versions or {}).get("mirage-syn", "1.27.4")
        add(
            f"singbox/{slug}.json",
            "singbox",
            canonical_json(singbox.helper(node, profile)),
            secret=True,
            validator="singbox_check",
            consumers=(f"vps-tcp-{slug}.service",),
        )
        add(
            f"tcp/{slug}.json",
            "static",
            canonical_json(
                {
                    "interface": "eth0",
                    "syn": {
                        "enabled": True,
                        "queue_num": 4949,
                        "profile": "windows" if slug == "win" else "ios",
                        "failure_mode": "open",
                        "status_interval": "30s",
                    },
                }
            ),
            group="vps-syn",
            consumers=(f"vps-syn-{slug}.service",),
        )
        add(
            f"tcp/{slug}.nft",
            "static",
            network.syn_capture(),
            consumers=(f"vps-capture-{slug}.service",),
        )

    if "tailscaled.service" in active_units:
        component("tailscale")
        ingress = node.node.ingress.tailscale
        add(
            "tailscale/settings.json",
            "static",
            canonical_json(
                {
                    "advertise_exit_node": ingress.advertise_exit_node,
                    "tag": ingress.tag,
                    "auth_key": None,
                }
            ),
            target=_CONFIG / "tailscale.json",
            secret=True,
            consumers=("tailscaled.service",),
        )

    if node.node.backup.enabled:
        component("restic")
    if node.node.management.fail2ban:
        management = node.node.management
        add(
            "access/fail2ban.json",
            "static",
            canonical_json(
                {
                    "port": node.node.ssh.port,
                    "ignore_cidrs": [
                        *management.emergency_ipv4_cidrs,
                        *management.emergency_ipv6_cidrs,
                        *management.tailscale_admin_ipv4_cidrs,
                        *management.tailscale_admin_ipv6_cidrs,
                    ],
                }
            ),
            validator="json",
        )
    for name, model in network.wireguard_models(node).items():
        add(
            f"wireguard/{name}",
            "wireguard-model",
            canonical_json(model),
            secret=True,
            validator="wireguard_model",
        )
    for filename, document in network.nftables(node).items():
        add("network/" + filename, "nft", document.encode(), validator="nft_check")
    plan = node.network_plan
    add(
        "network/routes.json",
        "route-plan",
        canonical_json(plan.model_dump(mode="json")),
        validator="json",
    )

    subscriptions = render_subscription_set(node)
    contents = {file.relative_path: hashlib.sha256(file.content).hexdigest() for file in files}
    contents.update(
        {item.relative_path: hashlib.sha256(item.content).hexdigest() for item in subscriptions}
    )
    shared_rules = (
        {f"subscriptions/_rules/{rule.filename}": rule.content for rule in rule_snapshot().values()}
        if "vps-sub.service" in active_units
        else {}
    )
    contents.update(
        {path: hashlib.sha256(content).hexdigest() for path, content in shared_rules.items()}
    )
    source_files = sorted(Path(__file__).resolve().parent.glob("*.py"))
    source_files.extend(
        Path(__file__).resolve().parents[1] / name for name in ("compile.py", "topology.py")
    )
    revision = hashlib.sha256(b"".join(path.read_bytes() for path in source_files)).hexdigest()
    generation = hashlib.sha256(
        canonical_json(
            {
                "input": node.input_digest,
                "epoch": node.security_epoch,
                "node": node.node_id,
                "contents": contents,
                "lock": hashlib.sha256(lock_source.read_bytes()).hexdigest(),
                "binary_versions": versions,
                "renderer": revision,
                "index": node.device_index.model_dump(mode="json"),
            }
        )
    ).hexdigest()
    for item in subscriptions:
        add(
            item.relative_path,
            "static",
            item.content,
            target=_SUBSCRIPTIONS / generation / item.relative_path.removeprefix("subscriptions/"),
            group="vps-sub",
            secret=True,
            consumers=("vps-sub.service",),
        )
    for path, content in shared_rules.items():
        add(
            path,
            "static",
            content,
            target=_SUBSCRIPTIONS / generation / path.removeprefix("subscriptions/"),
            group="vps-sub",
            consumers=("vps-sub.service",),
        )
    manifest = ReleaseManifest(
        node_id=node.node_id,
        generation=generation,
        input_digest=node.input_digest,
        security_epoch=node.security_epoch,
        previous_generation=node.facts.current_generation,
        binary_versions=versions,
        files=tuple(
            ManifestFile(
                path=file.relative_path,
                target=file.target,
                kind=file.kind,
                sha256=contents[file.relative_path],
                owner=file.owner,
                group=file.group,
                mode=file.mode,
                secret=file.secret,
                consumers=file.consumers,
            )
            for file in files
        ),
        network_objects=NetworkObjects(
            nft_tables=tuple(f"{table.family} {table.name}" for table in plan.nft_tables),
            route_tables=tuple(sorted({route.table for route in plan.routes})),
            rule_priorities=tuple(sorted({rule.priority for rule in plan.rules})),
            interfaces=tuple(item.name for item in plan.interfaces),
        ),
        health_checks=tuple(dict.fromkeys(check.kind for check in node.health_checks)),
    )
    return ReleaseBundle(manifest=manifest, device_index=node.device_index, files=tuple(files))
