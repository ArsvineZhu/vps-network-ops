"""Durable release transactions and monotonic node revocation state."""

import base64
import contextlib
import ipaddress
import json
import os
import re
import shutil
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

from ..files import atomic_write, canonical_json, fsync_directory
from . import deployment, health, kernel
from .release import sanitize_payload

ROLLBACK_DELAY = timedelta(seconds=300)
TIMER = "vps-recover.timer"
EMPTY = ({"files": [], "binary_versions": {}}, {"entries": {}}, {})
DOMAIN_ERRORS = (ValueError, KeyError, TypeError, OSError, RuntimeError)
EVENT_FIELDS = {
    "event_id",
    "kind",
    "node_id",
    "security_epoch",
    "created_at",
    "device_id",
    "auth_names",
    "token_sha256",
    "wg_public_keys",
    "source_cidrs",
}


def _utcnow():
    return datetime.now(UTC)


def _time(value):
    result = datetime.fromisoformat(value)
    if result.utcoffset() is None:
        raise ValueError("Timestamp requires a timezone")
    return result


def _uuid(value):
    if str(UUID(value)) != value:
        raise ValueError("Invalid canonical UUID")
    return value


def _read(path, default=None):
    return json.loads(path.read_bytes()) if path.is_file() else default


def _write(path, data):
    atomic_write(path, canonical_json(data))


def _delete(path):
    path.unlink(missing_ok=True)
    fsync_directory(path.parent)


@contextlib.contextmanager
def locked():
    import fcntl

    with os.fdopen(
        os.open("/run/lock/vps-ops.lock", os.O_WRONLY | os.O_CREAT, 0o600), "wb"
    ) as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def _event(event, node_id):
    if (
        type(event) is not dict
        or set(event) != EVENT_FIELDS
        or event["node_id"] != node_id
        or event["kind"] not in {"device", "subscription_token"}
        or type(event["security_epoch"]) is not int
        or event["security_epoch"] < 1
    ):
        raise ValueError("Invalid node revocation event")
    _uuid(event["event_id"])
    _uuid(event["device_id"])
    _time(event["created_at"])
    if event["kind"] == "subscription_token" and (
        not event["token_sha256"]
        or any(event[key] for key in ("auth_names", "wg_public_keys", "source_cidrs"))
    ):
        raise ValueError("Subscription revocation may only contain token digests")
    for digest in event["token_sha256"]:
        if not deployment.DIGEST.fullmatch(digest):
            raise ValueError("Invalid revoked token digest")
    for name in event["auth_names"]:
        if not re.fullmatch(r"p_[a-f0-9]{32}__v_[a-f0-9]{32}", name):
            raise ValueError("Invalid revoked authentication name")
    for key in event["wg_public_keys"]:
        if len(base64.b64decode(key, validate=True)) != 32:
            raise ValueError("Invalid revoked WireGuard public key")
    for source in event["source_cidrs"]:
        network = ipaddress.ip_network(source)
        if network.prefixlen != network.max_prefixlen:
            raise ValueError("A node revocation source must be a single address")
    return event


def merge_ledger(ledger, events):
    old = {event["event_id"]: event for event in ledger["events"]}
    merged = dict(old)
    added = []
    for event in events:
        _event(event, ledger["node_id"])
        event_id = event["event_id"]
        if event_id in merged:
            if merged[event_id] != event:
                raise ValueError("A revocation event ID has conflicting content")
            continue
        merged[event_id] = event
        added.append(event)
    return {
        "node_id": ledger["node_id"],
        "security_epoch": max(
            [ledger["security_epoch"], *(event["security_epoch"] for event in merged.values())]
        ),
        "events": sorted(
            merged.values(), key=lambda event: (event["security_epoch"], event["event_id"])
        ),
    }, added


class Node:
    def __init__(self):
        self.root = kernel.ROOT
        self.current_file = self.root / "current"
        self.pending_file = self.root / "transaction/pending.json"
        self.snapshot_file = self.root / "transaction/snapshot.json"
        self.receipt_file = self.root / "transaction/receipt.json"
        self.history_file = self.root / "transaction/history.json"
        self.ledger_file = self.root / "security/revocations.json"

    def current(self):
        if not self.current_file.exists():
            return None
        generation = self.current_file.read_text().strip()
        if not deployment.DIGEST.fullmatch(generation):
            raise ValueError("Invalid active generation")
        return generation

    def select(self, generation):
        if generation:
            atomic_write(self.current_file, (generation + "\n").encode())
        else:
            _delete(self.current_file)

    def load(self, generation):
        if generation is None:
            return EMPTY
        if not deployment.DIGEST.fullmatch(generation):
            raise ValueError("Invalid generation")
        payload = deployment.read_release(self.root / "releases" / generation)
        if payload[0]["generation"] != generation:
            raise ValueError("Release generation mismatch")
        return payload

    def known_node(self):
        for file in (self.ledger_file, self.pending_file, self.receipt_file):
            if data := _read(file):
                return data["node_id"]
        generation = self.current()
        return self.load(generation)[0]["node_id"] if generation else None

    def ledger(self, node_id):
        ledger = _read(self.ledger_file, {"node_id": node_id, "security_epoch": 0, "events": []})
        if node_id and ledger["node_id"] != node_id:
            raise ValueError("Node ID does not match the deployed ledger")
        return ledger

    def result(
        self, node_id, status, message, *, transaction=None, checks=(), units=(), generation=None
    ):
        return {
            "status": status,
            "node_id": node_id,
            "transaction_id": transaction,
            "generation": generation if generation is not None else self.current(),
            "security_epoch": self.ledger(node_id)["security_epoch"],
            "checks": list(checks),
            "affected_services": sorted(units),
            "message": message,
        }

    def inspect(self, request):
        generation = self.current()
        payload = self.load(generation)
        ledger = self.ledger(request.get("node_id") or self.known_node())
        epoch = ledger["security_epoch"]
        if type(epoch) is not int or epoch < 0:
            raise ValueError("Invalid stored security epoch")
        pending = _read(self.pending_file)
        response = {
            "facts": health.facts(payload[0] if generation else None, epoch),
            "ledger": ledger,
            "receipt": _read(self.receipt_file),
            "pending": pending,
            "binary_versions": payload[0]["binary_versions"],
        }
        if request.get("tailscale_login"):
            with locked():
                if request.get("node_id") != self.known_node():
                    raise ValueError("A managed node ID is required to retrieve a login link")
                files = self.load(self.current())[2]
                if "tailscale/settings.json" not in files or not kernel.active(
                    "tailscaled.service"
                ):
                    raise ValueError("Tailscale has no active managed release")
                state = health.tailscale_state()
                url = health.tailscale_login_url(state)
                if not url and state.get("BackendState") in {
                    "NeedsLogin",
                    "NoState",
                    "Starting",
                    "Stopped",
                }:
                    deployment.configure_tailscale(files)
                    url = health.tailscale_login_url(health.tailscale_state())
                response["tailscale_login"] = url
        return response

    def _confirmed(self, generation):
        history = _read(self.history_file, [])
        history = ([generation] if generation else []) + [
            item for item in history if item != generation
        ]
        _write(self.history_file, history[:3])
        keep = set(history[:3])
        if generation and len(keep) < 3:
            keep.add(generation)
        for directory in (self.root / "releases", kernel.SUBSCRIPTIONS / "releases"):
            if directory.is_dir():
                for entry in directory.iterdir():
                    if (
                        deployment.DIGEST.fullmatch(entry.name)
                        and entry.name not in keep
                        and entry.is_dir()
                        and not entry.is_symlink()
                    ):
                        shutil.rmtree(entry)

    def _verify_own_resources(self, payload, before):
        new, old = payload[0]["network_objects"], before[0].get("network_objects")
        facts = health.facts(before[0] if old else None)
        old = old or {"nft_tables": [], "route_tables": [], "rule_priorities": [], "interfaces": []}
        tables = set(facts["nft_tables"]) - set(old["nft_tables"])
        priorities = set(
            facts["occupied_rule_priorities_v4"] + facts["occupied_rule_priorities_v6"]
        ) - set(old["rule_priorities"])
        routes = set(facts["occupied_route_tables"]) - set(old["route_tables"])
        interfaces = set(new["interfaces"]) - set(old["interfaces"])
        if (
            tables.intersection(new["nft_tables"])
            or routes.intersection(new["route_tables"])
            or priorities.intersection(new["rule_priorities"])
        ):
            raise ValueError("An owned firewall or routing resource is already in use")
        if any(
            not kernel.run(["ip", "link", "show", "dev", name], check=False).returncode
            for name in interfaces
        ):
            raise ValueError("An owned WireGuard interface name is already in use")
        namespaces = set(json.loads(payload[2]["network/routes.json"]).get("namespaces", []))
        previous = set(
            json.loads(before[2].get("network/routes.json", b"{}")).get("namespaces", [])
        )
        for namespace in namespaces - previous:
            host = kernel.NAMESPACES[namespace][0]
            if (
                Path("/run/netns", namespace).exists()
                or not kernel.run(["ip", "link", "show", "dev", host], check=False).returncode
            ):
                raise ValueError("An owned network namespace or veth name is already in use")

    def _snapshot(self, payload, before, controller_ip, *, save_admin_keys=False):
        ssh = base64.b64encode(kernel.SSHD.read_bytes()).decode() if kernel.SSHD.exists() else None
        tables = set()
        for files in (payload[2], before[2]):
            tables.update(kernel.nft_documents(files))
        snapshot = {
            "ssh": ssh,
            "controller_ip": controller_ip,
            "tables": sorted(tables),
        }
        if save_admin_keys:
            if kernel.ADMIN_KEYS.is_symlink():
                raise ValueError("Administrator key file is a symbolic link")
            snapshot["admin_keys"] = (
                base64.b64encode(kernel.ADMIN_KEYS.read_bytes()).decode()
                if kernel.ADMIN_KEYS.exists()
                else None
            )
        return snapshot

    def activate(self, request):
        node_id, transaction = request["node_id"], _uuid(request["transaction_id"])
        directory = self.root / "staging" / transaction
        try:
            if pending := _read(self.pending_file):
                return self.result(
                    node_id,
                    "busy",
                    "A deployment is awaiting confirmation",
                    transaction=pending["transaction_id"],
                )
            payload = deployment.read_release(directory)
            manifest = payload[0]
            if manifest["node_id"] != node_id:
                raise ValueError("Staged release belongs to another node")
            controller_ip = request.get("controller_ip") or "127.0.0.1"
            kernel.validate_ssh(controller_ip)
            deployment.validate_components(directory, payload)
            with locked():
                return self._activate(request, payload, controller_ip)
        finally:
            if directory.is_dir() and not directory.is_symlink():
                shutil.rmtree(directory)

    def _activate(self, request, payload, controller_ip):
        node_id, transaction = request["node_id"], request["transaction_id"]
        if pending := _read(self.pending_file):
            return self.result(
                node_id,
                "busy",
                "A deployment is awaiting confirmation",
                transaction=pending["transaction_id"],
            )
        if self.known_node() not in {None, node_id}:
            raise ValueError("Node ID differs from the installed node")
        manifest, index, files = payload
        generation = manifest["generation"]
        ledger = self.ledger(node_id)
        if (
            manifest["security_epoch"] != ledger["security_epoch"]
            or sanitize_payload(manifest, index, files, ledger)[0]["generation"] != generation
        ):
            return self.result(
                node_id,
                "persisted_pending",
                "Synchronize revocations and rebuild the staged release",
                transaction=transaction,
                checks=(
                    health.check(
                        "stale_security", "pending", "Staged release predates recorded revocations"
                    ),
                ),
            )
        before_generation = self.current()
        before = self.load(before_generation)
        keys = (
            kernel.administrator_keys(request["admin_public_keys"])
            if "admin_public_keys" in request
            else None
        )
        key_change = keys is not None and (
            not kernel.ADMIN_KEYS.is_file() or kernel.ADMIN_KEYS.read_bytes() != keys
        )
        ssh_change = bool(request.get("bootstrap")) and (
            not kernel.SSHD.is_file() or kernel.SSHD.read_bytes() != kernel.SSH_POLICY
        )
        if generation == before_generation and not key_change and not ssh_change:
            checks = health.release_checks(before)
            if not any(check["status"] == "fail" for check in checks):
                waiting = any(check["status"] == "pending" for check in checks)
                return self.result(
                    node_id,
                    "pending_external" if waiting else "applied",
                    "Release already active",
                    generation=generation,
                    checks=checks,
                )
        subscription_only = (
            before_generation is not None
            and not key_change
            and not ssh_change
            and deployment.subscription_only(payload, before)
        )
        self._verify_own_resources(payload, before)
        deployment.store_release(self.root, payload)
        now = _utcnow()
        pending = {
            "transaction_id": transaction,
            "node_id": node_id,
            "before_generation": before_generation,
            "after_generation": generation,
            "started_at": now.isoformat(),
            "deadline": (now + ROLLBACK_DELAY).isoformat(),
            "security_epoch": ledger["security_epoch"],
            "state": "armed",
        }
        snapshot = self._snapshot(payload, before, controller_ip, save_admin_keys=key_change)
        _write(self.snapshot_file, {**snapshot, "subscription_only": subscription_only})
        _write(self.pending_file, pending)
        try:
            kernel.run(["systemctl", "restart", TIMER])
            if not kernel.active(TIMER):
                raise RuntimeError("The local recovery timer did not arm")
        except DOMAIN_ERRORS:
            _delete(self.pending_file)
            _delete(self.snapshot_file)
            raise
        try:
            if not subscription_only:
                kernel.enforce_security(ledger)
            if key_change:
                kernel.configure_admin_keys(keys)
            if ssh_change:
                kernel.configure_ssh(kernel.SSH_POLICY, controller_ip)
            units = deployment.apply_release(payload, before, subscription_only=subscription_only)
            self.select(generation)
            if _utcnow() >= _time(pending["deadline"]):
                return self._rollback(pending, "Confirmation deadline exceeded during activation")
            _write(self.pending_file, {**pending, "state": "activated"})
            return self.result(
                node_id,
                "persisted_pending",
                "Release activated and awaiting confirmation",
                transaction=transaction,
                units=units,
            )
        except DOMAIN_ERRORS as error:
            reason = str(error) if type(error) is RuntimeError else "invalid managed state"
            return self._rollback(pending, f"Activation failed ({reason}); recovery attempted")

    def confirm(self, request):
        with locked():
            pending = self._pending(request)
            node_id = request["node_id"]
            if _utcnow() >= _time(pending["deadline"]):
                return self._rollback(pending, "Confirmation deadline expired")
            if pending["state"] != "activated":
                return self._rollback(pending, "Release activation did not finish")
            generation = self.current()
            ledger = self.ledger(node_id)
            payload = self.load(generation)
            if (
                generation != pending["after_generation"]
                or not generation
                or sanitize_payload(*payload, ledger)[0]["generation"] != generation
            ):
                return self._rollback(pending, "Active release was superseded by a revocation")
            checks = health.release_checks(payload)
            if any(check["status"] == "fail" for check in checks):
                return self._rollback(pending, "Local health checks failed")
            pending_external = any(check["status"] == "pending" for check in checks)
            result = self.result(
                node_id,
                "pending_external" if pending_external else "applied",
                "Release confirmed; complete external approval"
                if pending_external
                else "Release confirmed",
                transaction=pending["transaction_id"],
                checks=checks,
                units=kernel.services(payload[0], payload[2]),
            )
            _write(self.receipt_file, result)
            _delete(self.pending_file)
            _delete(self.snapshot_file)
            kernel.run(["systemctl", "stop", TIMER])
            self._confirmed(generation)
            return result

    def _pending(self, request):
        pending = _read(self.pending_file)
        if (
            not pending
            or pending["node_id"] != request["node_id"]
            or pending["transaction_id"] != request["transaction_id"]
        ):
            raise ValueError("The pending transaction does not match this request")
        return pending

    def rollback(self, request):
        with locked():
            if request.get("transaction_id"):
                return self._rollback(self._pending(request), "Deployment rolled back")
            if pending := _read(self.pending_file):
                if pending["node_id"] != request["node_id"]:
                    raise ValueError("The pending transaction belongs to another node")
                return self._rollback(pending, "Deployment rolled back")
            generation = self.current()
            previous = next(
                (item for item in _read(self.history_file, []) if item != generation), None
            )
            if previous is None:
                raise ValueError("No previous confirmed release is available")
            return self._activate_rollback(request["node_id"], previous)

    def _activate_rollback(self, node_id, previous):
        target = sanitize_payload(*self.load(previous), self.ledger(node_id))
        directory = deployment.store_release(self.root, target)
        deployment.validate_components(directory, target)
        return self._activate(
            {"node_id": node_id, "transaction_id": str(uuid4())}, target, "127.0.0.1"
        )

    def _rollback(self, pending, message, *, boot=False):
        node_id = pending["node_id"]
        ledger = self.ledger(node_id)
        snapshot = _read(self.snapshot_file, {})
        active = EMPTY
        target = EMPTY
        generation = None
        try:
            # Current may still point at the old release after an interrupted switch.
            active = self.load(pending["after_generation"])
            before_generation = pending["before_generation"]
            if before_generation:
                target = sanitize_payload(*self.load(before_generation), ledger)
                directory = deployment.store_release(self.root, target)
                deployment.validate_components(directory, target)
                generation = target[0]["generation"]
            subscription_only = (
                not boot
                and snapshot.get("subscription_only", False)
                and deployment.subscription_only(target, active)
            )
            if not subscription_only:
                kernel.enforce_security(ledger)
                self._restore_management(snapshot)
            units = deployment.apply_release(
                target, active, boot=boot, subscription_only=subscription_only
            )
            self.select(generation)
            result = self.result(
                node_id, "rolled_back", message, transaction=pending["transaction_id"], units=units
            )
        except DOMAIN_ERRORS:
            result = self._closed(
                node_id,
                ledger,
                "Recovery failed; protected services stopped",
                pending["transaction_id"],
                snapshot,
                active,
                boot=boot,
            )
        _write(self.receipt_file, result)
        _delete(self.pending_file)
        _delete(self.snapshot_file)
        kernel.run(["systemctl", "stop", TIMER], check=False)
        if result["status"] == "rolled_back":
            self._confirmed(generation)
        return result

    def _restore_management(self, snapshot):
        if "ssh" not in snapshot:
            return
        policy = base64.b64decode(snapshot["ssh"]) if snapshot["ssh"] is not None else None
        if "admin_keys" in snapshot:
            keys = snapshot["admin_keys"]
            kernel.configure_admin_keys(base64.b64decode(keys) if keys is not None else None)
        kernel.configure_ssh(policy, snapshot["controller_ip"])

    def _closed(
        self, node_id, ledger, message, transaction=None, snapshot=None, active=EMPTY, *, boot=False
    ):
        # If a release cannot be authenticated, leave no public or native path from it.
        if boot:
            kernel.deactivate_units(set(kernel.PROTECTED) | {"vps-sub.service"}, boot=True)
        else:
            kernel.stop_protected()
            kernel.deactivate_units({"vps-sub.service"})
        with contextlib.suppress(*DOMAIN_ERRORS):
            kernel.enforce_security(ledger, block_native=True)
        if snapshot is not None:
            with contextlib.suppress(*DOMAIN_ERRORS):
                self._restore_management(snapshot)
            with contextlib.suppress(*DOMAIN_ERRORS):
                kernel.apply_network({}, active[2], boot=boot)
            with contextlib.suppress(*DOMAIN_ERRORS):
                kernel.replace_tables(
                    {}, {tuple(table) for table in snapshot.get("tables", [])} & kernel.TABLES
                )
            self.select(None)
        return self.result(node_id, "failed_closed", message, transaction=transaction)

    def revoke(self, request):
        node_id = request["node_id"]
        with locked():
            if self.known_node() not in {None, node_id}:
                raise ValueError("Node ID differs from the installed node")
            ledger, added = merge_ledger(self.ledger(node_id), request["events"])
            _write(self.ledger_file, ledger)
            generation = self.current()
            pending = _read(self.pending_file)
            try:
                if not generation:
                    kernel.enforce_security(ledger)
                    return self.result(
                        node_id, "applied", "Revocations recorded before first deployment"
                    )
                active = self.load(generation)
                target = sanitize_payload(*active, ledger)
                if target[0]["generation"] == generation:
                    return self.result(node_id, "applied", "Requested revocations already active")
                sources = set()
                affected = {
                    event["device_id"] for event in ledger["events"] if event["kind"] == "device"
                }
                for device_id in affected.intersection(active[1]["entries"]):
                    sources.update(active[1]["entries"][device_id]["source_cidrs"])
                kernel.enforce_security(ledger, sources=sources)
                device_change = bool(
                    affected.intersection(active[1]["entries"])
                    or any(e["kind"] == "device" for e in added)
                )
                if device_change:
                    kernel.stop_protected()
                    kernel.clear_conntrack(
                        sources | {source for event in added for source in event["source_cidrs"]}
                    )
                directory = deployment.store_release(self.root, target)
                deployment.validate_components(directory, target)
                units = deployment.apply_release(
                    target, active, subscription_only=not device_change
                )
                generation = target[0]["generation"]
                self.select(generation)
                if pending:
                    _write(
                        self.pending_file,
                        {
                            **pending,
                            "after_generation": generation,
                            "security_epoch": ledger["security_epoch"],
                        },
                    )
                else:
                    self._confirmed(generation)
                result = self.result(
                    node_id,
                    "applied",
                    "Revocations enforced",
                    units=units if device_change else units & {"vps-sub.service"},
                )
            except DOMAIN_ERRORS:
                result = self._closed(
                    node_id, ledger, "Revocation persisted; protected services stopped"
                )
            _write(self.receipt_file, result)
            return result

    def recover(self, *, boot=False):
        with locked():
            if pending := _read(self.pending_file):
                return self._rollback(
                    pending,
                    "Unconfirmed release recovered on boot"
                    if boot
                    else "Confirmation deadline expired",
                    boot=boot,
                )
            generation = self.current()
            if not boot or not generation:
                if boot and (node_id := self.known_node()):
                    receipt = _read(self.receipt_file, {})
                    kernel.enforce_security(
                        self.ledger(node_id),
                        block_native=receipt.get("status") == "failed_closed",
                    )
                return {}
            node_id = self.known_node()
            ledger = self.ledger(node_id)
            try:
                old = self.load(generation)
                target = sanitize_payload(*old, ledger)
                directory = deployment.store_release(self.root, target)
                kernel.enforce_security(ledger)
                deployment.validate_components(directory, target)
                units = deployment.apply_release(target, old, boot=True)
                self.select(target[0]["generation"])
                if generation != target[0]["generation"]:
                    self._confirmed(target[0]["generation"])
                return self.result(node_id, "applied", "Release restored on boot", units=units)
            except DOMAIN_ERRORS:
                result = self._closed(
                    node_id,
                    ledger,
                    "Startup recovery failed; protected services stopped",
                    boot=True,
                )
                _write(self.receipt_file, result)
                return result

    def status(self, request):
        node_id = request["node_id"]
        generation = self.current()
        if not generation:
            receipt = _read(self.receipt_file)
            if receipt and receipt["status"] == "failed_closed":
                return receipt
            return self.result(node_id, "persisted_pending", "No active release")
        payload = self.load(generation)
        checks = health.release_checks(payload)
        status = (
            "failed_closed" if any(check["status"] == "fail" for check in checks) else "applied"
        )
        if status == "applied" and any(check["status"] == "pending" for check in checks):
            status = "pending_external"
        return self.result(
            node_id,
            status,
            "Local release health",
            checks=checks,
            units=kernel.services(payload[0], payload[2]),
        )

    def maintenance(self, request):
        node_id = request["node_id"]
        with locked():
            if pending := _read(self.pending_file):
                return self.result(
                    node_id,
                    "busy",
                    "Confirm or roll back the pending deployment before rebooting",
                    transaction=pending["transaction_id"],
                )
            if request.get("reboot", False):
                kernel.run(["systemctl", "reboot", "--no-block"])
            return self.result(
                node_id,
                "applied",
                "Reboot scheduled" if request.get("reboot") else "Maintenance ready",
            )

    def retire(self, request):
        from . import quota

        node_id = request["node_id"]
        with locked():
            if _read(self.pending_file):
                return self.result(
                    node_id, "busy", "Confirm or roll back the pending deployment before retiring"
                )
            payload = self.load(self.current())
            ledger = self.ledger(node_id)
            kernel.enforce_security(ledger, block_native=True)
            if kernel.active("tailscaled.service"):
                kernel.run(
                    [
                        str(kernel.binary("tailscale", "current")),
                        "--socket=/run/tailscale/tailscaled.sock",
                        "logout",
                    ]
                )
            kernel.deactivate_units(kernel.services(payload[0], payload[2]))
            quota.reconcile({}, payload[2])
            self.select(None)
            return self.result(
                node_id, "applied", "Node services retired; administrator access retained"
            )


def main():
    from . import certificates, diagnostics, quota

    actions = {
        "inspect": (set(), {"node_id", "tailscale_login"}),
        "ledger": ({"node_id"}, set()),
        "activate": (
            {"node_id", "transaction_id"},
            {"bootstrap", "controller_ip", "admin_public_keys"},
        ),
        "confirm": ({"node_id", "transaction_id"}, set()),
        "rollback": ({"node_id"}, {"transaction_id"}),
        "revoke": ({"node_id", "events"}, set()),
        "status": ({"node_id"}, set()),
        "check": ({"node_id"}, set()),
        "maintenance": ({"node_id"}, {"reboot"}),
        "retire": ({"node_id"}, set()),
        "certificates": ({"node_id", "certificates"}, {"email", "token", "zone_id"}),
        "diagnose": ({"node_id", "duration_seconds"}, set()),
        "diagnostic-export": ({"node_id"}, set()),
        "recover": (set(), set()),
        "boot": (set(), set()),
        "renew": (set(), set()),
        "diagnostic-expire": (set(), set()),
        "quota-sample": (set(), set()),
        "quota-status": ({"node_id", "egress"}, set()),
        "quota-calibrate": (
            {"node_id", "egress", "used_bytes", "cycle_start", "cycle_end"},
            {"order_expiry"},
        ),
    }
    try:
        if len(sys.argv) != 2 or sys.argv[1] not in actions or os.geteuid() != 0:
            raise ValueError("A fixed root node action is required")
        action = sys.argv[1]
        request = (
            {}
            if action
            in {
                "boot",
                "recover",
                "renew",
                "diagnostic-expire",
                "quota-sample",
            }
            else json.loads(sys.stdin.buffer.read(8 * 1024 * 1024) or b"{}")
        )
        required, optional = actions[action]
        if type(request) is not dict or not required <= request.keys() <= required | optional:
            raise ValueError("Invalid request fields")
        if "node_id" in request and not deployment.NODE.fullmatch(request["node_id"]):
            raise ValueError("Invalid node ID")
        if any(
            type(request[field]) is not bool
            for field in ("bootstrap", "reboot", "tailscale_login")
            if field in request
        ):
            raise ValueError("Expected a boolean request field")
        node = Node()
        if action == "ledger":
            response = node.ledger(request["node_id"])
        elif action in {"boot", "recover"}:
            response = node.recover(boot=action == "boot")
        elif action == "certificates":
            response = certificates.provision(node, request)
        elif action == "renew":
            response = certificates.renew(node)
        elif action in {"diagnose", "diagnostic-export", "diagnostic-expire"}:
            response = diagnostics.dispatch(node, action, request)
        elif action.startswith("quota-"):
            response = quota.handle(node, action, request)
        elif action in {"status", "check"}:
            response = node.status(request)
        else:
            response = getattr(node, action)(request)
        print(canonical_json(response).decode(), end="")
        return 0
    except DOMAIN_ERRORS as error:
        print(
            canonical_json(
                {
                    "error": str(error)
                    if type(error) in {ValueError, RuntimeError}
                    and not isinstance(error, json.JSONDecodeError)
                    else "Invalid node state or request"
                }
            ).decode(),
            end="",
        )
        return 2
