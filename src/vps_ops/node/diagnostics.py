"""Run explicitly requested, time-limited core logging under /run."""

import json
from datetime import timedelta
from pathlib import Path

from ..files import atomic_write, canonical_json
from . import kernel
from .transaction import DOMAIN_ERRORS, _read, _time, _utcnow, _write, locked

DIRECTORY = Path("/run/vps-ops-diagnostic")
STATE = DIRECTORY / "state.json"
LOG = DIRECTORY / "activity.log"
CORE_FILES = {
    "vps-public.service": "singbox/public.json",
    "vps-transit.service": "singbox/transit.json",
}


def _override(unit):
    return Path("/run/systemd/system", f"{unit}.d", "90-vps-diagnostics.conf")


def _restore(node, state):
    units = [unit for unit in state["units"] if unit in CORE_FILES]
    try:
        for unit in units:
            _override(unit).unlink(missing_ok=True)
        _, _, files = node.load(node.current())
        for unit in units:
            filename = CORE_FILES[unit]
            if filename in files:
                target = kernel.ETC / filename
                atomic_write(target, files[filename], 0o640)
                kernel.set_owner(
                    target, "vps-" + ("proxy" if unit == "vps-public.service" else "transit")
                )
        kernel.run(["systemctl", "daemon-reload"])
        for unit in units:
            if kernel.active(unit):
                kernel.run(["systemctl", "restart", unit])
    except DOMAIN_ERRORS:
        if units:
            kernel.run(["systemctl", "stop", *units], check=False)
        raise
    finally:
        STATE.unlink(missing_ok=True)
        LOG.unlink(missing_ok=True)


def dispatch(node, action, request):
    with locked():
        state = _read(STATE)
        if action == "diagnostic-expire":
            if state:
                _restore(node, state)
            return {}
        node_id = request["node_id"]
        if action == "diagnostic-export":
            if not state or state["node_id"] != node_id or _utcnow() >= _time(state["deadline"]):
                raise ValueError("No active diagnostic capture")
            with LOG.open("rb") as stream:
                stream.seek(max(LOG.stat().st_size - 4 * 1024 * 1024, 0))
                log = stream.read().decode(errors="replace")
            return {"started_at": state["started_at"], "deadline": state["deadline"], "log": log}
        if state or _read(node.pending_file):
            return node.result(node_id, "busy", "Another diagnostic or deployment is in progress")
        duration = request["duration_seconds"]
        if type(duration) is not int or not 1 <= duration <= 3600:
            raise ValueError("Diagnostic duration must be at most 3600 seconds")
        _, _, files = node.load(node.current())
        units = [
            unit
            for unit, filename in CORE_FILES.items()
            if filename in files and kernel.active(unit)
        ]
        if not units:
            raise ValueError("No active proxy core to diagnose")
        DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic_write(LOG, b"")
        now = _utcnow()
        state = {
            "node_id": node_id,
            "started_at": now.isoformat(),
            "deadline": (now + timedelta(seconds=duration)).isoformat(),
            "units": units,
        }
        _write(STATE, state)
        try:
            kernel.run(
                [
                    "systemd-run",
                    "--unit=vps-diagnostic-expire",
                    f"--on-active={duration}s",
                    "--timer-property=AccuracySec=1s",
                    "--collect",
                    "/usr/bin/python3",
                    "/usr/local/libexec/vps-ops/node.pyz",
                    "diagnostic-expire",
                ]
            )
            for unit in units:
                filename = CORE_FILES[unit]
                config = json.loads(files[filename])
                config["log"] = {"disabled": False, "level": "info", "timestamp": True}
                target = kernel.ETC / filename
                atomic_write(target, canonical_json(config), 0o640)
                kernel.set_owner(
                    target, "vps-" + ("proxy" if unit == "vps-public.service" else "transit")
                )
                atomic_write(
                    _override(unit),
                    f"[Service]\nStandardOutput=append:{LOG}\nStandardError=append:{LOG}\n".encode(),
                    0o644,
                )
            kernel.run(["systemctl", "daemon-reload"])
            for unit in units:
                kernel.run(["systemctl", "restart", unit])
        except DOMAIN_ERRORS:
            _restore(node, state)
            raise
        return node.result(
            node_id,
            "applied",
            "Temporary capture started; it can contain destination metadata",
            units=units,
        )
