"""Maintained host settings. Each change has a fixed scope."""

import ipaddress
import json
from pathlib import Path

from ..files import atomic_write
from . import kernel

FAIL2BAN = Path("/etc/fail2ban/jail.d/90-vps-ops.local")


def _file(path, text):
    if text is None:
        existed = path.is_file()
        path.unlink(missing_ok=True)
        return existed
    content = text.encode()
    if path.is_file() and path.read_bytes() == content:
        return False
    atomic_write(path, content, 0o644)
    return True


def _settings(files, name):
    return json.loads(files[name]) if name in files else None


def validate_settings(files):
    if access := _settings(files, "access/fail2ban.json"):
        if type(access["port"]) is not int or not 1 <= access["port"] < 65536:
            raise ValueError("Invalid Fail2ban SSH port")
        for cidr in access["ignore_cidrs"]:
            ipaddress.ip_network(cidr, strict=False)


def reconcile(files, previous, *, boot=False):
    fail2ban = _settings(files, "access/fail2ban.json")
    if fail2ban != _settings(previous, "access/fail2ban.json") or boot and fail2ban:
        _fail2ban(fail2ban, boot=boot)


def _fail2ban(access, *, boot):
    if not access:
        if FAIL2BAN.is_file():
            _file(FAIL2BAN, None)
            kernel.run(["systemctl", "disable", "--now", "fail2ban.service"], check=False)
        return
    jail = (
        "[sshd]\nenabled = true\nbackend = systemd\nbanaction = nftables-multiport\n"
        f"port = {access['port']}\n"
        "ignoreip = 127.0.0.1/8 ::1 " + " ".join(access["ignore_cidrs"]) + "\n"
    )
    if _file(FAIL2BAN, jail) or not boot:
        kernel.run(["systemctl", "enable", "fail2ban.service"])
        kernel.run(["systemctl", "restart", "fail2ban.service"])
