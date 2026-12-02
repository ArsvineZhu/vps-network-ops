"""The local controller workspace holds one encrypted identity registry."""

import base64
import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import openvpn
from .files import atomic_write, workspace_lock
from .fleet import (
    Device,
    Fleet,
    Material,
    Registry,
    VPNAuthority,
    VPNCredentials,
    VPNDeviceCredentials,
    allocate_port,
    new_device,
)

DEFAULT_WORKSPACE = Path.home() / ".local/share/vps-network-ops"


def verify_tls(fleet: Fleet, material: Material) -> None:
    leaf = x509.load_pem_x509_certificate(material.certificate.read_bytes())
    private = serialization.load_pem_private_key(material.private_key.read_bytes(), None)
    encoding = serialization.Encoding.DER
    form = serialization.PublicFormat.SubjectPublicKeyInfo
    if leaf.public_key().public_bytes(encoding, form) != private.public_key().public_bytes(
        encoding, form
    ):
        raise ValueError("TLS private key does not match the leaf certificate")
    now = datetime.now(UTC)
    if not leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc:
        raise ValueError("TLS leaf certificate is outside its validity period")
    extension = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    names = {name.lower() for name in extension.value.get_values_for_type(x509.DNSName)}
    wildcard = "*." + fleet.domain.split(".", 1)[1]
    if fleet.domain not in names and wildcard not in names:
        raise ValueError("TLS certificate SAN does not cover the configured subscription hostname")


def vault(args: list[str], password_file: Path, data: bytes | None = None) -> bytes:
    password_file = password_file.expanduser().resolve()
    if password_file.stat().st_mode & 0o077:
        raise ValueError("Vault password file must have mode 0600")
    candidate = Path(sys.executable).with_name("ansible-vault")
    exe = str(candidate) if candidate.is_file() else "ansible-vault"
    job = subprocess.run(
        [exe, *args, "--vault-password-file", str(password_file)],
        input=data,
        capture_output=True,
        timeout=30,
        env=os.environ | {"LC_ALL": "C.UTF-8"},
    )
    if job.returncode:
        raise RuntimeError("Ansible Vault operation failed")
    return job.stdout


def registry_bytes(registry: Registry) -> bytes:
    data = {
        "reality_private_key": registry.reality_private_key.get_secret_value(),
        "devices": [
            cast("dict[str, object]", device.model_dump(mode="json"))
            | {
                "hy2_password": device.hy2_password.get_secret_value(),
                "socks_password": device.socks_password.get_secret_value(),
                "subscription": device.subscription.get_secret_value(),
                "openvpn": credential_data(device.openvpn) if device.openvpn else None,
            }
            for device in registry.devices
        ],
        "openvpn": authority_data(registry.openvpn) if registry.openvpn else None,
    }
    return (json.dumps(data, indent=2) + "\n").encode()


def credential_data(credential: VPNCredentials) -> dict[str, object]:
    result: dict[str, object] = {
        "certificate": credential.certificate,
        "key": credential.key.get_secret_value(),
        "control_key": credential.control_key.get_secret_value(),
    }
    if isinstance(credential, VPNDeviceCredentials):
        result["host"] = credential.host
    return result


def authority_data(authority: VPNAuthority) -> dict[str, object]:
    return {
        "certificate": authority.certificate,
        "key": authority.key.get_secret_value(),
        "server": credential_data(authority.server),
    }


def provision_openvpn(
    fleet: Fleet, registry: Registry, device: Device
) -> tuple[VPNAuthority, Device]:
    config = fleet.openvpn
    if config is None:
        raise ValueError("enable OpenVPN in fleet.yaml before enrolling a device")
    if device.openvpn is not None:
        raise ValueError("device already has an OpenVPN credential")
    host = max((d.openvpn.host for d in registry.devices if d.openvpn is not None), default=1) + 1
    if host >= config.subnet.num_addresses - 1:
        raise ValueError("OpenVPN device assignments exhaust the tunnel subnet")
    authority = registry.openvpn or openvpn.new_authority(fleet)
    issued = openvpn.device_certificate(authority, device)
    credential = VPNDeviceCredentials(
        certificate=issued.certificate, key=issued.key, control_key=issued.control_key, host=host
    )
    return authority, device.model_copy(update={"openvpn": credential})


class Workspace:
    def __init__(self, path: Path, password_file: Path) -> None:
        self.path = path.expanduser().resolve()
        self.secret_file = self.path / "secrets.vault.yaml"
        self.password_file = password_file

    @property
    def material(self) -> Material:
        return Material(certificate=self.path / "fullchain.pem", private_key=self.path / "tls.key")

    def load(self) -> tuple[Fleet, Registry]:
        fleet = Fleet.model_validate(yaml.safe_load((self.path / "fleet.yaml").read_bytes()))
        data = vault(["view", str(self.secret_file)], self.password_file)
        return fleet, Registry.model_validate_json(data)

    def save(self, registry: Registry) -> None:
        ciphertext = vault(
            ["encrypt", "--output", "-"], self.password_file, registry_bytes(registry)
        )
        if not ciphertext.startswith(b"$ANSIBLE_VAULT;"):
            raise RuntimeError("Vault returned no ciphertext")
        atomic_write(self.secret_file, ciphertext)

    def initialize(self, specification: bytes, private_key: str, material: Material) -> None:
        fleet = Fleet.model_validate(yaml.safe_load(specification))
        verify_tls(fleet, material)
        key = private_key.strip()
        registry = Registry.model_validate({"reality_private_key": key})
        public = X25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(key + "="))
        expected = base64.urlsafe_b64encode(public.public_key().public_bytes_raw()).decode()[:-1]
        if expected != fleet.reality.public_key:
            raise ValueError("REALITY private key does not match fleet.reality.public_key")
        certificate = material.certificate.read_bytes()
        tls_key = material.private_key.read_bytes()
        with workspace_lock(self.path):
            if any(
                (self.path / name).exists()
                for name in ("fleet.yaml", "secrets.vault.yaml", "fullchain.pem", "tls.key")
            ):
                raise ValueError("workspace already contains fleet data")
            if fleet.openvpn is not None:
                registry = registry.model_copy(update={"openvpn": openvpn.new_authority(fleet)})
            self.save(registry)
            atomic_write(self.path / "fleet.yaml", specification)
            atomic_write(self.material.certificate, certificate)
            atomic_write(self.material.private_key, tls_key)

    def add(self, device_id: str, platform: str, *, packet_vpn: bool = False) -> Device:
        with workspace_lock(self.path):
            fleet, registry = self.load()
            if any(device.id == device_id for device in registry.devices):
                raise ValueError("device ID is already enrolled")
            used = fleet.service_ports
            used.update(device.socks_port for device in registry.devices)
            mark = max((device.mark for device in registry.devices), default=2047) + 1
            device = new_device(device_id, platform, allocate_port(used, (32768, 60999)), mark)
            authority = registry.openvpn
            if packet_vpn:
                authority, device = provision_openvpn(fleet, registry, device)
            self.save(
                registry.model_copy(
                    update={"devices": (*registry.devices, device), "openvpn": authority}
                )
            )
            return device

    def enroll_openvpn(self, device_id: str) -> None:
        with workspace_lock(self.path):
            fleet, registry = self.load()
            device = next((item for item in registry.active if item.id == device_id), None)
            if device is None:
                raise ValueError("unknown or revoked device")
            authority, updated = provision_openvpn(fleet, registry, device)
            devices = tuple(updated if item.id == device_id else item for item in registry.devices)
            self.save(registry.model_copy(update={"devices": devices, "openvpn": authority}))

    def revoke(self, device_id: str) -> None:
        with workspace_lock(self.path):
            _, registry = self.load()
            if not any(device.id == device_id for device in registry.devices):
                raise ValueError("unknown device ID")
            devices = tuple(
                device.model_copy(update={"revoked": True}) if device.id == device_id else device
                for device in registry.devices
            )
            self.save(registry.model_copy(update={"devices": devices}))
