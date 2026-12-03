"""Edge node configuration and the device registry kept in the Vault."""

import secrets
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints, model_validator

from .appearance import APPEARANCES, Appearance, ordered
from .routing import OVERRIDABLE_GROUPS

Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{0,31}$")]
DNSName = Annotated[str, StringConstraints(pattern=r"^(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,}$")]
Port = Annotated[int, Field(ge=1, le=65535)]
HighPort = Annotated[int, Field(ge=49152, le=65534)]
Entry = Literal["hy2", "raw", "xhttp"]
Platform = Literal["windows", "ios", "android"]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class EntryPorts(Model):
    hy2: tuple[HighPort, ...] = Field(min_length=1, max_length=8)
    raw: tuple[HighPort, ...] = Field(min_length=1, max_length=2)
    xhttp: tuple[HighPort, ...] = Field(min_length=1, max_length=2)
    subscription: HighPort
    xhttp_internal: HighPort

    @property
    def public(self) -> set[int]:
        return {*self.hy2, *self.raw, *self.xhttp, self.subscription}


class Reality(Model):
    target: str
    sni: DNSName
    public_key: str
    short_id: str


class PacketVPN(Model):
    port: HighPort
    subnet: IPv4Network
    dns: IPv4Address
    mtu: Annotated[int, Field(ge=1280, le=1500)] = 1400
    dco: bool = False


class IspExit(Model):
    server: IPv4Address
    port: Port
    username: SecretStr
    password: SecretStr


class DomainOverrides(Model):
    exact: tuple[DNSName, ...] = ()
    suffix: tuple[DNSName, ...] = ()


class Fleet(Model):
    name: Identifier
    address: IPv4Address
    ports: EntryPorts
    domain: DNSName
    ssh_port: Port
    reality: Reality
    ipv6: Literal["unavailable"] = "unavailable"
    dns: tuple[str, ...] = ("https://1.1.1.1/dns-query", "https://9.9.9.9/dns-query")
    health_url: str = "https://www.gstatic.com/generate_204"
    hy2_variant: Literal["mihomo", "official"] = "mihomo"
    hy2_local_auth: HighPort | None = None
    openvpn: PacketVPN | None = None
    isp_exit: IspExit | None = None
    campus_domains: tuple[DNSName, ...] = ()
    campus_use_system_dns: bool = False
    domain_overrides: dict[str, DomainOverrides] = Field(default_factory=dict)

    @property
    def service_ports(self) -> set[int]:
        ports = self.ports.public | {self.ports.xhttp_internal, self.ssh_port}
        if self.hy2_local_auth is not None:
            ports.add(self.hy2_local_auth)
        if self.openvpn is not None:
            ports.add(self.openvpn.port)
        return ports

    @model_validator(mode="after")
    def coherent(self):
        listed = [
            *self.ports.public,
            self.ports.xhttp_internal,
            self.ssh_port,
            *([self.hy2_local_auth] if self.hy2_local_auth else []),
            *([self.openvpn.port] if self.openvpn else []),
        ]
        if len(listed) != len(set(listed)):
            raise ValueError("node ports overlap")
        if self.hy2_variant == "official" and self.hy2_local_auth is None:
            raise ValueError("official HY2 requires hy2_local_auth")
        if self.domain_overrides.keys() - OVERRIDABLE_GROUPS:
            raise ValueError("unknown domain override policy")
        return self

    def client_overrides(self) -> tuple[str, ...]:
        return (
            *(
                f"DOMAIN,{host},{group}"
                for group, entry in self.domain_overrides.items()
                for host in entry.exact
            ),
            *(
                f"DOMAIN-SUFFIX,{host},{group}"
                for group, entry in self.domain_overrides.items()
                for host in entry.suffix
            ),
        )


class VPNCredentials(Model):
    certificate: str
    key: SecretStr
    control_key: SecretStr


class VPNAuthority(Model):
    certificate: str
    key: SecretStr
    server: VPNCredentials


class VPNDeviceCredentials(VPNCredentials):
    host: Annotated[int, Field(ge=2, le=254)]


class Egress(Model):
    """Entry credentials and the local SOCKS hop for one TCP appearance."""

    hy2_password: SecretStr
    raw_uuid: UUID
    xhttp_uuid: UUID
    socks_port: HighPort
    socks_password: SecretStr


class Device(Model):
    id: Identifier
    platform: Platform
    entries: frozenset[Entry] = frozenset(("hy2", "raw", "xhttp"))
    subscription: SecretStr
    mark: Annotated[int, Field(ge=2048, le=0xFFFF)]
    egress: dict[str, Egress]
    revoked: bool = False
    openvpn: VPNDeviceCredentials | None = None

    @property
    def tag(self) -> str:
        return f"vps-ops-device-{self.id}"

    def appearances(self) -> list[tuple[Appearance, Egress]]:
        """Appearances in client order, the device's own stack first."""
        return [(item, self.egress[item.name]) for item in ordered(self.platform)]

    def user(self, appearance: Appearance) -> str:
        return f"{self.id}.{appearance.name}"

    def egress_tag(self, appearance: Appearance) -> str:
        return f"{self.tag}-{appearance.name}"

    def egress_mark(self, appearance: Appearance) -> int:
        return appearance.mark | self.mark


class Registry(Model):
    reality_private_key: SecretStr
    devices: tuple[Device, ...] = ()
    openvpn: VPNAuthority | None = None

    @property
    def active(self) -> tuple[Device, ...]:
        return tuple(dev for dev in self.devices if not dev.revoked)


class Material(Model):
    certificate: Path
    private_key: Path


def allocate_ports(used: set[int], count: int) -> list[int]:
    # Linux hands out ephemeral ports from 32768-60999, so local listeners sit above it.
    choices = [port for port in range(61000, 65535) if port not in used]
    return secrets.SystemRandom().sample(choices, count)


def new_device(device_id: str, platform: str, used_ports: set[int], mark: int) -> Device:
    ports = allocate_ports(used_ports, len(APPEARANCES))
    egress = {
        name: {
            "hy2_password": secrets.token_urlsafe(32),
            "raw_uuid": uuid4(),
            "xhttp_uuid": uuid4(),
            "socks_port": port,
            "socks_password": secrets.token_urlsafe(32),
        }
        for name, port in zip(APPEARANCES, ports, strict=True)
    }
    return Device.model_validate(
        {
            "id": device_id,
            "platform": platform,
            "subscription": secrets.token_urlsafe(32),
            "mark": mark,
            "egress": egress,
        }
    )
