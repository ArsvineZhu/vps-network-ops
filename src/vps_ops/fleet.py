"""Authoritative address, port, policy, and identity model for the VPS fleet."""

import re
import secrets
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints, model_validator

from .routing import OVERRIDABLE_GROUPS

Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{0,31}$")]
DNSName = Annotated[str, StringConstraints(pattern=r"^(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,}$")]
Port = Annotated[int, Field(ge=1, le=65535)]
HighPort = Annotated[int, Field(ge=49152, le=65534)]
Entry = Literal["hy2", "raw", "xhttp"]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class EntryPorts(Model):
    hy2: tuple[HighPort, ...] = Field(min_length=1, max_length=8)
    raw: tuple[HighPort, ...] = Field(min_length=1, max_length=2)
    xhttp: tuple[HighPort, ...] = Field(min_length=1, max_length=2)
    subscription: HighPort
    xhttp_internal: HighPort

    @model_validator(mode="after")
    def distinct(self):
        ports = [*self.hy2, *self.raw, *self.xhttp, self.subscription, self.xhttp_internal]
        if len(ports) != len(set(ports)):
            raise ValueError("reserved ports overlap")
        return self

    @property
    def public(self) -> set[int]:
        return {*self.hy2, *self.raw, *self.xhttp, self.subscription}


class Reality(Model):
    target: str
    sni: DNSName
    public_key: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{43}$")]
    short_id: Annotated[str, StringConstraints(pattern=r"^(?:[a-f0-9]{2}){1,8}$")]

    @model_validator(mode="after")
    def target_port(self):
        address, sep, port = self.target.rpartition(":")
        if not (
            sep
            and re.fullmatch(r"[A-Za-z0-9.-]+", address)
            and port.isdecimal()
            and 1 <= int(port) <= 65535
        ):
            raise ValueError("REALITY target must be an approved IPv4 host and port")
        return self


class PacketVPN(Model):
    port: HighPort
    subnet: IPv4Network
    dns: IPv4Address
    mtu: Annotated[int, Field(ge=1280, le=1500)] = 1400
    dco: bool = False

    @model_validator(mode="after")
    def subnet_is_private(self):
        if self.subnet.prefixlen != 24 or not any(
            self.subnet.subnet_of(IPv4Network(private))
            for private in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        ):
            raise ValueError("OpenVPN subnet must be a dedicated RFC 1918 /24")
        if self.dns in self.subnet:
            raise ValueError("OpenVPN DNS must be reachable via the node's IPv4 egress")
        return self


SynOption = Literal["mss", "sack", "timestamp", "ws", "nop"]


class TcpEgress(Model):
    window_clamp: Annotated[int, Field(ge=4096, le=1_073_725_440)] | None = None
    max_segment: Annotated[int, Field(ge=536, le=32767)] | None = None
    ttl: Annotated[int, Field(ge=1, le=255)] | None = None
    syn_window: Annotated[int, Field(ge=1, le=65535)] | None = None
    drop_timestamp: bool = False
    options: tuple[SynOption, ...] = Field(default=(), max_length=20)

    @model_validator(mode="after")
    def coherent_options(self):
        named = [option for option in self.options if option != "nop"]
        if len(named) != len(set(named)) or (self.drop_timestamp and "timestamp" in named):
            raise ValueError("SYN option order contains a duplicate or suppressed option")
        return self

    @property
    def reshape(self) -> bool:
        return bool(self.options or self.syn_window is not None or self.drop_timestamp)


class IspExit(Model):
    server: IPv4Address
    port: Port
    username: Annotated[SecretStr, Field(min_length=1, max_length=255)]
    password: Annotated[SecretStr, Field(min_length=1, max_length=255)]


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
    tcp_egress: dict[Identifier, TcpEgress] = Field(default_factory=dict)

    @property
    def service_ports(self) -> set[int]:
        ports = self.ports.public | {self.ports.xhttp_internal, self.ssh_port}
        if self.hy2_local_auth is not None:
            ports.add(self.hy2_local_auth)
        if self.openvpn is not None:
            ports.add(self.openvpn.port)
        return ports

    @model_validator(mode="after")
    def validate_relay(self):
        reserved = self.ports.public | {self.ports.xhttp_internal}
        if self.ssh_port in reserved or self.hy2_local_auth in reserved | {self.ssh_port}:
            raise ValueError("management or authentication port overlaps a business port")
        if self.hy2_variant == "official" and self.hy2_local_auth is None:
            raise ValueError("official HY2 requires a private HTTP authentication port")
        if self.openvpn is not None and (
            self.openvpn.port in reserved | {self.ssh_port, self.hy2_local_auth}
            or self.address in self.openvpn.subnet
            or self.openvpn.dns == self.address
        ):
            raise ValueError("OpenVPN port, tunnel subnet, or DNS server overlaps the node")
        if len(self.dns) < 2 or any(not url.startswith("https://") for url in self.dns):
            raise ValueError("at least two encrypted DNS upstreams are required")
        if not self.health_url.startswith("https://"):
            raise ValueError("health probe must use HTTPS")
        if self.campus_use_system_dns and not self.campus_domains:
            raise ValueError("system DNS for campus requires explicit campus domains")
        if self.domain_overrides.keys() - OVERRIDABLE_GROUPS:
            raise ValueError("unknown domain override policy")
        for kind in ("exact", "suffix"):
            domains = [
                domain
                for entry in self.domain_overrides.values()
                for domain in (entry.exact if kind == "exact" else entry.suffix)
            ]
            if len(domains) != len(set(domains)):
                raise ValueError("a domain override may only target one policy per rule type")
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


class Device(Model):
    id: Identifier
    platform: Literal["windows", "ios", "android"]
    entries: frozenset[Entry] = frozenset(("hy2", "raw", "xhttp"))
    hy2_password: SecretStr
    raw_uuid: UUID
    xhttp_uuid: UUID
    socks_port: HighPort
    socks_password: SecretStr
    subscription: SecretStr
    mark: Annotated[int, Field(ge=2048, le=65535)]
    revoked: bool = False
    openvpn: VPNDeviceCredentials | None = None

    @model_validator(mode="after")
    def credentials(self):
        values = [self.hy2_password, self.socks_password, self.subscription]
        for value in values:
            if not re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", value.get_secret_value()):
                raise ValueError("expected a URL-safe random credential")
        if len({v.get_secret_value() for v in values}) != 3 or self.raw_uuid == self.xhttp_uuid:
            raise ValueError("protocol credentials must be distinct")
        if not self.entries:
            raise ValueError("an enrolled device needs at least one entry")
        return self

    @property
    def tag(self):
        return f"vps-ops-device-{self.id}"


class Registry(Model):
    reality_private_key: SecretStr
    devices: tuple[Device, ...] = ()
    openvpn: VPNAuthority | None = None

    @model_validator(mode="after")
    def check_identity(self):
        for field in ("id", "socks_port", "mark"):
            values = [getattr(device, field) for device in self.devices]
            if len(values) != len(set(values)):
                raise ValueError(f"duplicate device {field}")
        vpn_hosts = [device.openvpn.host for device in self.devices if device.openvpn is not None]
        if len(vpn_hosts) != len(set(vpn_hosts)):
            raise ValueError("duplicate OpenVPN tunnel address")
        values = [
            item
            for dev in self.devices
            for item in (
                str(dev.raw_uuid),
                str(dev.xhttp_uuid),
                dev.hy2_password.get_secret_value(),
                dev.socks_password.get_secret_value(),
                dev.subscription.get_secret_value(),
            )
        ]
        if len(values) != len(set(values)):
            raise ValueError("device credentials must be globally distinct")
        key = self.reality_private_key.get_secret_value()
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", key):
            raise ValueError("invalid REALITY private key encoding")
        return self

    @property
    def active(self):
        return tuple(dev for dev in self.devices if not dev.revoked)


class Material(Model):
    certificate: Path
    private_key: Path


def allocate_port(used: set[int], ephemeral: tuple[int, int]) -> int:
    start, end = ephemeral
    choices = [
        port for port in range(49152, 65535) if not start <= port <= end and port not in used
    ]
    if not choices:
        raise ValueError("no free high port outside the configured ephemeral range")
    return secrets.choice(choices)


def new_device(device_id: str, platform: str, socks_port: int, mark: int) -> Device:
    return Device.model_validate(
        {
            "id": device_id,
            "platform": platform,
            "hy2_password": secrets.token_urlsafe(32),
            "raw_uuid": uuid4(),
            "xhttp_uuid": uuid4(),
            "socks_port": socks_port,
            "socks_password": secrets.token_urlsafe(32),
            "subscription": secrets.token_urlsafe(32),
            "mark": mark,
        }
    )
