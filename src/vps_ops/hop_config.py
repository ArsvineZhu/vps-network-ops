"""VPN Hop settings and private credentials."""

import base64
import secrets
from ipaddress import IPv4Address
from pathlib import Path
from typing import Annotated, Literal
from uuid import uuid4

import yaml
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints, model_validator

from .appearance import APPEARANCES
from .files import atomic_write

Identifier = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{0,31}$")]
Port = Annotated[int, Field(ge=1, le=65535)]
ROOT = "/etc/vps-hop"
TLS_CERT = f"{ROOT}/tls/cert.pem"
TLS_KEY = f"{ROOT}/tls/key.pem"


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class Exit(Model):
    name: str
    port: Port
    udp: bool


class Upstream(Model):
    server: str
    username: SecretStr
    password: SecretStr
    exits: tuple[Exit, ...] = Field(min_length=1)


class Reality(Model):
    sni: str
    address: IPv4Address


class HopDevice(Model):
    id: Identifier
    platform: Literal["windows", "ios", "android"]


class Hop(Model):
    name: Identifier
    label: str
    address: IPv4Address
    vless_port: Port = 61020
    anytls_port: Port | None = None
    hy2_port: Port | None = None
    subscription_port: Port
    http_challenge_port: Port = 80
    reality: Reality
    upstream: Upstream
    devices: tuple[HopDevice, ...] = Field(min_length=1)
    transit_exclude: str = (
        "(?i)剩余|流量|到期|官网|重置|套餐|过期|群|通知|客服|网址|订阅|expire|traffic|reset|info"
    )

    @model_validator(mode="after")
    def distinct_ports(self):
        tcp = [self.http_challenge_port, self.vless_port, self.subscription_port]
        if self.anytls_port is not None:
            tcp.append(self.anytls_port)
        if len(tcp) != len(set(tcp)):
            raise ValueError("hop TCP ports overlap")
        if len({device.id for device in self.devices}) != len(self.devices):
            raise ValueError("duplicate device ID")
        if len({exit.port for exit in self.upstream.exits}) != len(self.upstream.exits):
            raise ValueError("duplicate ISP exit port")
        return self

    @property
    def origin(self) -> str:
        return f"https://{self.address}:{self.subscription_port}"

    @property
    def direct(self) -> str:
        return f"{self.label}-Direct"

    @property
    def transit(self) -> str:
        return f"{self.label}-Transit"


class DeviceState(Model):
    subscription: str
    direct: dict[str, str]
    exits: dict[str, str]


class State(Model):
    private_key: str
    public_key: str
    short_id: str
    hy2_obfs: str = ""
    assets_token: str = ""
    devices: dict[str, DeviceState] = Field(default_factory=dict)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def load(directory: Path) -> tuple[Hop, State]:
    """Read the hop and add credentials for new devices, appearances and exits."""
    hop = Hop.model_validate(yaml.safe_load((directory / "hop.yaml").read_bytes()))
    path = directory / "state.json"
    if path.exists():
        state = State.model_validate_json(path.read_bytes())
    else:
        key = X25519PrivateKey.generate()
        state = State(
            private_key=b64(key.private_bytes_raw()),
            public_key=b64(key.public_key().public_bytes_raw()),
            short_id=secrets.token_hex(8),
        )
    original = state.model_dump_json()
    if not state.hy2_obfs:
        state.hy2_obfs = secrets.token_urlsafe(24)
    if not state.assets_token:
        state.assets_token = secrets.token_urlsafe(24)
    for device in hop.devices:
        entry = state.devices.setdefault(
            device.id, DeviceState(subscription=secrets.token_urlsafe(32), direct={}, exits={})
        )
        for name in APPEARANCES:
            entry.direct.setdefault(name, str(uuid4()))
        for item in hop.upstream.exits:
            entry.exits.setdefault(str(item.port), str(uuid4()))
    if state.model_dump_json() != original:
        atomic_write(path, (state.model_dump_json(indent=2) + "\n").encode())
    return hop, state
