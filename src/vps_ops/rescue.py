"""Build the independent GOST QUIC and OpenSSH rescue configuration."""

from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path
from typing import Self

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID
from pydantic import model_validator

from .fleet import DNSName, Fleet, HighPort, Identifier, Model

ROOT = "/etc/vps-ops-rescue"
SERVICE = "vps-ops-rescue"
SSHD = f"{SERVICE}-sshd"


class RescueSettings(Model):
    port: HighPort
    sshd_port: HighPort
    client_port: HighPort
    server_name: DNSName
    account: Identifier
    endpoint: IPv4Address | None = None

    @model_validator(mode="after")
    def dedicated_listener(self) -> Self:
        if self.port == self.sshd_port or self.account == "root":
            raise ValueError("use distinct rescue ports and a non-root SSH account")
        return self


def checked_leaf(
    folder: Path, name: str, ca: x509.Certificate
) -> tuple[x509.Certificate, bytes, bytes]:
    cert_bytes = (folder / f"{name}.pem").read_bytes()
    key_bytes = (folder / f"{name}.key").read_bytes()
    cert = x509.load_pem_x509_certificate(cert_bytes)
    key = serialization.load_pem_private_key(key_bytes, password=None)
    cert.verify_directly_issued_by(ca)
    now = datetime.now(UTC)
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError(f"rescue {name} certificate is outside its validity period")
    encoding, form = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    if key.public_key().public_bytes(encoding, form) != cert.public_key().public_bytes(
        encoding, form
    ):
        raise ValueError(f"rescue {name} certificate does not match its key")
    usage = ExtendedKeyUsageOID.SERVER_AUTH if name == "server" else ExtendedKeyUsageOID.CLIENT_AUTH
    if usage not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
        raise ValueError(f"rescue {name} certificate has the wrong TLS purpose")
    return cert, cert_bytes, key_bytes


def compile_rescue(
    fleet: Fleet, settings: RescueSettings, pki: Path, authorized_key: Path, host_key: Path
) -> dict[str, bytes]:
    if {settings.port, settings.sshd_port} & fleet.service_ports:
        raise ValueError("rescue port overlaps a registered service")
    ca_bytes = (pki / "ca.pem").read_bytes()
    ca = x509.load_pem_x509_certificate(ca_bytes)
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("rescue CA certificate must be a CA")
    server, server_cert, server_key = checked_leaf(pki, "server", ca)
    client, client_cert, client_key = checked_leaf(pki, "client", ca)
    names = server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if settings.server_name not in names.get_values_for_type(x509.DNSName):
        raise ValueError("rescue server name must appear in the server certificate SAN")
    if server.public_key() == client.public_key():
        raise ValueError("rescue TLS server and client require separate keys")
    key_line = authorized_key.read_text().strip()
    parts = key_line.split()
    if (
        len(key_line.splitlines()) != 1
        or len(parts) < 2
        or parts[0]
        not in {
            "ssh-ed25519",
            "sk-ssh-ed25519@openssh.com",
        }
    ):
        raise ValueError("provide one bare OpenSSH Ed25519 or Ed25519 security key public key")
    host_bytes = host_key.read_bytes()
    private_host = serialization.load_ssh_private_key(host_bytes, password=None)
    if not isinstance(private_host, Ed25519PrivateKey):
        raise ValueError("rescue SSH host key must be Ed25519")
    public_host = private_host.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    if public_host == " ".join(parts[:2]).encode():
        raise ValueError("rescue SSH host and login keys must be distinct")
    alias = f"rescue-{fleet.name}"
    return {
        "server/gost.yaml": f"""services:
  - name: rescue-ssh
    addr: "{fleet.address}:{settings.port}"
    handler:
      type: forward
    listener:
      type: quic
      tls:
        certFile: server.pem
        keyFile: server.key
        caFile: ca.pem
    forwarder:
      nodes:
        - name: sshd-rescue
          addr: "127.0.0.1:{settings.sshd_port}"
""".encode(),
        "server/sshd_config": f"""Port {settings.sshd_port}
ListenAddress 127.0.0.1
AddressFamily inet
HostKey {ROOT}/ssh_host_ed25519_key
PidFile /run/{SSHD}.pid
AuthorizedKeysFile {ROOT}/authorized_keys
AllowUsers {settings.account}
PermitRootLogin no
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
DisableForwarding yes
PermitTunnel no
""".encode(),
        f"server/{SSHD}.service": f"""[Unit]
Description=VPS-OPS rescue OpenSSH

[Service]
Type=simple
Slice={SERVICE}.slice
RuntimeDirectory=sshd
RuntimeDirectoryPreserve=yes
ExecStartPre=/usr/sbin/sshd -t -f {ROOT}/sshd_config
ExecStart=/usr/sbin/sshd -D -e -f {ROOT}/sshd_config
Restart=on-failure
UMask=0077

[Install]
WantedBy=multi-user.target
""".encode(),
        f"server/{SERVICE}.service": f"""[Unit]
Description=VPS-OPS QUIC rescue
Wants=network-online.target
Requires={SSHD}.service
After=network-online.target {SSHD}.service

[Service]
Type=simple
Slice={SERVICE}.slice
DynamicUser=yes
LoadCredential=gost.yaml:{ROOT}/gost.yaml
LoadCredential=ca.pem:{ROOT}/ca.pem
LoadCredential=server.pem:{ROOT}/server.pem
LoadCredential=server.key:{ROOT}/server.key
WorkingDirectory=%d
ExecStart=/usr/local/bin/gost -C %d/gost.yaml
Restart=on-failure

[Install]
WantedBy=multi-user.target
""".encode(),
        "server/authorized_keys": f"{parts[0]} {parts[1]}\n".encode(),
        "server/ssh_host_ed25519_key": host_bytes,
        "server/ca.pem": ca_bytes,
        "server/server.pem": server_cert,
        "server/server.key": server_key,
        "client/gost.yaml": f"""services:
  - name: rescue-ssh
    addr: "127.0.0.1:{settings.client_port}"
    handler:
      type: tcp
      chain: rescue
    listener:
      type: tcp
chains:
  - name: rescue
    hops:
      - name: rescue-endpoint
        nodes:
          - name: rescue-node
            addr: "{settings.endpoint or fleet.address}:{settings.port}"
            connector:
              type: forward
            dialer:
              type: quic
              tls:
                secure: true
                serverName: {settings.server_name}
                caFile: ca.pem
                certFile: client.pem
                keyFile: client.key
""".encode(),
        "client/ssh_config": f"""Host {alias}
    HostName 127.0.0.1
    Port {settings.client_port}
    User {settings.account}
    HostKeyAlias {alias}
    UserKnownHostsFile ./known_hosts
    GlobalKnownHostsFile none
    StrictHostKeyChecking yes
    UpdateHostKeys no
    IdentitiesOnly yes
    ServerAliveInterval 20
    ServerAliveCountMax 3
""".encode(),
        "client/known_hosts": alias.encode() + b" " + public_host + b"\n",
        "client/ca.pem": ca_bytes,
        "client/client.pem": client_cert,
        "client/client.key": client_key,
    }
