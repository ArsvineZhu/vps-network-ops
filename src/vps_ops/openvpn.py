"""Provision and render the optional IPv4 original-packet OpenVPN path."""

import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv6Address, IPv6Network
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pydantic import SecretStr

from .fleet import Device, Fleet, Registry, VPNAuthority, VPNCredentials

TUN = "vpsops-ovpn"
IPV6_SUBNET = IPv6Network("fd98:28ef:a701::/64")
SERVER_SUFFIX = "-openvpn"
CIPHERS = "AES-256-GCM:AES-128-GCM"
PKI_VALIDITY = timedelta(days=5 * 365)
PEER_VALIDITY = timedelta(days=397)


def secret_key(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> SecretStr:
    return SecretStr(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
    )


def certificate_builder(
    name: str,
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
    validity: timedelta,
    issuer_expiry: datetime | None = None,
) -> x509.CertificateBuilder:
    now = datetime.now(UTC)
    expiry = now + validity
    if issuer_expiry is not None:
        expiry = min(expiry, issuer_expiry)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(expiry)
    )


def tls_crypt_v2(server: SecretStr | None = None) -> SecretStr:
    executable = shutil.which("openvpn")
    if executable is None:
        raise ValueError("install OpenVPN on the controller before enrolling OpenVPN devices")
    with tempfile.TemporaryDirectory(prefix="vps-ops-tls-crypt-") as directory:
        root = Path(directory)
        result = root / "generated"
        options = ["--genkey", "tls-crypt-v2-server", str(result)]
        if server is not None:
            source = root / "server"
            source.write_text(server.get_secret_value())
            options = [
                "--tls-crypt-v2",
                str(source),
                "--genkey",
                "tls-crypt-v2-client",
                str(result),
            ]
        try:
            job = subprocess.run(
                [executable, *options], capture_output=True, timeout=15, check=False
            )
        except subprocess.TimeoutExpired as error:
            raise RuntimeError("OpenVPN TLS control key generation timed out") from error
        if job.returncode:
            raise RuntimeError("OpenVPN failed to generate a TLS control key")
        return SecretStr(result.read_text(encoding="ascii"))


def leaf(
    name: str,
    ca: x509.Certificate,
    issuer: rsa.RSAPrivateKey,
    server_key: SecretStr | None = None,
) -> VPNCredentials:
    key = ec.generate_private_key(ec.SECP256R1())
    usage = (
        ExtendedKeyUsageOID.SERVER_AUTH if server_key is None else ExtendedKeyUsageOID.CLIENT_AUTH
    )
    certificate = (
        certificate_builder(name, key, PEER_VALIDITY, ca.not_valid_after_utc)
        .issuer_name(ca.subject)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .sign(issuer, hashes.SHA256())
    )
    return VPNCredentials(
        certificate=certificate.public_bytes(serialization.Encoding.PEM).decode(),
        key=secret_key(key),
        control_key=tls_crypt_v2(server_key),
    )


def new_authority(fleet: Fleet) -> VPNAuthority:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = f"{fleet.name}{SERVER_SUFFIX}"
    builder = certificate_builder(name + "-ca", key, PKI_VALIDITY)
    authority = (
        builder.issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name + "-ca")]))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return VPNAuthority(
        certificate=authority.public_bytes(serialization.Encoding.PEM).decode(),
        key=secret_key(key),
        server=leaf(name, authority, key),
    )


def active_certificate(certificate: x509.Certificate) -> None:
    if not certificate.not_valid_before_utc <= datetime.now(UTC) < certificate.not_valid_after_utc:
        raise ValueError("OpenVPN certificate is outside its validity period")


def load_authority(authority: VPNAuthority) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    ca = x509.load_pem_x509_certificate(authority.certificate.encode())
    issuer = serialization.load_pem_private_key(authority.key.get_secret_value().encode(), None)
    active_certificate(ca)
    ca.verify_directly_issued_by(ca)
    public = ca.public_key()
    if (
        not isinstance(issuer, rsa.RSAPrivateKey)
        or not isinstance(public, rsa.RSAPublicKey)
        or issuer.public_key().public_numbers() != public.public_numbers()
        or not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    ):
        raise ValueError("OpenVPN CA does not match its signing key")
    return ca, issuer


def verified_leaf(
    ca: x509.Certificate, credential: VPNCredentials, name: str, *, server: bool
) -> x509.Certificate:
    cert = x509.load_pem_x509_certificate(credential.certificate.encode())
    cert.verify_directly_issued_by(ca)
    active_certificate(cert)
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    expected = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
    key = serialization.load_pem_private_key(credential.key.get_secret_value().encode(), None)
    public = cert.public_key()
    if (
        len(cn) != 1
        or cn[0].value != name
        or list(usage) != [expected]
        or not cert.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature
        or not isinstance(key, ec.EllipticCurvePrivateKey)
        or not isinstance(public, ec.EllipticCurvePublicKey)
        or key.public_key().public_numbers() != public.public_numbers()
    ):
        raise ValueError("OpenVPN credential does not match its certificate identity")
    return cert


def device_certificate(authority: VPNAuthority, device: Device) -> VPNCredentials:
    ca, issuer = load_authority(authority)
    return leaf(device.id, ca, issuer, authority.server.control_key)


@dataclass(frozen=True)
class TunnelPeer:
    address: IPv4Address
    ipv6_address: IPv6Address
    mark: int


def assignments(fleet: Fleet, registry: Registry) -> dict[str, TunnelPeer]:
    config = fleet.openvpn
    if config is None:
        return {}
    return {
        device.id: TunnelPeer(
            config.subnet.network_address + device.openvpn.host,
            IPV6_SUBNET.network_address + device.openvpn.host,
            device.mark,
        )
        for device in registry.active
        if device.openvpn is not None
    }


@dataclass(frozen=True)
class FirewallRules:
    ingress: str = ""
    forward: str = ""
    postrouting: str = ""


def firewall_rules(fleet: Fleet, registry: Registry) -> FirewallRules:
    config = fleet.openvpn
    if config is None:
        return FirewallRules()
    ingress = f'    iifname "{TUN}" counter drop\n'
    forward = (
        f'    iifname "{TUN}" oifname "{TUN}" counter drop\n'
        f'    iifname "{TUN}" meta nfproto ipv6 reject with icmpv6 type no-route\n'
        f'    oifname "{TUN}" meta nfproto ipv6 counter drop\n'
        f'    iifname "{TUN}" ct state {{ invalid, untracked }} counter drop\n'
        f'    oifname "{TUN}" ct state {{ invalid, untracked }} counter drop\n'
    )
    peers = list(assignments(fleet, registry).values())
    if not peers:
        return FirewallRules(
            ingress=ingress,
            forward=forward
            + f'    iifname "{TUN}" counter drop\n    oifname "{TUN}" counter drop\n',
        )
    sources = ", ".join(str(peer.address) for peer in peers)
    marks = ", ".join(str(peer.mark) for peer in peers)
    mss = config.mtu - 40
    forward += (
        f'    iifname "{TUN}" ip saddr != {{ {sources} }} counter drop\n'
        f'    oifname "{TUN}" ct direction original counter drop\n'
        f'    oifname "{TUN}" ct mark != {{ {marks} }} counter drop\n'
    )
    forward += "".join(
        f'    iifname "{TUN}" ip saddr {peer.address} ct mark set {peer.mark}\n' for peer in peers
    )
    forward += "".join(
        f'    {direction} "{TUN}" meta nfproto ipv4 tcp flags & syn == syn '
        f"tcp option maxseg size > {mss} tcp option maxseg size set {mss}\n"
        for direction in ("iifname", "oifname")
    )
    postrouting = f"""  chain packet_vpn_snat {{
    type nat hook postrouting priority srcnat; policy accept;
    iifname "{TUN}" ip saddr {{ {sources} }} ct mark {{ {marks} }} snat ip to {fleet.address}
  }}
"""
    return FirewallRules(ingress=ingress, forward=forward, postrouting=postrouting)


def revoked_certificates(
    registry: Registry, ca: x509.Certificate, issuer: rsa.RSAPrivateKey
) -> bytes:
    completed_at = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca.subject)
        .last_update(completed_at)
        .next_update(ca.not_valid_after_utc)
    )
    for device in registry.devices:
        if device.revoked and device.openvpn is not None:
            cert = x509.load_pem_x509_certificate(device.openvpn.certificate.encode())
            cert.verify_directly_issued_by(ca)
            revoked = (
                x509.RevokedCertificateBuilder()
                .serial_number(cert.serial_number)
                .revocation_date(completed_at)
                .build()
            )
            crl = crl.add_revoked_certificate(revoked)
    return crl.sign(issuer, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def server(fleet: Fleet, registry: Registry, root: str) -> dict[str, bytes]:
    config, authority = fleet.openvpn, registry.openvpn
    if config is None or authority is None:
        raise ValueError("initialize OpenVPN identity before generating the server")
    ca, issuer = load_authority(authority)
    verified_leaf(ca, authority.server, f"{fleet.name}{SERVER_SUFFIX}", server=True)
    path = f"{root}/openvpn"
    dco = "" if config.dco else "disable-dco\nblock-ipv6\n"
    return {
        "openvpn/server.conf": f"""local {fleet.address}
port {config.port}
proto udp4
dev {TUN}
dev-type tun
topology subnet
server {config.subnet.network_address} {config.subnet.netmask} nopool
ifconfig-ipv6 {IPV6_SUBNET.network_address + 1}/{IPV6_SUBNET.prefixlen} {IPV6_SUBNET.network_address + 2}
client-config-dir "{path}/clients"
ccd-exclusive
verify-client-cert require
remote-cert-tls client
ca "{path}/ca.pem"
cert "{path}/server.pem"
key "{path}/server.key"
crl-verify "{path}/crl.pem"
tls-crypt-v2 "{path}/tls-crypt-v2.key"
dh none
tls-version-min 1.2
data-ciphers {CIPHERS}
tun-mtu {config.mtu}
mssfix 0
push "redirect-gateway def1 ipv6"
push "route-ipv6 fc00::/7"
push "dhcp-option DNS {config.dns}"
keepalive 10 60
{dco}""".encode(),
        "openvpn/ca.pem": authority.certificate.encode(),
        "openvpn/server.pem": authority.server.certificate.encode(),
        "openvpn/server.key": authority.server.key.get_secret_value().encode(),
        "openvpn/tls-crypt-v2.key": authority.server.control_key.get_secret_value().encode(),
        "openvpn/crl.pem": revoked_certificates(registry, ca, issuer),
        "openvpn/clients/DEFAULT": b"disable\n",
        **{
            f"openvpn/clients/{name}": (
                f"ifconfig-push {peer.address} {config.subnet.netmask}\n"
                f"ifconfig-ipv6-push {peer.ipv6_address}/{IPV6_SUBNET.prefixlen} "
                f"{IPV6_SUBNET.network_address + 1}\n"
            ).encode()
            for name, peer in assignments(fleet, registry).items()
        },
    }


def profile(fleet: Fleet, registry: Registry, device: Device) -> bytes:
    config, ca, credential = fleet.openvpn, registry.openvpn, device.openvpn
    if config is None or ca is None or credential is None or device.revoked:
        raise ValueError("device has no active OpenVPN credential")
    certificate = x509.load_pem_x509_certificate(ca.certificate.encode())
    active_certificate(certificate)
    verified_leaf(certificate, credential, device.id, server=False)
    return f"""client
dev tun
proto udp4
nobind
remote {fleet.address} {config.port}
remote-cert-tls server
verify-x509-name {fleet.name}{SERVER_SUFFIX} name
tls-version-min 1.2
data-ciphers {CIPHERS}
tun-mtu {config.mtu}
mssfix 0
<ca>
{ca.certificate.rstrip()}
</ca>
<cert>
{credential.certificate.rstrip()}
</cert>
<key>
{credential.key.get_secret_value().rstrip()}
</key>
<tls-crypt-v2>
{credential.control_key.get_secret_value().rstrip()}
</tls-crypt-v2>
""".encode()
