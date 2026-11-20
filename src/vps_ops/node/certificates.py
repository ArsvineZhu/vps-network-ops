"""Issue certificates as the ACME account and install verified pairs as root."""

import contextlib
import hashlib
import os
import re
import shutil

from ..files import atomic_write
from . import kernel
from .transaction import _read, _write, locked

TLS = kernel.ETC / "tls"
ACME = kernel.ROOT / "acme"
CERTIFICATES = {
    "cover": ("vps-cover-tls", "vps-cover.service"),
    "subscription": ("vps-sub-tls", "vps-sub.service"),
}
HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


def _host(host):
    if (
        not HOST.fullmatch(host)
        or "." not in host
        or any(not label or len(label) > 63 for label in host.split("."))
    ):
        raise ValueError("Invalid certificate hostname")
    return host


def _version():
    component = kernel.OPT / "acme.sh"
    current = component / "current"
    if current.is_symlink():
        return current.readlink().name
    installed = sorted(entry.name for entry in component.iterdir() if (entry / "acme.sh").is_file())
    if len(installed) != 1:
        raise ValueError("Exactly one locked ACME artifact is required before activation")
    return installed[0]


@contextlib.contextmanager
def _issuing():
    import fcntl

    with os.fdopen(
        os.open("/run/lock/vps-ops-acme.lock", os.O_WRONLY | os.O_CREAT, 0o600), "wb"
    ) as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def _acme(version, arguments, *, credential=None, allowed=(0,)):
    script = kernel.binary("acme.sh", version)
    environment = {key: os.environ[key] for key in ("PATH", "LANG", "TZ") if key in os.environ}
    environment["HOME"] = str(ACME)
    if credential:
        environment.update({"CF_Token": credential["token"], "CF_Zone_ID": credential["zone_id"]})
    result = kernel.run(
        [
            "runuser",
            "--user",
            "vps-acme",
            "--preserve-environment",
            "--",
            str(script),
            "--home",
            str(script.parent),
            "--config-home",
            str(ACME),
            "--cert-home",
            str(ACME / "certs"),
            *arguments,
        ],
        env=environment,
        timeout=480,
        check=False,
    )
    if result.returncode not in allowed:
        raise RuntimeError(f"ACME {arguments[0]} failed ({result.returncode})")


def _issued(version, sources, *, credential=None, email=None):
    material = {}
    directory = ACME / "export"
    directory.mkdir(mode=0o700, exist_ok=True)
    shutil.chown(directory, user="vps-acme", group="vps-acme")
    for cert_id, host in sources.items():
        if credential:
            _acme(
                version,
                [
                    "--issue",
                    "--server",
                    "letsencrypt",
                    "--dns",
                    "dns_cf",
                    "--dnssleep",
                    "60",
                    "--keylength",
                    "ec-256",
                    "--accountemail",
                    email,
                    "-d",
                    host,
                ],
                credential=credential,
                allowed=(0, 2),
            )
        # acme.sh saves these destinations and uses them on every future renewal.
        label = f"{cert_id}-{hashlib.sha256(host.encode()).hexdigest()[:12]}"
        fullchain = directory / f"{label}.pem"
        key = directory / f"{label}.key"
        _acme(
            version,
            [
                "--install-cert",
                "--ecc",
                "-d",
                host,
                "--fullchain-file",
                str(fullchain),
                "--key-file",
                str(key),
            ],
        )
        material[cert_id] = (host, fullchain.read_bytes(), key.read_bytes())
    return material


def _verify(host, cert, key):
    pem = cert.decode("ascii")
    private = key.decode("ascii")
    sanity = ("openssl", "x509", "-noout")
    kernel.run([*sanity, "-checkend", "3600"], data=pem)
    names = kernel.run([*sanity, "-ext", "subjectAltName"], data=pem).stdout
    if "DNS:" not in names:
        raise ValueError("Managed certificates require a DNS SAN")
    match = kernel.run([*sanity, "-checkhost", host], data=pem)
    if "does match certificate" not in match.stdout:
        raise ValueError("Certificate SAN does not match its managed host")
    public = kernel.run([*sanity, "-pubkey"], data=pem).stdout
    expected = kernel.run(["openssl", "pkey", "-pubout"], data=private).stdout
    if public != expected:
        raise ValueError("Certificate and private key do not match")


def _install(cert_id, material, *, reload=False):
    host, cert, key = material
    _verify(host, cert, key)
    group, _ = CERTIFICATES[cert_id]
    link = TLS / cert_id
    with contextlib.suppress(FileNotFoundError):
        if (link / "fullchain.pem").read_bytes() == cert and (link / "key.pem").read_bytes() == key:
            return False
    versions = TLS / f".{cert_id}-sets"
    versions.mkdir(mode=0o750, parents=True, exist_ok=True)
    kernel.set_owner(versions, group)
    digest = hashlib.sha256(cert).hexdigest()
    directory = versions / digest
    directory.mkdir(mode=0o750, exist_ok=True)
    kernel.set_owner(directory, group)
    for name, content in (("fullchain.pem", cert), ("key.pem", key)):
        atomic_write(directory / name, content, 0o640)
        kernel.set_owner(directory / name, group)
    previous = link.readlink() if link.is_symlink() else None
    kernel.replace_link(link, f"{versions.name}/{directory.name}")
    if reload:
        try:
            _reload(cert_id)
        except RuntimeError:
            if previous is not None:
                kernel.replace_link(link, previous)
                _reload(cert_id)
            raise
    for entry in versions.iterdir():
        if entry != directory and entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
    return True


def _reload(cert_id):
    _, unit = CERTIFICATES[cert_id]
    if kernel.active(unit):
        kernel.reload_caddy(unit)
    if cert_id == "cover" and kernel.active("vps-public.service"):
        kernel.run(["systemctl", "restart", "vps-public.service"])


def provision(node, request):
    node_id = request["node_id"]
    if node.known_node() not in {None, node_id}:
        raise ValueError("Certificates requested for a different node")
    entries = request["certificates"]
    if not entries or not entries.keys() <= CERTIFICATES.keys():
        raise ValueError("Invalid managed certificate IDs")
    state = node.root / "security/certificates.json"
    if all(isinstance(entry, dict) for entry in entries.values()):
        material = {
            cert_id: (_host(entry["host"]), entry["fullchain"].encode(), entry["key"].encode())
            for cert_id, entry in entries.items()
        }
        with locked():
            for cert_id, entry in material.items():
                _install(cert_id, entry)
        return node.result(node_id, "applied", "Managed certificate pairs installed")
    if not all(isinstance(host, str) for host in entries.values()):
        raise ValueError("Mixed ACME and imported certificates are unsupported")
    sources = {cert_id: _host(host) for cert_id, host in entries.items()}
    try:
        for cert_id, name in sources.items():
            pair = TLS / cert_id
            _verify(name, (pair / "fullchain.pem").read_bytes(), (pair / "key.pem").read_bytes())
    except (OSError, ValueError, RuntimeError):
        pass
    else:
        return node.result(node_id, "applied", "Managed certificate pairs already valid")
    if not request.get("token") or not request.get("zone_id") or not request.get("email"):
        raise ValueError(
            "Managed certificates require Cloudflare token, zone ID and ACME account email"
        )
    with _issuing():
        version = _version()
        material = _issued(
            version,
            sources,
            credential={"token": request["token"], "zone_id": request["zone_id"]},
            email=request["email"],
        )
        for host, cert, key in material.values():
            _verify(host, cert, key)
        with locked():
            for cert_id, entry in material.items():
                _install(cert_id, entry)
            _write(state, {"node_id": node_id, "version": version, "certificates": sources})
            kernel.run(["systemctl", "enable", "--now", "vps-cert-renew.timer"])
    return node.result(node_id, "applied", "Managed certificate pairs installed")


def renew(node):
    state_file = node.root / "security/certificates.json"
    with _issuing():
        state = _read(state_file)
        if not state:
            return {}
        _acme(state["version"], ["--cron"], allowed=(0, 2))
        material = _issued(state["version"], state["certificates"])
        for host, cert, key in material.values():
            _verify(host, cert, key)
        with locked():
            if _read(state_file) != state:
                return {}
            for cert_id, entry in material.items():
                _install(cert_id, entry, reload=True)
    return node.result(state["node_id"], "applied", "Managed certificates checked and renewed")
