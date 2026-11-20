"""The fleet and one encrypted Vault are the controller's authoritative workspace."""

import getpass
import hashlib
import os
import subprocess
import tempfile
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from uuid import UUID

import yaml
from pydantic import BaseModel, SecretStr

from .files import atomic_write, canonical_json, fsync_directory
from .models import CapabilityResult, Fleet, IdentityMutation, SecretsCatalog, WorkspaceSnapshot

DEFAULT_WORKSPACE = Path.home() / ".local/share/vps-network-ops"


@contextmanager
def workspace_lock(path: Path):
    import fcntl

    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.chmod(0o700)
    with (path / "workspace.lock").open("a+b") as stream:
        os.fchmod(stream.fileno(), 0o600)
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def _secret_tree(value):
    """This serializer is private to Vault persistence, never to human or JSON output."""
    if isinstance(value, SecretStr):
        return value.get_secret_value()
    if isinstance(value, BaseModel):
        return {name: _secret_tree(getattr(value, name)) for name in type(value).model_fields}
    if isinstance(value, dict):
        return {str(key): _secret_tree(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_secret_tree(item) for item in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (UUID, Path)):
        return str(value)
    return value


@contextmanager
def _password_source(password_file: Path | None):
    if password_file is not None:
        if not password_file.expanduser().is_file():
            raise ValueError("Vault password file does not exist")
        path = password_file.expanduser().resolve()
        if path.stat().st_mode & 0o077:
            raise ValueError("Vault password file must be private (chmod 600)")
        yield path
        return
    password = getpass.getpass("Vault password: ")
    if not password:
        raise ValueError("A Vault password is required")
    with tempfile.TemporaryDirectory(
        prefix="vps-vault-", dir=os.environ.get("XDG_RUNTIME_DIR")
    ) as directory:
        path = Path(directory) / "password"
        atomic_write(path, (password + "\n").encode())
        yield path


def _vault_command(arguments: list[str], password_file: Path, content: bytes | None = None):
    command = ["ansible-vault", *arguments, "--vault-password-file", str(password_file)]
    result = subprocess.run(command, input=content, capture_output=True)
    if result.returncode:
        raise RuntimeError("Ansible Vault could not unlock or save the workspace")
    return result.stdout


def _write_catalog(path: Path, catalog: SecretsCatalog, password_file: Path) -> None:
    content = yaml.safe_dump(_secret_tree(catalog), sort_keys=True, allow_unicode=True).encode()
    fd, name = tempfile.mkstemp(prefix=".vault-", dir=path)
    os.close(fd)
    temporary = Path(name)
    try:
        _vault_command(["encrypt", "--output", str(temporary)], password_file, content)
        if not temporary.read_bytes().startswith(b"$ANSIBLE_VAULT;"):
            raise RuntimeError("Vault encryption did not produce ciphertext")
        temporary.chmod(0o600)
        with temporary.open("rb") as stream:
            os.fsync(stream.fileno())
        os.replace(temporary, path / "secrets.vault.yaml")
        fsync_directory(path)
    finally:
        temporary.unlink(missing_ok=True)


def _read_workspace(path: Path, password_file: Path) -> WorkspaceSnapshot:
    fleet = Fleet.model_validate(yaml.safe_load((path / "fleet.yaml").read_text()))
    vault = path / "secrets.vault.yaml"
    if not vault.read_bytes().startswith(b"$ANSIBLE_VAULT;"):
        raise ValueError("The authoritative secrets file must be Ansible Vault ciphertext")
    catalog = SecretsCatalog.model_validate(
        yaml.safe_load(_vault_command(["view", str(vault)], password_file))
    )
    capabilities = tuple(
        CapabilityResult.model_validate_json(file.read_bytes())
        for file in sorted((path / "capabilities").glob("*/*.json"))
    )
    digest = hashlib.sha256(
        canonical_json({"fleet": _secret_tree(fleet), "catalog": _secret_tree(catalog)})
    ).hexdigest()
    return WorkspaceSnapshot(
        workspace=path, fleet=fleet, secrets=catalog, capabilities=capabilities, input_digest=digest
    )


def load_workspace(path: Path, vault_password_file: Path | None) -> WorkspaceSnapshot:
    path = path.expanduser().resolve()
    with _password_source(vault_password_file) as password, workspace_lock(path):
        return _read_workspace(path, password)


def initialize_workspace(path: Path, vault_password_file: Path | None) -> None:
    path = path.expanduser().resolve()
    with _password_source(vault_password_file) as password, workspace_lock(path):
        if (path / "fleet.yaml").exists() or (path / "secrets.vault.yaml").exists():
            raise ValueError("Workspace already exists")
        empty = SecretsCatalog(
            node_secrets={}, upstream_secrets={}, principals={}, devices={}, revocations=()
        )
        _write_catalog(path, empty, password)
        atomic_write(path / "fleet.yaml", b"nodes: {}\n")
        for directory in ("capabilities", "receipts", "exports"):
            (path / directory).mkdir(mode=0o700)
        if not (path / "known_hosts").exists():
            atomic_write(path / "known_hosts", b"")


def mutate_workspace(path: Path, vault_password_file: Path | None, mutation) -> IdentityMutation:
    path = path.expanduser().resolve()
    with _password_source(vault_password_file) as password, workspace_lock(path):
        snapshot = _read_workspace(path, password)
        result = mutation(snapshot)
        if not isinstance(result, IdentityMutation):
            raise TypeError("Identity writes require an IdentityMutation")
        if result.catalog != snapshot.secrets:
            _write_catalog(path, result.catalog, password)
        return result
