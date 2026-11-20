"""Native OpenSSH sessions with workspace-owned host identity and connection reuse."""

import hashlib
import json
import os
import re
import shlex
import subprocess
from pathlib import Path

from .files import atomic_write, canonical_json
from .models import SSHSpec

HELPER = "/usr/local/libexec/vps-ops/node.pyz"
ACTIONS = frozenset(
    {
        "inspect",
        "ledger",
        "activate",
        "confirm",
        "rollback",
        "revoke",
        "status",
        "check",
        "maintenance",
        "certificates",
        "diagnose",
        "diagnostic-export",
        "retire",
        "quota-status",
        "quota-calibrate",
    }
)


class OfflineError(RuntimeError):
    pass


def _known_hosts(workspace: Path, spec: SSHSpec) -> Path:
    from .workspace import workspace_lock

    path = workspace / "known_hosts"
    with workspace_lock(workspace):
        if not path.exists():
            atomic_write(path, b"")
        if spec.host_key:
            fields = spec.host_key.split()
            if (
                len(fields) != 2
                or not fields[0].startswith(("ssh-", "ecdsa-"))
                or not re.fullmatch(r"[A-Za-z0-9+/=]+", fields[1])
            ):
                raise ValueError("SSH host_key must contain the public key type and data")
            host = spec.host if spec.port == 22 else f"[{spec.host}]:{spec.port}"
            entry = host + " " + " ".join(fields)
            if entry not in path.read_text().splitlines():
                found = subprocess.run(
                    ["ssh-keygen", "-F", host, "-f", str(path)], capture_output=True, text=True
                )
                if found.returncode == 0:
                    # Replace trust only by creating a new workspace/host identity explicitly.
                    raise ValueError(
                        "The configured SSH public key conflicts with the workspace known_hosts"
                    )
                text = path.read_text()
                atomic_write(path, (text + entry + "\n").encode())
        return path


class SSH:
    def __init__(self, workspace: Path, spec: SSHSpec, *, bootstrap=False):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]*", spec.host):
            raise ValueError("Invalid SSH host")
        self.spec = spec
        self.user = spec.bootstrap_user if bootstrap else spec.admin_user
        if not re.fullmatch(r"[a-z_][a-z0-9_-]*", self.user):
            raise ValueError("Invalid SSH account")
        self.identity = spec.identity_file.expanduser().resolve()
        if not self.identity.is_file():
            raise ValueError("The SSH identity file does not exist")
        hosts = _known_hosts(workspace, spec)
        directory = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / f"vps-ssh-{os.getuid()}"
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if directory.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("SSH control socket directory must be private to this account")
        workspace_id = hashlib.sha256(os.fsencode(workspace)).hexdigest()[:10]
        # OpenSSH hashes endpoint/user/port, allowing Ansible to join this same session.
        self.options = [
            "-o",
            f"UserKnownHostsFile={hosts}",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "StrictHostKeyChecking=" + ("yes" if spec.host_key else "accept-new"),
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ServerAliveInterval=30",
            "-o",
            "ServerAliveCountMax=6",
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=600",
            "-o",
            f"ControlPath={directory}/{workspace_id}-%C",
        ]

    def command(self, arguments, *, fresh=False):
        options = self.options if not fresh else [*self.options, "-S", "none"]
        return [
            "ssh",
            "-T",
            *options,
            "-p",
            str(self.spec.port),
            "-l",
            self.user,
            "-i",
            str(self.identity),
            "--",
            self.spec.host,
            shlex.join(map(str, arguments)),
        ]

    def run(self, arguments, *, content=None, fresh=False, timeout=120, check=True):
        result = subprocess.run(
            self.command(arguments, fresh=fresh),
            input=content,
            capture_output=True,
            timeout=timeout,
        )
        if result.returncode == 255:
            raise OfflineError("SSH 无法连接或认证，请核对节点地址、主机密钥和公钥授权")
        if check and result.returncode:
            raise RuntimeError("远端命令执行失败")
        return result

    def call(self, action: str, request: dict | None = None, *, timeout: int = 120):
        if action not in ACTIONS:
            raise ValueError("Unknown node operation")
        command = ["/usr/bin/python3", HELPER, action]
        if self.user != "root":
            command[:0] = ["sudo", "-n"]
        result = self.run(
            command, content=canonical_json(request or {}), check=False, timeout=timeout
        )
        try:
            response = json.loads(result.stdout)
        except ValueError:
            raise RuntimeError(
                f"节点未返回 {action} 操作结果，请检查节点辅助程序是否已安装"
            ) from None
        if not isinstance(response, dict):
            raise RuntimeError("节点操作返回了无效数据")
        if result.returncode and "status" not in response:
            if isinstance(response.get("error"), str):
                raise RuntimeError(f"节点 {action} 操作失败：{response['error']}")
            raise RuntimeError(f"节点 {action} 操作失败")
        return response

    def verify_admin(self, *, fresh=False):
        if self.user != self.spec.admin_user:
            raise ValueError("管理通路须使用 vps-admin")
        self.run(["sudo", "-n", "true"], fresh=fresh)

    def inventory(self, node_id):
        return {
            "all": {
                "hosts": {
                    node_id: {
                        "ansible_host": self.spec.host,
                        "ansible_port": self.spec.port,
                        "ansible_user": self.user,
                        "ansible_ssh_private_key_file": str(self.identity),
                        "ansible_python_interpreter": "/usr/bin/python3",
                        "ansible_ssh_args": shlex.join(self.options),
                    }
                }
            }
        }
