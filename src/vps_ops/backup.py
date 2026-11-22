"""Encrypted workspace snapshots and explicit node replacement actions."""

import bz2
import json
import os
import shlex
import subprocess
import tarfile
import tempfile
from pathlib import Path

import yaml

from .artifacts import download_artifact, load_lock
from .files import atomic_write, canonical_json
from .identity import union_revocations
from .models import BackupSecret, Fleet, NodeSpec, OperationResult, RevocationEvent
from .transport import SSH
from .workspace import load_workspace, mutate_workspace, workspace_lock


def configure_node_backup(snapshot, node_id, connection, directory):
    from .operations import _ansible, _resources

    node = snapshot.fleet.nodes[node_id]
    spec = node.backup
    if not spec.enabled:
        return
    if not spec.repository or not spec.repository.startswith("sftp:"):
        raise ValueError("日常节点备份需要指定 SFTP 仓库")
    secret = snapshot.secrets.upstream_secrets.get(spec.secret_ref)
    if not isinstance(secret, BackupSecret):
        raise ValueError("节点备份需要 backup 类型的 Vault 凭据")
    host = spec.repository.removeprefix("sftp:").split(":", 1)[0].rsplit("@", 1)[-1]
    known = subprocess.run(["ssh-keygen", "-F", host], capture_output=True, text=True)
    if known.returncode:
        raise ValueError("请先在控制端登记并验证 SFTP 仓库的 SSH 主机公钥")
    paths = [
        "/var/lib/vps-ops/security/revocations.json",
        "/var/lib/vps-ops/acme",
        "/etc/vps-ops/tls",
    ]
    version = load_lock(_resources() / "artifacts.lock.yaml")["restic"]["version"]
    _ansible(
        connection,
        node_id,
        directory,
        "backup",
        {
            "vps_backup_repository": spec.repository,
            "vps_backup_password": secret.password.get_secret_value(),
            "vps_backup_ssh_key": secret.ssh_private_key.get_secret_value(),
            "vps_backup_paths": paths,
            "vps_backup_restic": f"/opt/vps-ops/restic/{version}/restic",
            "vps_backup_known_hosts": known.stdout,
        },
    )


def _restic(snapshot, node_id, directory):
    from .operations import _resources

    spec = snapshot.fleet.nodes[node_id].backup
    if not spec.enabled or not spec.repository or not spec.secret_ref:
        raise ValueError("请先配置备份仓库和 Vault 密码引用")
    secret = snapshot.secrets.upstream_secrets.get(spec.secret_ref)
    if not isinstance(secret, BackupSecret):
        raise ValueError("备份凭据须引用 backup 类型的 Vault 秘密")
    architecture = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine)
    lock = load_lock(_resources() / "artifacts.lock.yaml")["restic"]["artifacts"][architecture]
    archive = download_artifact(lock, snapshot.workspace / "cache" / (lock["sha256"] + ".bz2"))
    binary = directory / "restic"
    with bz2.open(archive) as source, binary.open("wb") as target:
        while chunk := source.read(1024 * 1024):
            target.write(chunk)
    binary.chmod(0o700)
    password = directory / "restic-password"
    key = directory / "restic-ssh-key"
    atomic_write(password, secret.password.get_secret_value().encode() + b"\n")
    atomic_write(key, secret.ssh_private_key.get_secret_value().encode() + b"\n")
    env = os.environ | {"RESTIC_REPOSITORY": spec.repository, "RESTIC_PASSWORD_FILE": str(password)}
    command = [str(binary)]
    if spec.repository.startswith("sftp:"):
        ssh_args = [
            "-i",
            str(key),
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "BatchMode=yes",
        ]
        command.extend(["-o", "sftp.args=" + shlex.join(ssh_args)])
    return command, env


def _execute_restic(command, env, arguments, *, cwd=None, check=True):
    result = subprocess.run(
        [*command, *arguments], env=env, cwd=cwd, capture_output=True, text=True, timeout=1800
    )
    if check and result.returncode:
        raise RuntimeError(f"restic {arguments[0]} 执行失败，请检查仓库权限和密码")
    return result


def _capture_node(connection, directory):
    paths = ["var/lib/vps-ops/security/revocations.json", "var/lib/vps-ops/acme", "etc/vps-ops/tls"]
    present = [
        path
        for path in paths
        if connection.run(["sudo", "-n", "test", "-e", "/" + path], check=False).returncode == 0
    ]
    if not present:
        return
    ssh = connection.command(["sudo", "-n", "tar", "-C", "/", "-cf", "-", "--", *present])
    with (directory / "node.tar").open("wb") as stream:
        result = subprocess.run(ssh, stdout=stream, stderr=subprocess.PIPE, timeout=900)
    if result.returncode:
        raise RuntimeError("无法读取已声明的节点备份数据")


_RESTORE_NODE = r"""
import grp, json, os, pwd, shutil, sys, tarfile
from pathlib import Path
allowed = [(Path(path), owner, group) for path, owner, group in json.loads(sys.argv[1])]
with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as archive:
    for member in archive:
        relative = Path(member.name)
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError('Unsafe backup path')
        target = Path('/') / relative
        matches = [(root, user, group) for root, user, group in allowed if target.is_relative_to(root)]
        if not matches:
            continue
        if not (member.isfile() or member.isdir()):
            raise ValueError('Non-regular ACME backup entry')
        _, user, group = max(matches, key=lambda item: len(item[0].parts))
        if any(parent.is_symlink() for parent in (target, *target.parents)):
            raise ValueError('Backup target contains a symlink')
        uid, gid = pwd.getpwnam(user).pw_uid, grp.getgrnam(group).gr_gid
        if member.isdir():
            target.mkdir(mode=0o750, parents=True, exist_ok=True)
            os.chown(target, uid, gid)
        else:
            target.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
            with archive.extractfile(member) as source, target.open('xb') as destination:
                shutil.copyfileobj(source, destination)
            target.chmod(0o600 if user == 'vps-acme' else 0o640)
            os.chown(target, uid, gid)
"""


def restore_node_data(connection, archive):
    paths = [("/var/lib/vps-ops/acme", "vps-acme", "vps-acme")]
    command = connection.command(
        ["sudo", "-n", "/usr/bin/python3", "-c", _RESTORE_NODE, json.dumps(paths)]
    )
    with archive.open("rb") as stream:
        result = subprocess.run(command, stdin=stream, capture_output=True, timeout=900)
    if result.returncode:
        raise RuntimeError("未能将证书账户恢复到新节点")


def backup(snapshot, args, connection):
    with tempfile.TemporaryDirectory(
        prefix="vps-backup-", dir=os.environ.get("XDG_RUNTIME_DIR")
    ) as name:
        directory = Path(name)
        command, env = _restic(snapshot, args.node, directory)
        if args.action == "create":
            source = directory / "snapshot"
            source.mkdir(mode=0o700)
            with workspace_lock(snapshot.workspace):
                for filename in ("fleet.yaml", "secrets.vault.yaml", "known_hosts"):
                    atomic_write(source / filename, (snapshot.workspace / filename).read_bytes())
            _capture_node(connection, source)
            completed = _execute_restic(
                command, env, ["backup", "--json", "--tag", "vps-ops:" + args.node, "."], cwd=source
            )
            messages = [json.loads(line) for line in completed.stdout.splitlines() if line]
            snapshot_id = next(
                (item["snapshot_id"] for item in reversed(messages) if item.get("snapshot_id")),
                None,
            )
            _execute_restic(
                command,
                env,
                [
                    "forget",
                    "--tag",
                    "vps-ops:" + args.node,
                    "--keep-daily",
                    "7",
                    "--keep-weekly",
                    "4",
                    "--keep-monthly",
                    "6",
                ],
            )
            return {"节点": args.node, "备份": "已保存", "快照": snapshot_id}
        target = args.target_dir.expanduser().resolve()
        target.mkdir(mode=0o700, parents=True, exist_ok=False)
        _execute_restic(
            command, env, ["restore", args.snapshot, "--target", str(target), "--verify"]
        )
        for filename in ("fleet.yaml", "secrets.vault.yaml", "known_hosts"):
            if not (target / filename).is_file() or (target / filename).is_symlink():
                raise ValueError("恢复的数据缺少完整的控制端工作区")
            (target / filename).chmod(0o600)
        old = load_workspace(target, args.vault_password_file)
        events = list(snapshot.secrets.revocations)
        archive = target / "node.tar"
        if archive.is_file():
            with tarfile.open(archive) as packed:
                ledger_path = "var/lib/vps-ops/security/revocations.json"
                if ledger_path in packed.getnames():
                    source = packed.extractfile(ledger_path)
                    if source is None:
                        raise ValueError("恢复包中的节点撤销记录无效")
                    events.extend(
                        RevocationEvent.model_validate(e) for e in json.load(source)["events"]
                    )
        mutate_workspace(
            old.workspace,
            args.vault_password_file,
            lambda current: union_revocations(current, tuple(events)),
        )
        return {"已恢复到": str(target), "节点": args.node}


def _move_dir(snapshot, node_id):
    return snapshot.workspace / "moves" / node_id


def move(snapshot, args, old_connection):
    from .operations import _result, apply_node

    directory = _move_dir(snapshot, args.node)
    record = directory / "move.json"
    if args.move_action == "prepare":
        new_node = NodeSpec.model_validate(yaml.safe_load(args.target.read_text()))
        current = snapshot.fleet.nodes[args.node]
        if new_node.ssh.host == current.ssh.host and new_node.ssh.port == current.ssh.port:
            raise ValueError("迁入目标须为另一台主机")
        with tempfile.TemporaryDirectory(
            prefix="vps-move-", dir=os.environ.get("XDG_RUNTIME_DIR")
        ) as folder:
            bundle = Path(folder)
            _capture_node(old_connection, bundle)
            archive = bundle / "node.tar"
            result = apply_node(
                snapshot.workspace,
                args.node,
                bootstrap=True,
                target=new_node,
                vault_password_file=args.vault_password_file,
                restore_archive=archive if archive.exists() else None,
            )
        if result.status not in {"applied", "pending_external"}:
            return result
        atomic_write(
            record,
            canonical_json(
                {
                    "state": "prepared",
                    "generation": result.generation,
                    "target": new_node.model_dump(mode="json"),
                }
            ),
        )
        return _result(
            args.node,
            "pending_external",
            "新节点已部署，等待业务 DNS 和外部授权切换",
            generation=result.generation,
        )
    state = json.loads(record.read_bytes())
    new_node = NodeSpec.model_validate(state["target"])
    connection = SSH(snapshot.workspace, new_node.ssh)
    checked = OperationResult.model_validate(connection.call("check", {"node_id": args.node}))
    if checked.status != "applied" or any(item.status == "fail" for item in checked.checks):
        return _result(
            args.node,
            "pending_external",
            "新节点路径或外部授权尚未就绪",
            generation=state["generation"],
        )
    domains = {new_node.public.endpoint_host}
    if new_node.ingress.subscription.enabled:
        domains.add(new_node.ingress.subscription.host)
    if args.move_action == "cutover":
        if not args.verify:
            return {
                "节点": args.node,
                "DNS": {
                    host: {"A": new_node.public.ipv4, "AAAA": new_node.public.ipv6}
                    for host in sorted(domains)
                },
            }
        # Verify from the destination so a controller running behind a fake-IP resolver
        # does not mistake a local DNS mapping for the node's published address.
        resolve = (
            "import socket, sys\n"
            "try:\n"
            "    for address in sorted({item[4][0] for item in socket.getaddrinfo(sys.argv[1], None)}):\n"
            "        print(address)\n"
            "except socket.gaierror:\n"
            "    pass\n"
        )
        for host in domains:
            result = connection.run(["/usr/bin/python3", "-c", resolve, host], timeout=20)
            addresses = set(result.stdout.decode().splitlines())
            expected = {new_node.public.ipv4} | (
                {new_node.public.ipv6} if new_node.public.ipv6 else set()
            )
            if addresses != expected:
                return _result(
                    args.node,
                    "pending_external",
                    "部分业务 DNS 尚未指向新节点",
                    generation=state["generation"],
                )
        atomic_write(record, canonical_json(state | {"state": "cutover"}))
        return _result(
            args.node, "applied", "已验证新节点和业务 DNS", generation=state["generation"]
        )
    if state["state"] != "cutover":
        raise ValueError("须先验证 DNS 切换，再退役旧节点")
    retired = OperationResult.model_validate(old_connection.call("retire", {"node_id": args.node}))
    if retired.status != "applied":
        return retired
    with workspace_lock(snapshot.workspace):
        fleet = Fleet(nodes=snapshot.fleet.nodes | {args.node: new_node})
        atomic_write(
            snapshot.workspace / "fleet.yaml",
            yaml.safe_dump(fleet.model_dump(mode="json"), sort_keys=False).encode(),
        )
    atomic_write(record, canonical_json(state | {"state": "retired"}))
    return _result(
        args.node, "applied", "旧节点已退役，工作区已指向新节点", generation=state["generation"]
    )
