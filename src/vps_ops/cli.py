"""Thin argparse control-plane entry point. Host mutations run through Ansible transactions."""

import argparse
import os
import sys
from pathlib import Path

from pydantic import ValidationError

from . import identity
from .models import AddDeviceRequest, OperationResult, TailscaleDevice
from .output import emit, exit_code
from .workspace import (
    DEFAULT_WORKSPACE,
    _password_source,
    initialize_workspace,
    load_workspace,
    mutate_workspace,
)


def parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--workspace", type=Path, default=DEFAULT_WORKSPACE)
    common.add_argument("--vault-password-file", type=Path)
    common.add_argument("--json", action="store_true")
    root = argparse.ArgumentParser(prog="vps-ops", description="VPS 主机、出口与中转管理")
    root.add_argument("--workspace", type=Path, default=argparse.SUPPRESS)
    root.add_argument("--vault-password-file", type=Path, default=argparse.SUPPRESS)
    root.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    commands = root.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="创建 YAML 与加密 Vault 工作区")
    commands.add_parser("validate", help="检查配置、引用与授权")
    principal = commands.add_parser("principal", help="管理用户").add_subparsers(
        dest="action", required=True
    )
    principal.add_parser("add").add_argument("--name", required=True)
    principal.add_parser("revoke").add_argument("id")
    device = commands.add_parser("device", help="管理设备身份").add_subparsers(
        dest="action", required=True
    )
    add = device.add_parser("add")
    for field in ("node", "principal", "name", "policy"):
        add.add_argument("--" + field, required=True)
    add.add_argument("--kind", choices=("client", "relay"), default="client")
    add.add_argument("--wg-secret-ref")
    for action in ("show", "rotate-token", "revoke"):
        device.add_parser(action).add_argument("id")
    device.add_parser("list").add_argument("--node", required=True)
    wg = device.add_parser("wireguard")
    wg.add_argument("id")
    group = wg.add_mutually_exclusive_group(required=True)
    group.add_argument("--generate", action="store_true")
    group.add_argument("--public-key-file", type=Path)
    ts = device.add_parser("tailscale")
    ts.add_argument("id")
    ts.add_argument("--tailnet-node-id", required=True)
    ts.add_argument("--ipv4", required=True)
    ts.add_argument("--ipv6")
    sub = commands.add_parser("subscription", help="导出订阅或配置可选出口").add_subparsers(
        dest="action", required=True
    )
    export = sub.add_parser("export")
    export.add_argument("id")
    export.add_argument("--format", choices=("mihomo", "shadowrocket"), required=True)
    export.add_argument("--profile", choices=("auto", "native", "Windows", "Apple"), default="auto")
    export.add_argument("--output", type=Path, required=True)
    export.add_argument("--content", action="store_true")
    exits = sub.add_parser("exits", help="设置 Mihomo 自动订阅可选的其他设备出口")
    exits.add_argument("id", help="主订阅的设备名称或 ID")
    exits.add_argument("alternates", nargs="*", help="同一所有者、同一节点上的其他出口设备")
    wg = (
        commands.add_parser("wireguard", help="导出原生 WireGuard 配置")
        .add_subparsers(dest="action", required=True)
        .add_parser("export")
    )
    wg.add_argument("id")
    wg.add_argument("--output", type=Path, required=True)
    wg.add_argument("--qr", type=Path)
    node = commands.add_parser("node", help="检查、部署和维护节点").add_subparsers(
        dest="action", required=True
    )
    for action in ("inspect", "plan", "apply", "update", "rollback", "maintenance"):
        operation = node.add_parser(action)
        operation.add_argument("node")
        if action == "inspect":
            operation.add_argument(
                "--tailscale-login-output", type=Path, help="将待登录链接保存到私有文件"
            )
        if action == "plan":
            operation.add_argument("--output", type=Path, required=True)
        if action == "apply":
            operation.add_argument("--bootstrap", action="store_true")
        if action == "update":
            operation.add_argument(
                "--component",
                choices=("sing-box", "caddy", "tailscale", "all"),
                required=True,
            )
        if action == "maintenance":
            operation.add_argument("--reboot", action="store_true", required=True)
    move = node.add_parser("move").add_subparsers(dest="move_action", required=True)
    for action in ("prepare", "cutover", "retire"):
        operation = move.add_parser(action)
        operation.add_argument("node")
        if action == "prepare":
            operation.add_argument("--target", type=Path, required=True)
        if action == "cutover":
            operation.add_argument("--verify", action="store_true")
    commands.add_parser("security", help="同步单调撤销事件").add_subparsers(
        dest="action", required=True
    ).add_parser("sync").add_argument("node")
    probe = (
        commands.add_parser("probe", help="探测出口能力")
        .add_subparsers(dest="action", required=True)
        .add_parser("egress")
    )
    probe.add_argument("node")
    probe.add_argument("egress")
    probe.add_argument("--tests", default="tcp,udp,ipv6,tls")
    commands.add_parser("status", help="查看节点状态").add_argument("node")
    quota = commands.add_parser("quota", help="查看和校准商业出口额度").add_subparsers(
        dest="action", required=True
    )
    for action in ("status", "calibrate"):
        operation = quota.add_parser(action)
        operation.add_argument("node")
        operation.add_argument("egress")
        if action == "calibrate":
            operation.add_argument("--used-bytes", type=int, required=True)
            operation.add_argument("--cycle-start", required=True)
            operation.add_argument("--cycle-end", required=True)
            operation.add_argument("--order-expiry")
    diagnose = commands.add_parser("diagnose", help="限时诊断")
    diagnose.add_argument("node")
    diagnose.add_argument("--duration", default="10m")
    diagnose.add_argument("--output", type=Path, required=True)
    backup = commands.add_parser("backup", help="加密备份与异机恢复").add_subparsers(
        dest="action", required=True
    )
    backup.add_parser("create").add_argument("node")
    restore = backup.add_parser("restore")
    restore.add_argument("node")
    restore.add_argument("--snapshot", required=True)
    restore.add_argument("--target-dir", type=Path, required=True)
    return common, root


def dispatch(args):
    if os.name != "posix":
        raise ValueError("控制端请在 Linux 或 WSL 中运行")
    if args.command == "init":
        initialize_workspace(args.workspace, args.vault_password_file)
        emit({"工作区": str(args.workspace), "状态": "已创建"}, json_output=args.json)
        return 0
    action = getattr(args, "action", None)
    if args.command == "subscription" and action == "exits":

        def change_exits(snapshot):
            devices = snapshot.secrets.devices
            owner = identity.resolve_id(devices, args.id)
            alternates = tuple(identity.resolve_id(devices, item) for item in args.alternates)
            return identity.set_subscription_exits(snapshot, owner, alternates)

        result = mutate_workspace(args.workspace, args.vault_password_file, change_exits)
        emit(
            {"状态": "出口已保存，运行 node apply 发布", "节点": result.affected_node_ids},
            json_output=args.json,
        )
        return 0
    mutating = (
        args.command == "principal" or args.command == "device" and action not in {"list", "show"}
    )
    if mutating:

        def change(snapshot):
            return _change_identity(snapshot, args)

        result = mutate_workspace(args.workspace, args.vault_password_file, change)
        if not result.affected_node_ids:
            emit(tuple(result.catalog.principals.values()), json_output=args.json)
            return 0
        from .operations import apply_identity_mutation

        results = apply_identity_mutation(args.workspace, args.vault_password_file, result)
        emit(results, json_output=args.json)
        return max((exit_code(item) for item in results), default=0)
    snapshot = load_workspace(args.workspace, args.vault_password_file)
    if args.command == "validate":
        from .compile import validate_workspace

        issues = validate_workspace(snapshot)
        emit({"valid": not issues, "issues": issues}, json_output=args.json)
        return 2 if issues else 0
    if args.command == "device":
        if args.action == "list":
            emit(
                tuple(
                    identity.device_public(d)
                    for d in snapshot.secrets.devices.values()
                    if d.node_id == args.node
                ),
                json_output=args.json,
            )
            return 0
        if args.action == "show":
            emit(
                identity.device_public(
                    snapshot.secrets.devices[identity.resolve_id(snapshot.secrets.devices, args.id)]
                ),
                json_output=args.json,
            )
            return 0
    from . import operations

    operation = operations.dispatch_operation(snapshot, args)
    emit(operation, json_output=args.json)
    return exit_code(operation) if isinstance(operation, OperationResult) else 0


def _change_identity(snapshot, args):
    if args.command == "principal":
        if args.action == "add":
            return identity.add_principal(snapshot, args.name)
        principal = identity.resolve_id(snapshot.secrets.principals, args.id)
        return identity.revoke_principal(snapshot, principal)
    if args.action == "add":
        return identity.add_device(
            snapshot,
            AddDeviceRequest(
                node_id=args.node,
                principal_id=identity.resolve_id(snapshot.secrets.principals, args.principal),
                name=args.name,
                policy_id=args.policy,
                kind=args.kind,
                wg_secret_ref=args.wg_secret_ref,
            ),
        )
    device = identity.resolve_id(snapshot.secrets.devices, args.id)
    match args.action:
        case "revoke":
            return identity.revoke_device(snapshot, device)
        case "rotate-token":
            return identity.rotate_token(snapshot, device)
        case "wireguard":
            public = args.public_key_file.read_text().strip() if args.public_key_file else None
            return identity.register_wireguard(snapshot, device, public)
        case "tailscale":
            return identity.register_tailscale(
                snapshot,
                device,
                TailscaleDevice(
                    node_id=args.tailnet_node_id,
                    ipv4=args.ipv4,
                    ipv6=args.ipv6,
                ),
            )
    raise ValueError("Unknown identity operation")


def main(argv=None):
    common, root = parser()
    known, remaining = common.parse_known_args(argv)
    args = root.parse_args(remaining, namespace=known)
    try:
        if os.name != "posix":
            raise ValueError("控制端请在 Linux 或 WSL 中运行")
        with _password_source(args.vault_password_file) as password:
            args.vault_password_file = password
            return dispatch(args)
    except ValidationError as error:
        locations = [
            "/".join(map(str, item["loc"]))
            for item in error.errors(include_input=False, include_context=False)
        ]
        print("配置无效：" + ", ".join(locations), file=sys.stderr)
        return 2
    except (ValueError, KeyError) as error:
        print("配置错误：" + str(error), file=sys.stderr)
        return 2
    except (OSError, RuntimeError) as error:
        print("操作失败：" + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
