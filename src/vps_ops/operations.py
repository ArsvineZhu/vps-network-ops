"""Controller workflows. Ansible prepares nodes; the node helper owns activation."""

import hashlib
import io
import ipaddress
import json
import os
import subprocess
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path
from uuid import uuid4

from .artifacts import load_lock
from .compile import compile_node
from .files import atomic_write, canonical_json
from .identity import provision_node, union_revocations
from .models import (
    CheckResult,
    IdentityMutation,
    NodeFacts,
    OperationResult,
    RevocationEvent,
    WGEgress,
    WorkspaceSnapshot,
)
from .transport import SSH, OfflineError
from .workspace import load_workspace, mutate_workspace


def _resources() -> Path:
    checkout = Path(__file__).resolve().parents[2]
    if (checkout / "ansible/site.yaml").is_file():
        return checkout
    packaged = Path(__file__).parent / "assets"
    if (packaged / "ansible/site.yaml").is_file():
        return packaged
    raise RuntimeError("安装包缺少 Ansible 部署资源")


def _staging_directory():
    return tempfile.TemporaryDirectory(prefix="vps-ops-", dir=os.environ.get("XDG_RUNTIME_DIR"))


def _node_helper(path: Path):
    source = Path(__file__).parent
    target = path / "node.pyz"
    files = (source / "__init__.py", source / "files.py", *sorted((source / "node").glob("*.py")))
    with zipfile.ZipFile(target, "w") as output:
        output.writestr(
            zipfile.ZipInfo("__main__.py"),
            b"from vps_ops.node.transaction import main\nraise SystemExit(main())\n",
            compress_type=zipfile.ZIP_DEFLATED,
        )
        for file in files:
            name = "vps_ops/" + file.relative_to(source).as_posix()
            output.writestr(
                zipfile.ZipInfo(name),
                file.read_text(encoding="utf-8").encode(),
                compress_type=zipfile.ZIP_DEFLATED,
            )
    return target


def _ansible(ssh: SSH, node_id: str, directory: Path, tag: str, variables: dict):
    resources = _resources() / "ansible"
    inventory = directory / "inventory.json"
    extra = directory / (tag + "-vars.json")
    atomic_write(inventory, canonical_json(ssh.inventory(node_id)))
    atomic_write(extra, canonical_json(variables))
    result = subprocess.run(
        [
            "ansible-playbook",
            "-i",
            str(inventory),
            str(resources / "site.yaml"),
            "--tags",
            tag,
            "--extra-vars",
            "@" + str(extra),
        ],
        env=os.environ | {"ANSIBLE_CONFIG": str(resources / "ansible.cfg"), "ANSIBLE_NOCOLOR": "1"},
        capture_output=True,
        text=True,
        timeout=2400,
    )
    if result.returncode:
        lines = result.stdout.splitlines()
        failed = next(
            (line.strip() for line in reversed(lines) if line.startswith("TASK [")), "unknown task"
        )
        raise RuntimeError(f"Ansible {tag} 失败（{failed}）")


def _architecture(ssh: SSH):
    found = ssh.run(["uname", "-m"]).stdout.decode().strip()
    try:
        return {"x86_64": "amd64", "aarch64": "arm64"}[found]
    except KeyError:
        raise ValueError("仅支持 amd64 和 arm64 目标") from None


def _artifacts(node, architecture):
    lock = load_lock(_resources() / "artifacts.lock.yaml")
    ingress = node.ingress
    names = set()
    if any(
        p.enabled
        for p in (
            ingress.reality,
            ingress.hysteria2,
            ingress.anytls,
            ingress.wireguard,
            ingress.tailscale,
        )
    ):
        names.add("sing-box")
    if any(
        p.enabled
        for p in (
            ingress.reality,
            ingress.hysteria2,
            ingress.anytls,
            ingress.subscription,
        )
    ):
        names.add("caddy")
    if any(
        p.enabled
        for p in (ingress.reality, ingress.hysteria2, ingress.anytls, ingress.subscription)
    ):
        names.add("acme.sh")
    if ingress.tailscale.enabled:
        names.add("tailscale")
    if node.backup.enabled:
        names.add("restic")
    entries = []
    for name in sorted(names):
        picked = lock[name]
        artifact = picked["artifacts"].get(architecture) or picked["artifacts"].get("all")
        if not artifact:
            raise ValueError(f"{name} 缺少 {architecture} 制品锁")
        url = artifact["url"]
        entries.append(
            dict(
                artifact,
                name=name,
                version=picked["version"],
                archive="tar.gz"
                if url.endswith((".tar.gz", ".tgz"))
                else "bz2"
                if url.endswith(".bz2")
                else "binary",
                executable="tailscaled" if name == "tailscale" else name,
                strip_components=0 if name == "caddy" else 1,
            )
        )
    return entries


def _compile_syn(directory: Path, architecture: str):
    output = directory / "mirage-syn"
    module = _resources() / "system/tcpfp/mirage-syn"
    result = subprocess.run(
        ["go", "build", "-mod=readonly", "-trimpath", "-o", str(output), "./cmd/mirage-syn"],
        cwd=module,
        env=os.environ
        | {"GOOS": "linux", "GOARCH": architecture, "CGO_ENABLED": "0", "GOTOOLCHAIN": "go1.27.4"},
        capture_output=True,
        timeout=600,
    )
    if result.returncode:
        raise RuntimeError("控制端无法用锁定的 Go 1.27.4 构建 SYN 处理器")
    return str(output)


def _prepare(snapshot, node_id, connection, directory):
    node = snapshot.fleet.nodes[node_id]
    architecture = _architecture(connection)
    packages = (
        ["wireguard-tools"]
        if node.ingress.wireguard.enabled
        or any(e.kind == "wireguard" for e in node.egresses.values())
        else []
    )
    if node.management.fail2ban:
        packages.append("fail2ban")
    helper = _node_helper(directory)
    artifacts = _artifacts(node, architecture)
    syn = _compile_syn(directory, architecture) if node.tcp_appearance.enabled else None
    if connection.user == node.ssh.admin_user:
        from .transport import HELPER

        fixed_units = _resources() / "ansible/roles/services/files"
        deployment_files = {HELPER: helper} | {
            f"/etc/systemd/system/{unit.name}": unit
            for unit in sorted(fixed_units.iterdir())
            if unit.is_file()
        }
        expected = []
        for remote, local in deployment_files.items():
            with local.open("rb") as data:
                digest = hashlib.file_digest(data, "sha256").hexdigest().encode()
            expected.append(digest + b"  " + remote.encode())
        installed = connection.run(["sha256sum", *deployment_files], check=False)
        if installed.returncode == 0 and installed.stdout.splitlines() == expected:
            present = all(
                connection.run(
                    [
                        "test",
                        "-x",
                        f"/opt/vps-ops/{entry['name']}/{entry['version']}/{entry['executable']}",
                    ],
                    check=False,
                ).returncode
                == 0
                for entry in artifacts
            )
            present = present and all(
                connection.run(["dpkg-query", "-W", "-f=${Status}", package], check=False).stdout
                == b"install ok installed"
                for package in packages
            )
            if syn:
                selected = connection.run(
                    ["sha256sum", "/opt/vps-ops/mirage-syn/1.27.4/mirage-syn"], check=False
                )
                with Path(syn).open("rb") as data:
                    checksum = hashlib.file_digest(data, "sha256").hexdigest().encode()
                present = present and selected.stdout.split()[:1] == [checksum]
            if present:
                return
    config = {
        "vps_admin_public_keys": list(node.management.admin_public_keys),
        "vps_helper_source": str(helper),
        "vps_artifacts": artifacts,
        "vps_packages": packages,
    }
    if syn:
        config["vps_mirage_syn_source"] = syn
        config["vps_mirage_syn_version"] = "1.27.4"
    _ansible(connection, node_id, directory, "prepare", config)


def _record(snapshot, result):
    if result.status in {"applied", "pending_external"}:
        atomic_write(
            snapshot.workspace / "receipts" / (result.node_id + ".json"),
            canonical_json(result.model_dump(mode="json")),
        )
    return result


def _result(node_id, status, message, *, epoch=0, generation=None, transaction_id=None, checks=()):
    return OperationResult(
        status=status,
        node_id=node_id,
        transaction_id=transaction_id,
        generation=generation,
        security_epoch=epoch,
        checks=checks,
        affected_services=(),
        message=message,
    )


def _inspect(connection):
    response = connection.call("inspect")
    return NodeFacts.model_validate(response["facts"]), response


def _ledger_sync(snapshot, password_file, node_id, connection):
    remote = connection.call("ledger", {"node_id": node_id})
    remote_events = tuple(RevocationEvent.model_validate(e) for e in remote["events"])
    local_events = {e.event_id for e in snapshot.secrets.revocations}
    if any(event.event_id not in local_events for event in remote_events):
        mutate_workspace(
            snapshot.workspace,
            password_file,
            lambda current: union_revocations(current, remote_events),
        )
        snapshot = load_workspace(snapshot.workspace, password_file)
    events = [
        e.model_dump(mode="json") for e in snapshot.secrets.revocations if e.node_id == node_id
    ]
    if events:
        applied = OperationResult.model_validate(
            connection.call("revoke", {"node_id": node_id, "events": events})
        )
        if applied.status != "applied":
            return snapshot, applied
    return snapshot, None


def _certificates(node, connection):
    from .compile import cover_name

    ingress = node.node.ingress
    domains = {}
    if any(p.enabled for p in (ingress.reality, ingress.hysteria2, ingress.anytls)):
        domains["cover"] = cover_name(node.node)
    if ingress.subscription.enabled:
        domains["subscription"] = ingress.subscription.host
    if not domains:
        return
    secret = node.node_secrets.cloudflare_dns
    if secret is None:
        raise ValueError("公开 TLS 服务缺少 ACME 凭据")
    response = connection.call(
        "certificates",
        {
            "node_id": node.node_id,
            "certificates": domains,
            "email": secret.acme_email,
            "token": secret.token.get_secret_value(),
            "zone_id": secret.zone_id,
        },
        timeout=1200,
    )
    if response.get("status") != "applied":
        raise RuntimeError("证书尚未就绪，已停止部署")


def _stage(bundle, directory):
    destination = directory / "release.tar.gz"
    payload = {file.relative_path: file.content for file in bundle.files}
    payload["manifest.json"] = canonical_json(bundle.manifest.model_dump(mode="json"))
    payload["device-index.json"] = canonical_json(bundle.device_index.model_dump(mode="json"))
    with destination.open("xb") as output:
        destination.chmod(0o600)
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            for name, content in payload.items():
                entry = tarfile.TarInfo(name)
                entry.mode = 0o600
                entry.size = len(content)
                archive.addfile(entry, io.BytesIO(content))
    return destination


def apply_node(
    workspace: Path,
    node_id: str,
    bootstrap: bool = False,
    *,
    vault_password_file: Path | None = None,
    target=None,
    component: str = "all",
    restore_archive: Path | None = None,
) -> OperationResult:
    from .render import render_bundle

    snapshot = load_workspace(workspace, vault_password_file)
    provisioned = mutate_workspace(
        workspace, vault_password_file, lambda current: provision_node(current, node_id)
    )
    if provisioned.catalog != snapshot.secrets:
        snapshot = load_workspace(workspace, vault_password_file)
    if target:
        snapshot = _use_target(snapshot, node_id, target)
    node = snapshot.fleet.nodes[node_id]
    admin = SSH(snapshot.workspace, node.ssh)
    connection = SSH(snapshot.workspace, node.ssh, bootstrap=True) if bootstrap else admin
    if not bootstrap:
        snapshot, failed = _ledger_sync(snapshot, vault_password_file, node_id, admin)
        if failed:
            return failed
        if target:
            snapshot = _use_target(snapshot, node_id, target)
    with _staging_directory() as folder:
        directory = Path(folder)
        _prepare(snapshot, node_id, connection, directory)
        admin.verify_admin(fresh=True)
        controller_ip = (
            admin.run(["printenv", "SSH_CONNECTION"], fresh=True).stdout.decode().split()[0]
        )
        source = ipaddress.ip_address(controller_ip)
        management = node.management
        allowed = (
            *management.emergency_ipv4_cidrs,
            *management.emergency_ipv6_cidrs,
            *management.tailscale_admin_ipv4_cidrs,
            *management.tailscale_admin_ipv6_cidrs,
        )
        if not any(source in ipaddress.ip_network(cidr) for cidr in allowed):
            raise ValueError("当前 SSH 来源未被节点管理 CIDR 授权")
        if bootstrap:
            snapshot, failed = _ledger_sync(snapshot, vault_password_file, node_id, admin)
            if failed:
                return failed
            if target:
                snapshot = _use_target(snapshot, node_id, target)
        facts, report = _inspect(admin)
        if report.get("pending"):
            return _result(
                node_id, "busy", "节点正在等待另一项部署确认", epoch=facts.security_epoch
            )
        compiled = compile_node(snapshot, node_id, facts, snapshot.capabilities)
        if restore_archive is not None:
            if not bootstrap or facts.current_generation:
                raise ValueError("节点数据只恢复到尚未部署的新目标")
            from .backup import restore_node_data

            restore_node_data(admin, restore_archive)
        for link in compiled.wireguard_links:
            egress = node.egresses[link.egress_id]
            if not isinstance(egress, WGEgress):
                raise ValueError("编译后的 WireGuard 链路没有对应上游")
            remote_id = egress.peer_node_id
            remote = SSH(snapshot.workspace, snapshot.fleet.nodes[remote_id].ssh)
            verified = OperationResult.model_validate(remote.call("check", {"node_id": remote_id}))
            if verified.status != "applied" or any(
                check.status == "fail" for check in verified.checks
            ):
                raise RuntimeError("受控 WireGuard 的远端节点须先部署并通过健康检查")
        _certificates(compiled, admin)
        versions = None
        if component != "all":
            versions = dict(report.get("binary_versions", {}))
            locked = load_lock(_resources() / "artifacts.lock.yaml")
            if component not in versions:
                raise ValueError("该组件未启用，请先在节点配置中启用后应用")
            versions[component] = locked[component]["version"]
        retry_stale_security = True
        while True:
            bundle = render_bundle(compiled, binary_versions=versions)
            transaction_id = uuid4()
            request = {"node_id": node_id, "transaction_id": str(transaction_id)}
            transaction_dir = directory / str(transaction_id)
            transaction_dir.mkdir(mode=0o700)
            stage = _stage(bundle, transaction_dir)
            _ansible(
                admin,
                node_id,
                transaction_dir,
                "stage",
                {"vps_txid": str(transaction_id), "vps_stage_source": str(stage)},
            )
            activated = OperationResult.model_validate(
                admin.call(
                    "activate",
                    request
                    | {
                        "bootstrap": bootstrap,
                        "controller_ip": controller_ip,
                        "admin_public_keys": list(node.management.admin_public_keys),
                    },
                )
            )
            if not any(item.name == "stale_security" for item in activated.checks):
                break
            if not retry_stale_security:
                return activated
            retry_stale_security = False
            latest = load_workspace(workspace, vault_password_file)
            snapshot, failed = _ledger_sync(latest, vault_password_file, node_id, admin)
            if failed:
                return failed
            if target:
                snapshot = _use_target(snapshot, node_id, target)
            if snapshot.fleet.nodes[node_id] != node:
                return activated
            facts, _ = _inspect(admin)
            compiled = compile_node(snapshot, node_id, facts, snapshot.capabilities)
        if activated.status != "persisted_pending":
            return activated if target else _record(snapshot, activated)
        try:
            admin.verify_admin(fresh=True)
            health = OperationResult.model_validate(admin.call("check", {"node_id": node_id}))
            if health.status == "failed_closed" or any(
                item.status == "fail" for item in health.checks
            ):
                return OperationResult.model_validate(admin.call("rollback", request))
            from .probes import verify_release

            observed = verify_release(compiled, directory, snapshot.workspace, admin)
            failed_checks = tuple(check for check in observed if check.status == "fail")
            if failed_checks:
                rollback = OperationResult.model_validate(admin.call("rollback", request))
                return rollback.model_copy(update={"checks": (*rollback.checks, *failed_checks)})
            confirmed = OperationResult.model_validate(admin.call("confirm", request))
            result = confirmed.model_copy(update={"checks": (*health.checks, *observed)})
            if health.status == "pending_external" or any(
                check.status == "pending" for check in observed
            ):
                result = result.model_copy(
                    update={
                        "status": "pending_external",
                        "message": "节点配置已生效，部分外部路径等待验证",
                    }
                )
        except OfflineError, subprocess.TimeoutExpired:
            return _result(
                node_id,
                "persisted_pending",
                "暂时无法确认节点，节点将按本机计时器回滚",
                epoch=activated.security_epoch,
                transaction_id=transaction_id,
                generation=activated.generation,
            )
        except Exception:
            admin.call("rollback", request)
            raise
        if not target:
            _record(snapshot, result)
        if node.backup.enabled and result.status in {"applied", "pending_external"}:
            from .backup import configure_node_backup

            configure_node_backup(snapshot, node_id, admin, directory)
        return result


def _use_target(snapshot, node_id, target):
    fleet = snapshot.fleet.model_copy(update={"nodes": snapshot.fleet.nodes | {node_id: target}})
    digest = hashlib.sha256(
        canonical_json(
            {"previous": snapshot.input_digest, "target": target.model_dump(mode="json")}
        )
    ).hexdigest()
    return snapshot.model_copy(update={"fleet": fleet, "input_digest": digest})


def apply_identity_mutation(
    workspace: Path, vault_password_file: Path | None, mutation: IdentityMutation
):
    results = []
    for node_id in mutation.affected_node_ids:
        try:
            results.append(apply_node(workspace, node_id, vault_password_file=vault_password_file))
        except OfflineError:
            results.append(
                _result(
                    node_id,
                    "persisted_pending",
                    "设备变更已保存，节点重新上线后同步",
                    epoch=max(
                        (
                            e.security_epoch
                            for e in mutation.catalog.revocations
                            if e.node_id == node_id
                        ),
                        default=0,
                    ),
                )
            )
        move = workspace.expanduser().resolve() / "moves" / node_id / "move.json"
        if move.is_file():
            state = json.loads(move.read_bytes())
            if state["state"] in {"prepared", "cutover"}:
                from .models import NodeSpec

                try:
                    results.append(
                        apply_node(
                            workspace,
                            node_id,
                            target=NodeSpec.model_validate(state["target"]),
                            vault_password_file=vault_password_file,
                        )
                    )
                except OfflineError:
                    results.append(
                        _result(node_id, "persisted_pending", "设备变更已保存，等待迁入节点同步")
                    )
    return tuple(results)


def _plan(snapshot, node_id, connection):
    facts, _ = _inspect(connection)
    compiled = compile_node(snapshot, node_id, facts, snapshot.capabilities)
    return compiled, {
        "节点": node_id,
        "撤销纪元": compiled.security_epoch,
        "开放端口": [e.model_dump(mode="json") for e in compiled.exposures],
        "路径": [p.model_dump(mode="json") for p in compiled.paths],
        "服务": [s.unit for s in compiled.services],
        "网络": compiled.network_plan.model_dump(mode="json"),
    }


def _reboot(node_id, connection):
    request = {"node_id": node_id}
    boot_file = "/proc/sys/kernel/random/boot_id"
    before = connection.run(["cat", boot_file], fresh=True).stdout
    scheduled = OperationResult.model_validate(
        connection.call("maintenance", request | {"reboot": True})
    )
    if scheduled.status != "applied":
        return scheduled
    until = time.monotonic() + 300
    while time.monotonic() < until:
        try:
            connection.verify_admin(fresh=True)
            if connection.run(["cat", boot_file], fresh=True).stdout != before:
                health = OperationResult.model_validate(connection.call("check", request))
                if health.status != "failed_closed":
                    if (
                        health.generation != scheduled.generation
                        or health.security_epoch < scheduled.security_epoch
                    ):
                        raise RuntimeError("节点重启后发布或撤销状态不一致")
                    boot_check = CheckResult(
                        name="系统重启", status="pass", detail="启动标识已变更，管理员 SSH 已恢复"
                    )
                    return health.model_copy(update={"checks": (boot_check, *health.checks)})
        except OfflineError, subprocess.TimeoutExpired:
            pass
        time.sleep(3)
    return _result(
        node_id,
        "persisted_pending",
        "已请求重启，300 秒内未完成节点验证",
        generation=scheduled.generation,
        epoch=scheduled.security_epoch,
    )


def _export(snapshot, args):
    from .identity import resolve_id

    device = snapshot.secrets.devices[resolve_id(snapshot.secrets.devices, args.id)]
    if device.status != "active":
        raise ValueError("设备已撤销")
    node = snapshot.fleet.nodes[device.node_id]
    ingress = node.ingress.subscription
    if args.command == "subscription" and not args.content:
        if not ingress.enabled or not device.subscription:
            raise ValueError("设备没有订阅授权")
        if args.profile != "auto" and args.profile not in {v.profile for v in device.variants}:
            raise ValueError("设备未获授权使用该出口配置")
        token = device.subscription.token.get_secret_value()
        content = f"https://{ingress.host}:{ingress.port}/s/{token}.yaml?format={args.format}&profile={args.profile}\n".encode()
    else:
        connection = SSH(snapshot.workspace, node.ssh)
        compiled, _ = _plan(snapshot, device.node_id, connection)
        if args.command == "wireguard":
            from .render.network import render_wireguard_client

            content = render_wireguard_client(compiled, device.id)
        else:
            from .render import render_subscription_set

            profile = (
                "native" if args.profile == "auto" and args.format != "mihomo" else args.profile
            )
            item = next(
                (
                    file
                    for file in render_subscription_set(compiled, device.id)
                    if file.format == args.format
                    and file.profile == profile
                    and file.client_hint == "neutral"
                ),
                None,
            )
            if item is None:
                raise ValueError("设备未获授权使用该出口配置")
            content = item.content
    atomic_write(args.output, content)
    if args.command == "wireguard" and args.qr:
        result = subprocess.run(
            ["qrencode", "-t", "PNG", "-o", "-"], input=content, capture_output=True, check=True
        )
        atomic_write(args.qr, result.stdout)
    return {"导出文件": str(args.output)}


def dispatch_operation(snapshot: WorkspaceSnapshot, args):
    if args.command in {"subscription", "wireguard"}:
        return _export(snapshot, args)
    node = snapshot.fleet.nodes[args.node]
    connection = SSH(snapshot.workspace, node.ssh)
    request = {"node_id": args.node}
    if args.command == "quota":
        request["egress"] = args.egress
        if args.action == "calibrate":
            request.update(
                used_bytes=args.used_bytes,
                cycle_start=args.cycle_start,
                cycle_end=args.cycle_end,
                order_expiry=args.order_expiry,
            )
        return connection.call("quota-" + args.action, request)
    if args.command == "status":
        return OperationResult.model_validate(connection.call("status", request))
    if args.command == "node":
        if args.action == "apply":
            return apply_node(
                snapshot.workspace,
                args.node,
                args.bootstrap,
                vault_password_file=args.vault_password_file,
            )
        if args.action == "inspect":
            if args.tailscale_login_output is not None:
                connection.verify_admin(fresh=True)
                result = connection.call("inspect", request | {"tailscale_login": True})
                url = result["tailscale_login"]
                if not url:
                    raise ValueError("当前没有待完成的 Tailscale 登录链接")
                output = args.tailscale_login_output.expanduser()
                atomic_write(output, (url + "\n").encode())
                return {"Tailscale 登录链接文件": str(output)}
            facts, _ = _inspect(connection)
            return facts.model_dump(mode="json")
        if args.action == "plan":
            _, public = _plan(snapshot, args.node, connection)
            atomic_write(args.output, canonical_json(public))
            return {"部署计划": str(args.output)}
        if args.action == "update":
            return apply_node(
                snapshot.workspace,
                args.node,
                vault_password_file=args.vault_password_file,
                component=args.component,
            )
        if args.action == "rollback":
            result = OperationResult.model_validate(connection.call("rollback", request))
            if result.status == "persisted_pending" and result.transaction_id:
                connection.verify_admin(fresh=True)
                checked = OperationResult.model_validate(connection.call("check", request))
                confirmation = request | {"transaction_id": str(result.transaction_id)}
                if any(item.status == "fail" for item in checked.checks):
                    return OperationResult.model_validate(connection.call("rollback", confirmation))
                confirmed = OperationResult.model_validate(connection.call("confirm", confirmation))
                return _record(snapshot, confirmed)
            return result
        if args.action == "maintenance":
            return _reboot(args.node, connection)
        if args.action == "move":
            from .backup import move

            return move(snapshot, args, connection)
    if args.command == "security":
        snapshot, failure = _ledger_sync(snapshot, args.vault_password_file, args.node, connection)
        return failure or _result(
            args.node,
            "applied",
            "撤销记录已同步",
            epoch=max(
                (e.security_epoch for e in snapshot.secrets.revocations if e.node_id == args.node),
                default=0,
            ),
        )
    if args.command in {"probe", "diagnose"}:
        from . import probes

        return probes.dispatch(snapshot, args, connection)
    if args.command == "backup":
        from .backup import backup

        return backup(snapshot, args, connection)
    raise ValueError("Unknown controller command")
