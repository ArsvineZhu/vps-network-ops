# vps-ops 命令

在 Linux 或 WSL 中运行 `uv run vps-ops --help`。各子命令支持自己的 `--help`。公共参数 `--workspace` 指定工作区，`--vault-password-file` 指定 Vault 密码文件，`--json` 输出可供脚本读取的公开字段。

| 操作           | 命令                                                               |
| -------------- | ------------------------------------------------------------------ |
| 建立工作区     | `init`、`validate`                                                 |
| 管理身份       | `principal add/revoke`、`device add/list/show/rotate-token/revoke` |
| 登记原生入口   | `device wireguard`、`device tailscale`                             |
| 导出客户端材料 | `subscription export`、`wireguard export`                          |
| 设置可选出口   | `subscription exits DEVICE [ALTERNATE ...]`                        |
| 部署及维护     | `node inspect/plan/apply/update/rollback/maintenance`              |
| 检查及诊断     | `status`、`probe egress`、`diagnose`                               |
| 同步撤销       | `security sync`                                                    |
| 备份和迁机     | `backup create/restore`、`node move prepare/cutover/retire`        |

返回码 0 表示完成，2 表示参数或配置错误，3 表示失败后已回退或关闭数据面，4 表示已保存但待生效或等待外部授权，5 表示有操作正在进行，1 表示其他运行错误。

## 按业务选择出口

在同一个节点创建使用不同出站策略的设备，并指定同一个所有者。将另一个设备加入已有 Mihomo 订阅，然后应用节点配置。

```sh
uv run vps-ops subscription exits "My VPS" "My Relay"
uv run vps-ops node apply edge
```

刷新 `profile=auto` 订阅后，Clash 的每个业务组都可独立选择 `VPS` 或 `Chain · 名称`。选 `Nodes` 时跟随通用节点选择。链式出口显示商业出口设置中的 `label`，未设置时显示出口 ID。用相同命令带多个设备可加入多个出口，只提供主设备则清空备用出口。显式外观订阅和 Shadowrocket 继续使用主设备授权。

从[部署指南](DEPLOYMENT.md)开始配置节点与设备。现有节点的维护和恢复见[日常运维](OPERATIONS.md)。
