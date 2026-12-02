# 日常运维

控制端的 `status` 读取私有工作区中的节点配置、IPv6 出站状态、HY2 后端和设备的授权状态。在节点运行 `status` 查看 `active_release`、`awaiting_confirmation` 和 `business_ready`。进程状态正常后，再用设备实测订阅、入口和到目标站的流量。

```sh
uv run vps-ops --workspace "$W" --vault-password-file "$P" status
sudo vps-ops-node.pyz status
sudo journalctl -u vps-ops-network -u vps-ops-mihomo -u vps-ops-caddy --since '15 min ago'
```

使用官方 HY2 时，认证错误和监听错误分别查看 `vps-ops-hy2-auth` 与 `vps-ops-hysteria`。面板管理的是 Xray 配置，Xray 模板同步和核心运行日志由 `x-ui` 提供。

## 撤销、确认和回滚

```sh
uv run vps-ops --workspace "$W" --vault-password-file "$P" device revoke laptop
uv run vps-ops --workspace "$W" --vault-password-file "$P" build --output "$W/revoked-release"
```

将新发布传到节点，按[部署流程](DEPLOYMENT.md)检查、应用与确认。应用后，下线该设备的订阅和入口认证，并按出站标记切断流量。节点保存已知撤销记录，回滚只会启用仍包含这些撤销项的发布。

`sudo vps-ops-node.pyz rollback` 处理等待确认的发布。节点默认在 300 秒后自动回滚。如果节点在确认前重启，业务服务会等待管理员从独立管理通道处理。查看节点状态后，以新 SSH 登录和数据路径实测为准。

备份时保存私有工作区的 `fleet.yaml`、`secrets.vault.yaml` 和 TLS 材料，单独保管 Vault 密码。独立救援凭据和管理 SSH 主机公钥按实际管理范围保管。
