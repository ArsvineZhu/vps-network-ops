# 日常运维

## 状态检查

```sh
uv run vps-ops --workspace "$W" --vault-password-file "$P" status
sudo vps-ops-node.pyz status
sudo vps-ops-node.pyz hop status
```

边缘节点日志查看 `vps-ops-network`、`vps-ops-syn`、`vps-ops-mihomo`、`vps-ops-caddy` 和 `x-ui`。中转跳板日志查看 `vps-hop-network`、`vps-hop-syn`、`vps-hop-relay` 和 `vps-hop-subscriptions`。

## 撤销、确认和回滚

边缘节点撤销设备后重新构建并发布，旧凭据和订阅随发布下线，节点记录已撤销标记并在回滚时拒绝恢复已撤销设备：

```sh
uv run vps-ops --workspace "$W" --vault-password-file "$P" device revoke laptop
uv run vps-ops --workspace "$W" --vault-password-file "$P" build --output "$W/revoked-release"
```

边缘节点与中转跳板应用候选发布后都默认挂起 300 秒回滚计时器。经独立 SSH 会话与实际代理流量验证后运行 `confirm` 或 `hop confirm`；需要立即退回上一版本时运行 `rollback` 或 `hop rollback`。
