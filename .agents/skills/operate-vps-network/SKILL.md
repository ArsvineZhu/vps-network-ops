---
name: operate-vps-network
description: 构建和运维 VPN Hop、管理设备订阅和外观、验证直出与商业出口。
---

# VPN Hop 运维

先读[部署与运维](../../../docs/DEPLOYMENT.md)和[系统架构](../../../docs/ARCHITECTURE.md)。

- `vps-ops package` 构建 Linux 运行时和节点命令，`vps-ops build` 从私有 Hop 清单生成发布和客户端订阅。
- 节点用 `vps-hop-node.pyz check`、`apply`、`confirm`、`rollback`、`status` 管理。
- 生产凭据保存在仓库外。远程操作复用现有 SSH 会话。发布后通过独立连接核对订阅、直出和商业出口。
