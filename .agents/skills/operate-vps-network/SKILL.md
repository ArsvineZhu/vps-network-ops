---
name: operate-vps-network
description: 使用 VPS-OPS 构建和部署边缘节点与中转跳板，管理设备、TCP 外观、订阅以及独立 UDP 救援。
---

# VPS-OPS 运维

先读[部署指南](../../../docs/DEPLOYMENT.md)与[日常运维](../../../docs/OPERATIONS.md)，保持并复用已有 SSH 会话。

- 边缘节点：`vps-ops build` 生成发布，节点用 `vps-ops-node.pyz check`、`apply`、`confirm`、`status` 管理。
- 中转跳板：`vps-ops hop build` 生成发布，节点用 `vps-ops-node.pyz hop apply`、`confirm`、`status` 管理。
- 运行时与节点打包：`vps-ops package-node` 与 `vps-ops package-runtime --kind edge|hop`。

两种节点都提供客户端可选的 `Windows`、`iOS`、`Linux` TCP 外观。所有私钥、密码、面板令牌和订阅链接存放在仓库外。切换发布后通过新 SSH 登录与实际数据路径确认，再执行 `confirm`。
