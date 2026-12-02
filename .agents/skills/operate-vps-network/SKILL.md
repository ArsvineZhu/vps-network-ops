---
name: operate-vps-network
description: 使用 VPS-OPS 构建和验证 IPv4-only 发布，管理设备、Mihomo、小火箭订阅、3X-UI 出站以及独立 UDP 救援。
---

# VPS-OPS 运维

先读[部署指南](../../../docs/DEPLOYMENT.md)与[日常运维](../../../docs/OPERATIONS.md)，沿用已经建立的 SSH 管理会话。控制端的 `vps-ops status` 读取私有工作区的配置和设备授权。节点的 `vps-ops-node.pyz status` 读取生效发布和进程状态。

从控制端构建私有发布并通过现有管理通道传输。用节点 `check --bundle` 验证地址、端口、核心配置和 3X-UI 回环 API。获准切换后应用候选发布，保持原 SSH 会话，通过新管理连接与客户端验证数据路径，再在节点确认发布。故障时检查等待确认状态和服务日志，按部署指南处理回滚。

用控制端的 `device add`、`device export` 和 `device revoke` 管理授权。撤销记录经构建和节点应用后生效。按设备交付订阅及配置，证书私钥、Vault 密码、面板令牌和订阅链接存放在仓库外。GOST 救援使用独立的服务和信任材料。
