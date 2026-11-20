---
name: operate-vps-network
description: 使用 Linux 控制端管理 VPS 主机、sing-box 代理、WireGuard、Tailscale、静态订阅与受控上游。
---

# VPS 网络运维

先读[部署指南](../../../docs/DEPLOYMENT.md)和[日常运维](../../../docs/OPERATIONS.md)。在私有工作区使用 `vps-ops status NODE` 和 `node inspect NODE` 检查实际服务及主机事实。沿用现有 OpenSSH 会话和工作区主机公钥。秘密及客户端文件保存在工作区外部的私有目录或其 `exports/` 中。

配置由 `fleet.yaml` 和一个 `secrets.vault.yaml` 管理。新增设备、绑定原生入口、轮换 token 和撤销都在控制端执行。部署由 `node apply` 生成发布、检查并上传。管理员 SSH 与本机回滚启用后才更改网络；失联时由节点自动恢复。

变更后运行实际路径检查。真实协议测试要求证书及 cover 已就绪。外部 Tailnet 和供应商授权完成后再确认相关路径，详细数据路径见[系统架构](../../../docs/ARCHITECTURE.md)。
