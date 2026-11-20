# VPS Network Ops

在 Linux 控制端管理 VPS 主机、个人代理出口和中转。`fleet.yaml` 声明节点与策略，一个加密的 Ansible Vault 保存设备身份、凭据和撤销记录。

控制端运行 Python 3.14、uv 和 OpenSSH。Windows 可在 WSL 中运行。目标为 Ubuntu 24.04、Ubuntu 26.04 或 Debian 13 的 amd64/arm64 虚拟机。

```sh
uv sync --locked --python 3.14
uv run vps-ops init --workspace ~/.local/share/vps-network-ops
uv run vps-ops --help
```

从 [部署指南](docs/DEPLOYMENT.md)开始，选择一份 `examples/` 配置。主机管理、三个 sing-box 协议、原生 WireGuard 和 Tailscale 按节点配置启用。每台客户端设备独立授权，订阅只发放该设备可用的配置，原生 WireGuard 另行导出。

- [日常运维](docs/OPERATIONS.md)说明健康检查、更新、撤销、备份与迁机。
- [系统架构](docs/ARCHITECTURE.md)说明数据路径、权限与事务。
- [开发指南](docs/DEVELOPMENT.md)说明构建和隔离虚拟机验收。
- [源码索引](INDEX.md)列出模块职责。

仓库原创代码采用 [MIT 许可证](LICENSE)。Go SYN 队列组件包含 GPL-3.0 代码，详见[组件说明](system/tcpfp/mirage-syn/README.md)。
