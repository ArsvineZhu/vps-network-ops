# VPS-OPS

个人 IPv4-only VPS 的部署和运维工具。Mihomo 接收 HY2 与 VLESS + RAW + REALITY，Caddy 接收 VLESS + XHTTP + TLS 并经 h2c 转发到 Mihomo。3X-UI 托管的 Xray 负责按设备出站。Caddy 还提供按设备授权的订阅和规则文件。

控制端使用 Linux 或 WSL、Python 3.14 和 uv。Ubuntu 24.04 节点使用基于 Python 3.12 标准库的独立应用器。客户端支持 Mihomo 和小火箭。独立 GOST UDP 救援可按需部署。

| 我要做什么                 | 操作入口                         |
| -------------------------- | -------------------------------- |
| 创建设备、构建和发布       | [部署指南](docs/DEPLOYMENT.md)   |
| 导入订阅或导出本地配置     | [客户端使用](docs/USAGE.md)      |
| 选择分组、刷新规则         | [规则与分组](docs/RULES.md)      |
| 检查服务、撤销设备或回滚   | [日常运维](docs/OPERATIONS.md)   |
| 理解业务和管理的数据路径   | [系统架构](docs/ARCHITECTURE.md) |
| 校准设备出口或启用原包转发 | [出口配置与测量](docs/EGRESS.md) |
| 本地开发和隔离验收         | [开发指南](docs/DEVELOPMENT.md)  |

源码职责参见 [INDEX.md](INDEX.md)。原创代码使用 MIT。规则数据的许可随资产存放在 `src/vps_ops/assets/rules`。
