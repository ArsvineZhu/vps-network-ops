# VPS-OPS

个人 IPv4-only VPS 的部署和运维工具，支持两种节点形态：

- **边缘节点**：Mihomo 接收 HY2 与 VLESS REALITY，Caddy 接收 VLESS XHTTP 与设备订阅，3X-UI 托管的 Xray 负责按设备出站，可选 OpenVPN 原包转发和独立 GOST UDP 救援。
- **中转跳板**：sing-box 接收 VLESS REALITY 并分流至本机直出与商业 SOCKS5 出口，Caddy 提供短期 IP 证书的私有订阅与规则，节点应用器同时维护宿主机防火墙、内核参数与自动安全更新。

两种形态的直出路径都支持客户端按需选择 `Windows`、`iOS`、`Linux` 三种 TCP 设备外观。控制端使用 Python 3.14 和 uv，节点使用 Python 3.12+ 标准库打包的 `vps-ops-node.pyz`。

| 我要做什么               | 操作入口                         |
| ------------------------ | -------------------------------- |
| 创建设备、构建和发布     | [部署指南](docs/DEPLOYMENT.md)   |
| 导入订阅或导出本地配置   | [客户端使用](docs/USAGE.md)      |
| 选择分组、刷新规则       | [规则与分组](docs/RULES.md)      |
| 检查服务、撤销设备或回滚 | [日常运维](docs/OPERATIONS.md)   |
| 理解业务和管理的数据路径 | [系统架构](docs/ARCHITECTURE.md) |
| 选择 TCP 外观或原包转发  | [出口配置与测量](docs/EGRESS.md) |
| 本地开发和隔离验收       | [开发指南](docs/DEVELOPMENT.md)  |

源码职责见 [INDEX.md](INDEX.md)。原创代码使用 MIT，规则资产许可随数据保存在 `src/vps_ops/assets/rules`。
