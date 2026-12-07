# VPN Hop

个人 VPN 中转跳板。sing-box 接收 AnyTLS、Hysteria2 和 VLESS REALITY，按设备认证映射到本机双栈直出或固定 SOCKS5 出口。Windows 和 iOS 直出的 TCP 握手由 Go 程序调整，数据传输走 sing-box 和 Linux 内核。Caddy 发布每台设备的私有订阅和公共规则。

- [部署与运维](docs/DEPLOYMENT.md) · 构建、独立应用、确认、回滚、同机网站
- [客户端使用](docs/USAGE.md) · Mihomo、小火箭和中转测速
- [规则与分组](docs/RULES.md) · 应用分流和规则快照
- [系统架构](docs/ARCHITECTURE.md) · 流量路径和 TCP 参数
- [开发指南](docs/DEVELOPMENT.md) · 本地构建、性能与隔离验收

原创代码使用 MIT，第三方规则的许可随资产保存在 `src/vps_ops/assets/rules`。
