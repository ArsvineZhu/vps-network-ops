# VPS Network Ops 架构

`fleet.yaml` 声明主机、曝光端口、入口、策略和出口。控制端用一个 `secrets.vault.yaml` 保存全部设备凭据和撤销事件。编译器计算每条授权路径、DNS 和所需资源，生成器把结果交给 Ansible 上传至节点。公开报告由专门的投影生成。

```mermaid
flowchart LR
    A[控制端 YAML 和 Vault] --> B[编译与静态发布]
    B --> C[Ansible 搬运]
    C --> D[节点事务与本机回滚]
    D --> E[sing-box 三协议]
    D --> F[内核 WireGuard 与 tailscaled]
    D --> G[Caddy cover 与静态订阅]
    E --> H[直出或已授权上游]
    F --> H
```

sing-box 公共实例处理 VLESS、Hysteria2 和 AnyTLS。原生 WireGuard 和 Tailscale 由内核及官方守护进程处理。原生客户端的 DNS 按登记源进入私有 transit，业务流量按策略使用直出、受控 WireGuard 上游或商业代理。TCP 外观只作用于选定的 IPv4 直出连接，由各自网络空间的 SYN 处理器和 SOCKS helper 完成。双栈策略的 IPv6 TCP 使用同一节点的原生直出。

商业 SOCKS5 或 HTTP CONNECT 出口会在供应商侧建立到目标站点的 TCP 连接。站点看到的 SYN、MSS 和内核 RTT 取自该连接。Alice 的 WAN MTU、Alice 的 WireGuard MTU 和目标站点根据 SYN 的 MSS 推算的 MTU 分属不同链路。公开商业代理路径使用 TCP，DNS 通过该出口的 DoH 转发。

私有 transit 使用 `NET_RAW` 建立透明套接字，并用 `NET_BIND_SERVICE` 从 UDP 53 回复原生客户端。受控 WireGuard 上游对外层握手使用指定的本地 UDP 端口，与应用流量的出口限制分开。

cover 和订阅各用自己的 Caddy 进程和 Unix 管理套接字。订阅令牌对应精确 URL，内容按设备 UUID 保存。客户端请求参数和 User-Agent 只选择现有授权内容。ACME 凭据由独立证书服务持有，节点只接收所需密钥。

宿主机管理系统默认防火墙、网卡和转发开关。VPN 更新使用专用 nftables 表、协议接口、路由表和命名空间，仅对 VPN 接口、出站服务与管理 SSH 端口应用规则。独立 Web 平台管理自己的站点、Tunnel、服务用户与资源。

VPN 服务运行在 `vps-network.slice`，有独立的内存和任务上限。Web 平台使用自己的 slice、进程、规则表和证书。共用主机重启、物理链路及磁盘维护由宿主机统筹。

节点事务负责项目自有 nft 表、策略路由和服务切换。激活先记录 pending 并启动 300 秒本机回滚计时器，控制端使用新管理员会话验证后确认。撤销事件写入独立账本，再过滤当前或回退发布；轮换订阅只撤销旧 URL，整台设备撤销则移除协议认证、原生 VPN 来源和订阅。
