# VPS-OPS 数据路径

## 边缘节点

一份 `fleet.yaml` 声明节点地址、TLS 身份、管理端口和已验证业务端口。私有 Ansible Vault 保存每台设备在三种 TCP 外观下的独立凭据、订阅令牌和 OpenVPN 证书。

Mihomo 的 HY2 与 RAW 监听公网 IPv4，XHTTP 只监听回环，由 Caddy 经 h2c 转入。每条认证身份映射到专属本机 SOCKS5 和 Xray 出站，Xray 为出站套接字打上包含外观位与设备号的 `SO_MARK`。nftables 管理专用表 `inet vps_ops`，负责 HY2 端口池重定向、撤销阻断、IPv6 拒绝以及将 Windows 与 iOS 外观的初始 SYN 送入 NFQUEUE。

3X-UI 通过回环 API 接收归属 VPS-OPS 的 Xray 模板项。Caddy 静态发布独立设备订阅和公共规则资产。节点应用器使用 300 秒定时回滚保护发布切换。

## 中转跳板

一份私有 `hop.yaml` 与生成的 `state.json` 描述 AnyTLS、Hysteria2 和 VLESS REALITY 三协议入口、本机直出外观与固定商业 SOCKS5 出口。sing-box 按认证用户把流量路由到带外观标记的直出出站或商业出口，商业出口不支持 UDP 时拒绝对应 UDP。Caddy 使用 Let's Encrypt 短期 IP 证书经 HTTP-01 维护私有订阅、规则与 `/ping` 测速端点，`vps-hop-cert-sync.path` 在证书续期后自动同步给 sing-box。

节点应用器 `vps-ops-node.pyz hop apply` 在同一事务中写入宿主机防火墙 `table inet vps_hop`、SSH 与 BBR/连接池内核参数、自动安全更新、策略路由、SYN 队列守护进程以及受沙箱约束的 sing-box 与 Caddy 单元，并启用定时回滚。Mihomo 客户端节点统一经 `Alice-Transit`（默认 `DIRECT`）出站，可通过本地 1 行 URL 覆写接入任意机场并按 `/ping` 延迟自动选路。

## TCP 外观与原包模式

直出连接通过 `SO_MARK` 命中独立策略路由表，由路由指标决定 TTL、窗口缩放和 ECN 协商，NFQUEUE 守护进程仅重排初始 IPv4 SYN 选项并按需调整 iOS 的初始窗口值。客户端订阅将 `Windows`、`iOS`、`Linux` 作为同级可选节点放出，以设备自身系统作为默认第一项。详见[出口配置与测量](EGRESS.md)。

原包模式由 OpenVPN 接收客户端原始 IPv4 包并做 SNAT 转发。UDP 救援使用独立的 GOST QUIC 通道与回环 OpenSSH，不参与业务回滚。
