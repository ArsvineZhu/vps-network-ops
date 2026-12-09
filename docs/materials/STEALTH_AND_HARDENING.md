# 隐蔽性、分流隐私与主机加固

本手册记录 VPN Hop 在传输性能、抗主动探测与流量识别、CleanIP 等隐私检测一致性，以及与个人 Web 服务同机部署隔离方面的设计与验证基线。所有内核、防火墙与协议配置均由仓库代码生成，迁移至新 VPS 时可直接复现。

## 传输层与抗审查设计

| 入口与链路     | 协议与特性                                              | 对应代码位置                                  |
| -------------- | ------------------------------------------------------- | --------------------------------------------- |
| 机场中转主线   | AnyTLS + IP 证书 + 服务端入站 TFO；机场域名经直连 DoH   | `hop.py`、`subscriptions.py`                  |
| 直连低延迟高通 | Hysteria2 + Salamander 混淆 + BBR + 16 MiB 套接字缓冲   | `hop_config.py`、`hop.py`、`appearance.py`    |
| 直连 TCP 备线  | VLESS + REALITY（Cloudflare）+ `xtls-rprx-vision` + TFO | `hop.py`、`subscriptions.py`                  |
| 订阅与探针服务 | Caddy 隐藏 `Server` 响应头，探针与规则挂在 `/r/<令牌>/` | `hop.py`、`hop_config.py`、`subscriptions.py` |

1. **机场入口域名解析**：Mihomo 的 `proxy-server-nameserver` 使用 `https://223.5.5.5/dns-query#DIRECT`，使境内/境外分域调度域名按本地出口返回境内边缘入口，避免落到海外转发 IP。
2. **Hysteria2 混淆**：`hop_config.py` 为每个实例生成独立随机 `hy2_obfs` 密钥，同时写入服务端与 Mihomo / Shadowrocket 客户端订阅，隐藏 QUIC 特征包头并由核心静默丢弃未认证探测包。
3. **VLESS REALITY Vision**：入站用户与客户端节点统一启用 `xtls-rprx-vision`，消除内层 TLS 二次加密开销并平抑包长分布特征；AnyTLS 与 VLESS 入站开启 `tcp_fast_open`，直出出站不开启 TFO 以维持目标系统 TCP SYN 指纹。
4. **Caddy 探针隐身**：订阅端口剥离 `Server` 响应头并添加 `X-Robots-Tag: noindex, nofollow`；`/ping` 与 `/rules/*` 移至随机 `assets_token` 路径下，未授权访问根目录或公开路径统一返回空体 `404`。

## 分流隐私与 CleanIP.io 一致性

1. **规则顺序与本地回环隔离**：`loyal-proxy` 与 `PROXY_DIAGNOSTIC_DOMAINS`（含 `cleanip.io`、`browserleaks.com`、`tls.peet.ws` 等）排在 `geoip-cn` 之前，避免 `fake-ip` 模式下为检查未知域名预先发起远程 DNS 查询。
2. **STUN / WebRTC 归属**：`STUN_HOSTS`（`stun.l.google.com` 等）固定路由至 `Proxy`，防止经 `Google` 组的商业 ISP 出口或直连导致浏览器探测 IP 与主网页出口不一致。
3. **TCP 指纹外观**：直出通道继续由策略路由表（`7301`–`7303`）与 `vps-hop-syn` 塑造 Windows / iOS / Linux 初始 SYN（TTL、窗口、窗口缩放、选项顺序、时间戳与 ECN）。`appearance.py` 保留 `net.ipv4.tcp_rmem = 4096 262144 33554432`，以维持窗口缩放上限与真实设备栈一致。
4. **IPv6 防泄漏**：客户端保持 `ipv6: false` 与首条 `IP-CIDR6,::/0,REJECT,no-resolve`，本地不泄露物理网卡 IPv6。

## 主机安全与同机 Web 服务隔离

| 加固层       | 配置内容                                                                                        | 持久化方式                                           |
| ------------ | ----------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| 进程出向隔离 | `vps-hop-relay` 与 `vps-hop-sub` 禁止连接回环、私网 RFC1918/ULA                                 | `hop.py` 生成 `vps-hop.nft`                          |
| 入站防火墙   | 仅放行 22（IPv4/IPv6 限速 `6/min`）、80、VLESS、AnyTLS、HY2、Caddy                              | `hop.py` 生成 + `vps-hop-ingress.service`            |
| SSH 守护进程 | 禁止密码/键盘交互/X11/Agent 转发，`MaxAuthTries 3`，`LoginGraceTime 30`                         | `hop.py` 生成 + `60-vps-hop-hardening.conf`          |
| 内核参数     | BBR、`fq`、16 MiB 缓冲、关闭 `tcp_slow_start_after_idle`、松散 `rp_filter=2`、`kptr_restrict=2` | `appearance.py` 写入 `/etc/sysctl.d/90-vps-hop.conf` |
| 安全补丁     | 安装 `unattended-upgrades`，关闭自动重启避免影响同机 Web                                        | `harden-host` 写入 `51vps-hop-unattended`            |

反向路由检查使用松散模式 `rp_filter = 2`，保证 `SO_MARK` 策略路由表与非对称路径不被内核误丢包。出向隔离与同机 Web 服务的 `arsvine_web` 表正交叠加，即使代理层收到针对 `127.0.0.1` 的请求也会被内核直接拒绝，无法触达本机 PostgreSQL、Valkey 与内部网关端口。

## 迁移与验收检查

部署到新 VPS 后，按以下项目核对结果：

1. 运行 `sudo vps-hop-node.pyz status`，确认 `vps-hop-network`、`vps-hop-syn`、`vps-hop-relay`、`vps-hop-subscriptions` 与 `vps-hop-cert-sync.path` 均为 `active`，且 `systemctl is-active vps-hop-ingress` 为 `active`。
2. 在 VPS 验证孤立测试：`runuser -u vps-hop-relay -s /bin/sh -- python3 -c "import socket; socket.create_connection(('127.0.0.1', 5432), 2)"` 必须返回连接被拒绝。
3. 在外部网络请求 `https://<VPS_IP>:<订阅端口>/` 与 `/ping`，应返回 `404` 且不包含 `Server` 响应头；向 HY2 UDP 端口发送原始报文应静默超时无响应。
4. 经 Windows 节点访问 `tls.peet.ws` 与 `edns.ip-api.com`，确认 TCP SYN 选项顺序为 `mss,nop,wscale,nop,nop,sackOK`、窗口 `64240`、缩放 `8`、无时间戳与 ECN，且 DNS 出口不含国内解析器。
