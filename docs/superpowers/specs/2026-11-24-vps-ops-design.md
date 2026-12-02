# VPS-OPS 架构设计

VPS-OPS 面向个人管理的 Ubuntu 24.04 VPS 和 Windows、iPhone、Android 设备。Lisahost 的资源基线为 1 vCPU、1 GB 内存，只有公网 IPv4。业务入口采用 Mihomo，按设备出站采用 3X-UI 托管的 Xray。配置、规则和凭据由一份设备清单生成。SSH、UDP 救援和供应商控制台组成独立管理路径。保留原始 IP 包的模式由 OpenVPN 和 Linux 转发提供。

## 部署模型

```mermaid
flowchart LR
  Client["Windows / iPhone / Android"]
  Caddy["Caddy · HTTPS / H2"]
  Mihomo["Mihomo · HY2 / RAW / XHTTP"]
  Xray["Xray · 按设备出站"]
  OV["OpenVPN · 原包转发"]
  Kernel["Linux 路由与转发"]
  Internet["IPv4 互联网"]
  Relay["独立的受控 IPv6 网关"]
  IPv6["IPv6 互联网"]
  Client -->|"HY2 / RAW"| Mihomo
  Client -->|"XHTTP / H2"| Caddy -->|"h2c · 回环"| Mihomo
  Mihomo -->|"按设备 SOCKS5 · TCP / UDP"| Xray --> Kernel
  Client -->|"原包模式"| OV --> Kernel
  Kernel --> Internet
  Kernel -->|"IPv4 承载的 IPv6 路由隧道"| Relay --> IPv6
```

| 端点                                | 服务与职责                                                                                                     |
| ----------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| VPS 公网 IPv4 上的 HY2 UDP 端口池   | 默认由一个 Mihomo 监听器接收。固定端口节点和支持跳端口的节点共用设备身份与出口。                               |
| VPS 公网 IPv4 上的 RAW TCP 端口     | Mihomo VLESS + RAW + REALITY。                                                                                 |
| VPS 公网 IPv4 上的 XHTTP TCP 端口   | Caddy 终止 TLS，正常网站与 XHTTP 路由共存。XHTTP 经回环 h2c 到 Mihomo。                                        |
| 管理域名（如 `admin.example.test`） | Cloudflare Access 验证账户，Tunnel 转到 3X-UI 的回环监听。此路径用于管理员访问面板。                           |
| 订阅域名（如 `sub.example.test`）   | DNS-only 记录，Caddy 提供 HTTPS 订阅和规则。客户端通过正式发布的端口访问。HY2 和 XHTTP 可共用这个 TLS 证书名。 |
| 独立管理与救援端点                  | OpenSSH、固定目标的 GOST QUIC 和供应商 VNC。                                                                   |
| 独立原包端点                        | OpenVPN TUN/UDP，由用户在设备上主动选择。                                                                      |

Mihomo v1.19.34 的服务端实现支持这三条入口，XHTTP 有回环明文 HTTP/2 功能。Xray 保留 `freedom`、按连接标记和 socket 参数能力。Mihomo 对 Xray v26.7.11 及更新版本的 REALITY 兼容性已有明确警告，因此 RAW 使用 Mihomo 服务端。官方 HY2 保留为同入口可切换的实现，用于吞吐对照和按认证 ID 踢出会话的场景。它接管同一组公网 UDP 端口、TLS 身份和设备出口映射。两套 HY2 实现共用节点定义和认证材料，同一实际监听端口只有一个所有者。现有 Xray v26.10.21 及 v26.11.9 均早于上游的 HY2 Brutal 协商修正。 [Mihomo XHTTP 服务端源码](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/listener/sing_vless/server.go#L200-L255) · [Mihomo HY2 入站](https://wiki.metacubex.one/en/config/inbound/listeners/hysteria2/) · [REALITY 兼容说明](https://wiki.metacubex.one/en/config/proxies/tls/#reality-opts) · [Xray Brutal 修正](https://github.com/XTLS/Xray-core/commit/f082058590037e5c5363fd67017addbd2a3aecf3)

## 管理与救援

- 日常使用独立的 OpenSSH TCP 入口，由专用管理员账户持有 ED25519 密钥和所需 sudo 权限。为不同 TCP 可达性准备独立常用和备用端口。新增或收紧规则时，先用新连接实测登录和 sudo，再确认配置。当前管理端口、主机公钥和登录方式以现场读取为准。
- UDP 救援使用独立的 GOST QUIC 服务，双向 TLS，且只转发到回环上的 `sshd-rescue`。救援 sshd 有单独配置与授权公钥。救援客户端固定 VPS IP、UDP 端口、CA、服务端名和 SSH 主机公钥。救援材料离线保管，服务端证书和客户端证书由独立 CA 管理。 [GOST QUIC](https://v3.gost.run/en/tutorials/protocols/quic/)
- 供应商控制台处理主机网络和系统启动故障。管理服务位于独立 systemd slice。业务发布只修改项目拥有的 nftables 表、路由和业务服务，管理规则由宿主机持有。验收要在业务服务全停的情况下建立新 SSH 和新 UDP 救援连接。

## IPv4 承载与 IPv6 出站

Lisahost 直接提供 IPv4 出口。IPv6 采用一台独立、明确授权且具有公网 IPv6 路由的网关。Lisahost 用独立的站点间 OpenVPN UDP 实例经 IPv4 连接它。网关作为转发路由器，把一个公网 `/128` 和原包客户端使用的公网 `/64` 路由给 Lisahost，并为二者提供 IPv6 默认出口。站点间链路使用单独的身份、隧道接口与路由，控制流量走 Lisahost 的原有 IPv4 默认路由。IPv6 公网来源属于网关实际路由的前缀。 [OpenVPN 路由与 DCO](https://community.openvpn.net/DataChannelOffload/Routing)

| 流量          | 出口与约束                                                                                                                       |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| 应用代理 IPv4 | Xray 在 Lisahost 发起公网连接，源为 Lisahost 公网 IPv4。                                                                         |
| 应用代理 IPv6 | Xray 在 Lisahost 发起 IPv6 连接，使用路由给它的 `/128`，经专用 IPv6 路由表转发到网关。网关继续三层转发。                         |
| 原包 IPv4     | 客户端 OpenVPN 接口进入 Linux 转发，由 Lisahost 按授权设备做 IPv4 NAT。                                                          |
| 原包 IPv6     | 客户端从公网 `/64` 获取固定地址，Lisahost 和网关双向路由该前缀。网关校验源前缀，Lisahost 将每个设备源地址绑定到自己的 VPN 身份。 |

双栈启用条件包括网关允许转发该前缀、回程实测可达、ICMPv6 Packet Too Big 能到达发送端、IPv6 专用路由独立于管理与 IPv4 出口。专用路由表保留拒绝兜底，隧道断开时管理连接和 IPv4 正常运行，IPv6 业务失败。初始状态为 `ipv6.egress = unavailable`。TUN 活跃时，客户端接管 IPv6 路由，可以查询 AAAA，IPv6 目标由代理路径拒绝。状态显示 `IPv4 可用 / IPv6 上游未配置或不可用`，双栈配置进入可用状态以出站实测为准。

这个 IPv6 选择增加了一个外部路由依赖和一段路径。在两种模式中分别测额外时延、PMTU 和吞吐。IPv6 服务健康检查使用 IPv6-only TCP、UDP 和 HTTP/3 接收端。Lisahost 的网络接口显示绑定地址，只作为路由检查的一部分。

## 入口、端口与证书

### 端口和探测

控制端从 IANA 动态端口范围中用系统随机源抽候选。检查宿主机监听、内核临时端口范围、已登记端口、供应商限制和现有业务占用。优先选临时范围之外的高位端口。与临时范围重叠的端口须由管理员显式保留，保留列表与已有系统配置合并。端口一旦分配，写入清单并持久保留。 [IANA 端口范围](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml) · [Linux 端口保留](https://docs.kernel.org/networking/ip-sysctl.html)

- HY2 保留一个主监听，发布 4～8 个实际测通的 UDP 端口。nftables 将同一池映射到主监听，兼容的客户端可以跳端口，同时发布池内固定端口配置。当前测坏的端口退出本网络的可用集合，重新纳入以实测为准。手机端按实际应用版本验证导入和跨端口迁移。 [HY2 端口跳跃](https://v2.hysteria.network/docs/advanced/Port-Hopping/)
- RAW 与 XHTTP 各保留经过实测的主、备用 TCP 端口。轮换时发布通过探测的新端口，保留旧端口供已分发配置与现有连接排空，再按清单撤下。已有 TCP 会话留在原五元组内。
- 探测记录网络、地址族、协议、端口、搜集时间和到达阶段。UDP 测双向小包、接近 QUIC Initial 大小的报文、真实握手和持续传输。TCP 区分 SYN、SYN-ACK、最后 ACK、TLS 或 REALITY 握手、认证成功和实际转发。Windows 基线探测绑定物理接口。移动设备分别测 WLAN 与蜂窝。`443` 和 `8443` 作为观测对照，历史可达结果不直接用于发布端口。

### TLS 与 REALITY

HY2 和 XHTTP 使用订阅域名的公开可信证书。ACME DNS-01 在控制端用限域凭据签发与续期，向 VPS 发布所需证书和私钥。业务客户端连接 VPS 字面量 IPv4，并显式配置与证书一致的 SNI。XHTTP 的 HTTP Host 与 Caddy 网站配置一致。Caddy 以 H2 转发 XHTTP 请求，保留流式上传与响应，限制业务路径之外的入口。 [ACME DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge) · [Caddy reverse_proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)

RAW REALITY 的候选目标从 VPS 所在线路度量。候选需要有预期的域名与证书、TLS 1.3/H2、能从 VPS 稳定访问，并与实际发出的 ClientHello 协商。记录直连目标的首部握手特征、往返、失败行为以及 Windows、Android 和小火箭的验证结果，再写入主、备选。没有满足这些条件的目标时，该 RAW 入口保持不可用。保留 TLS 证书验证，监视目标与证书变动。 [REALITY 配置](https://xtls.github.io/en/config/transports/reality.html)

### 传输和吞吐

实时 UDP 与会议组优先 HY2。RAW 与 XHTTP 可承载 UDP，它们的 TCP 外层存在重传等待。XHTTP 公网固定 TLS/H2，后端 h2c，服务端使用经过验证的模式。传输复用限额与节点一起发布，并按客户端能力验证。VLESS 的 UDP 使用两端一致的 XUDP，验收包含 UDP/443 和 QUIC。 [Mihomo VLESS](https://wiki.metacubex.one/en/config/proxies/vless/) · [Mihomo XHTTP](https://wiki.metacubex.one/en/config/proxies/transport/#xhttp)

HY2 提供自动拥塞控制与固定 WLAN 带宽两种配置，固定配置的发送档位由持续裸链路测量决定。先前约 146／149 Mbps、293 ms 的短测用于选负载档位。默认保持核心的正常 PMTU 发现和接收窗口，按实测单流 BDP 与 RSS 决定是否调节。Linux TCP 拥塞控制只作用于 Linux TCP 连接，HY2 在 QUIC 层选自己的控制方式。在相同公网地址、端口、设备和接收端对照 Mihomo 和官方 HY2。官方实现若能持续达到更高有效吞吐，或必须使用其按设备会话 API，则由清单切换 HY2 的实现。 [HY2 性能配置](https://v2.hysteria.network/docs/advanced/Performance/)

## 设备身份、共享出口与原包模式

每台设备有稳定的不含个人信息的 `device_id`。HY2 的认证 ID、Mihomo VLESS 用户名、本机 SOCKS5 入口和 Xray `freedom` 出站标签均从该 ID 派生。认证记录按 `device_id` 与 `entry_id` 唯一标识，RAW 和 XHTTP 可以同时授权并单独撤销。协议凭据独立随机生成。

每设备一条只监听回环且带密码认证的 SOCKS5 入口，启用 TCP 和 UDP。这个本机凭据由调用它的代理服务持有。Mihomo 按 `IN-USER` 映射，官方 HY2 按 `auth.id` 映射。两种 HY2 实现使用完全相同的客户端认证字符串。Mihomo 的 `users` 将该字符串映射到设备 ID；官方模式用回环 HTTP 认证读取同一份授权快照，接受后返回同一个 `id`。Xray 按 `inboundTag` 选择设备出站及允许的地址族。未知、停用和未匹配身份统一拒绝。 [Mihomo 路由规则](https://wiki.metacubex.one/en/config/rules/) · [官方 HY2 认证和出站](https://v2.hysteria.network/docs/advanced/Full-Server-Config/#authentication) · [Xray SOCKS 入站](https://xtls.github.io/en/config/inbounds/socks.html) · [Xray 路由](https://xtls.github.io/en/config/routing.html)

### 出站 TCP 行为

默认先使用原生 Linux 出口。设备需要指定 TCP 外观时，在 Xray `freedom` 出站设置 socket mark、合适的 `TCP_WINDOW_CLAMP` 和经测量的 MSS 上限。按实际系统生成的 WS 和接收缓冲状态核验窗口缩放。保持 Linux 自动接收缓冲调优，避免固定 `SO_RCVBUF` 锁死窗口。nftables 按设备 mark 设置连接级 TTL／Hop Limit，必要时在对应路由启用 ECN。MSS 以出口 PMTU 为准，目标端测到的值与本地 TUN MTU 分开记录。 [Xray socket 参数](https://xtls.github.io/en/config/transports/sockopt.html) · [TCP 窗口缩放与时间戳](https://www.rfc-editor.org/rfc/rfc7323.html)

设备样本若观测到 iOS WS=6、Windows WS=8，则先测 `65535 × 2^WS` 对应的 clamp 4194240、16776960。Android 以真机样本为准。每个候选值需要通过当前内核的 SYN／SYN-ACK 和持续接收窗口实测。IPv4 的 DF、IPID、ECN 及 IPv6 的 flow label 单独记录。保留内核对 IPv4 分片及 IPv6 flow label 的正常处理。 [Linux TCP 初始窗口逻辑](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/tcp_output.c) · [IPv4 ID 语义](https://www.rfc-editor.org/rfc/rfc6864.html)

TCP 外观处理器采用 `libnetfilter_queue` 的标准队列接口和成熟报文解析库。队列限定为指定 mark 的主动 SYN 和重传。重排 TCP 选项，按设备基准收窄初始窗口，必要时在握手里去除时间戳。保留内核协商后的 WS、MSS、分片语义和后续 ACK/data 行为。修改报文长度时重算相应校验和，未知报文按配置丢弃并计数。处理器故障时，要求整形的设备拒绝新建 TCP，已建立连接以及 DNS、UDP、管理按原策略运行。按真实设备和 IPv4／IPv6 抓包逐项比对，TTL、SYN 指纹、TLS JA4、HTTP/2 和目标端 RTT 并列记录。 [Netfilter 队列](https://netfilter.org/projects/libnetfilter_queue/doxygen/html/) · [FoxIO JA4 方法](https://github.com/FoxIO-LLC/ja4)

应用代理的目标 TCP 握手和持续 ACK 来自 VPS，应用层 TLS 和 HTTP 通常仍来自客户端。SYN 整形能改变目标看到的部分 TCP 字段，RTT 则由实际拓扑决定。须保留客户端握手、拥塞窗口和整段 RTT 的场景交给原包模式。

### 原包转发

OpenVPN 社区版 2.7 采用 TUN/UDP、每设备 PKI 证书与 `tls-crypt-v2`，固定设备内层地址，正常运行时把 IPv4 和 IPv6 默认路由指向隧道。用户通过 OpenVPN Connect 主动切换到该模式。OpenVPN 的业务 VPN 和 IPv6 站点间隧道使用独立服务、CA 信任域、接口和路由。Ubuntu 24.04 可使用官方 `ovpn` 回移模块，DCO 在实际内核、配置和数据面测试通过后启用。验收记录实际数据面是否启用 DCO。 [OpenVPN 2.7.9](https://github.com/OpenVPN/openvpn/releases/tag/v2.7.9) · [ovpn 回移模块](https://github.com/OpenVPN/ovpn-backports)

代理模式可将客户端 TUN MTU 设为 1500，外层 QUIC 和 VPS 到目标分别做 PMTU 发现。原包模式的内层 MTU 按最小外层 PMTU 扣除 IPv4、UDP 和实际 OpenVPN 数据通道开销确定，经过 IPv6 站点间隧道时也测这段 PMTU。双栈内层至少 1280，无法满足时拒绝启用双栈模式。允许必要 ICMP。DCO 路径把 MSS 限制放在 nftables 转发链，对隧道两个方向的 SYN 和 SYN-ACK 生效。以目标端抓包确认 MSS 和线上分片状态。 [DCO 功能与限制](https://community.openvpn.net/DataChannelOffload/Features)

## 客户端规则、DNS 和 TUN

### 两套配置及实际出口

默认配置使用规则模式，各公网业务组的可选项限经 VPS 的节点和明确拒绝。用户可选取独立的分流配置，为指定应用、域名或网段明确授权直连。LAN 例外独立配置，UDP、QUIC 和 WebRTC 都保留。TUN 活跃时，主备节点均失败的请求由代理拒绝，普通 UDP/TCP 53 经 DNS 劫持使用代理内的加密解析器。普通 App 的 DoH、DoQ 和 WebRTC 按同一 TUN 路由处理。核心退出或 TUN 消失后，实际路由取决于客户端和系统 VPN 设置。

| 平台    | 接入方式                                                                                                                                                                                                                            |
| ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Windows | Mihomo 使用 gVisor TUN、自动路由和 DNS 劫持，关闭 `strict-route` 与 `auto-redirect`。验收分别覆盖 Windows 主机和实际使用的 WSL／Hyper-V 来宾。                                                                                      |
| iPhone  | Shadowrocket 配置与系统 VPN 设置共同生效。启用包括所有网络、持续连接、UDP，并保留实际 WebRTC。蜂窝与 WLAN 分别测试。若用户要求开机到 VPN 首次激活之间也全部阻断，则需管理型 Always-On VPN，或在受控 WLAN 上用网关白名单实现并验收。 |
| Android | 选择支持系统始终开启的 Mihomo 客户端，使用全应用、阻止未使用 VPN 的连接、双栈默认路由，并测试重新开机和连接切换。系统版本和 VPN App 各自的例外由物理接口抓包识别。                                                                  |

配置生成器交付应用配置。移动端的断线行为随系统 VPN 设置验收。 [Apple Network Extension 路由](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic) · [Android Always-on VPN](https://developer.android.com/develop/connectivity/vpn)

### 完整规则集和订阅

服务端根据一份规则分类清单发布真实的上游集合。Mihomo 使用 MetaCubeX 的可用 MRS、YAML 或 text。小火箭优先用 blackmatrix7 的原生 `DOMAIN-SET`、`RULE-SET`，保留域名、后缀、关键词、IPv4/IPv6 CIDR 和客户端可支持的匹配语义。同一上游已包含的集合用归属映射消除重复加载。上游固定到有记录的版本或内容摘要，定期更新并在发布前解析，失败继续提供最后有效版本。 [MetaCubeX 规则数据](https://github.com/MetaCubeX/meta-rules-dat) · [blackmatrix7 规则集](https://github.com/blackmatrix7/ios_rule_script)

配置保留 PPVPN 的 AI 独立组和手动选择习惯，复用其真实规则范围。原样本包含 682 条规则和 6 个远程规则引用。策略组包含默认出口、手动入口、自动主备、实时 UDP、下载、DNS、配置更新、AI（按 OpenAI、Anthropic、Gemini）、开发、Google、Apple、Microsoft、通信、会议、视频、音乐、游戏、支付、国内、LAN 和广告。用户可合并或覆盖组、服务、域名、地址与支持的进程策略。覆盖项优先于社区规则，平台不支持的条件在导出反馈中明确指出。节点 ID、组名和用户覆盖保持稳定。

每设备有独立高熵 URL 令牌，服务端按精确令牌发布允许的客户端版本。Mihomo 输出完整 YAML，小火箭输出原生配置和可验证的节点格式。OpenVPN 单独导出包含该设备凭据的配置。Caddy 日志省略令牌路径和查询参数。首次配置通过受控渠道交付离线种子，包含现测可用的公网 IP、端口、认证、证书名和最小规则缓存。后续订阅、规则下载经已上线的数据节点。Mihomo 的 provider 明确配置更新代理。小火箭按该版本实测订阅更新路径，受到工作模式或 App 限制时通过受控文件导入完成更新。订阅端点的本机转发走专用窄规则，强制验证 `sub.v` 的 TLS 和令牌。节点入口故障不触发系统 DNS 或直连的配置下载。 [Mihomo proxy providers](https://wiki.metacubex.one/en/config/proxy-providers/) · [Mihomo rule providers](https://wiki.metacubex.one/en/config/rule-providers/)

## 配置所有权、操作与故障恢复

### 存储与发布

控制端是唯一写入服务意图的程序。私有工作区保存 `fleet.yaml`、规则覆盖文件、加密凭据与撤销记录。仓库保存类型、配置生成器和可复现的示例。节点保存当前有效的业务配置、业务证书、服务私钥、待确认发布记录和最后有效的规则。3X-UI 管理浏览器继续通过 Access 登录。运维程序通过已授权 SSH 操作通道调用 3X-UI 本机的 `POST /panel/api/xray/update`，保留内建 API 的入站、路由及统计项，按项目拥有的标签替换出站和本机 SOCKS5 入站。面板用于查看和诊断，生成的业务配置由运维程序单独写入。 [3X-UI v3.11.0 模板控制器](https://github.com/MHSanaei/3x-ui/blob/v3.11.0/internal/web/controller/xray_setting.go) · [3X-UI v3.11.0 出站文档](https://github.com/MHSanaei/3x-ui/blob/v3.11.0/docs/content/docs/zh/operations/outbounds-routing.mdx)

| 数据           | 关键字段与约束                                                                |
| -------------- | ----------------------------------------------------------------------------- |
| `node`         | 管理路径、公网 IPv4、证书与站点名、IPv6 上游引用、版本锁和资源上限。          |
| `entry`        | 稳定 ID、协议、服务实现、监听端口或池、认证绑定和可用性事实。                 |
| `device`       | 稳定 ID、平台与客户端能力、可用入口、凭据引用、订阅状态、原包证书与固定地址。 |
| `policy`       | 允许的地址族、DNS、规则组、出站配置、TCP 外观与断线模式。                     |
| `revocations`  | 设备或凭据 ID、撤销时间和节点应用状态。撤销先于任何旧业务发布生效。           |
| `observations` | 端口、客户端、路径、出口地址族、源地址、活动会话、临时故障和测量时间。        |

设备流量在业务入口按身份计算。对于 Mihomo，按入口与 `inboundUser` 收集连接计数；官方 HY2 模式读取其每认证 ID 流量统计；原包入口采用 OpenVPN 客户端计数。Xray 出口计数用于核对流向和异常，汇总时只计一次。每项计数带统计区间和重启信息，丢失采集区间显示未知。

日常命令保持小范围。`status` 返回节点、管理、三入口、证书、双栈与应用状态。`apply` 生成并原子激活一份业务发布。`device add`、`device export`、`device revoke` 管理设备全生命周期。`probe` 获取链路和出口事实。`rules refresh` 抓取和发布数据。`backup` 将私有工作区和必要业务数据加密导出，恢复使用同一清单和回滚规则。控制端按目标使用 OpenSSH、Ansible 和原生 systemd。重写直接移除被替换的旧实现和专属测试，接管现有用户凭据和证书以用户任务授权为准。

### 事务与失效

- 生成配置时读取节点事实与授权数据，验证监听端口、证书、用户映射、备用管理路径和全部路由。运行各核心原生配置检查。待发布文件写到独立目录，校验后使用原子替换，按依赖顺序重载。路由、防火墙和端口变更由节点本地计时回滚。控制端通过独立的新管理连接验证后才确认。应用锁按节点串行化，重试识别当前发布及其待确认状态。
- 新设备先登记认证，验证节点能接受并按预期出站，再发布订阅。撤销先持久化拒绝、注销订阅令牌并阻断设备出口，再对所有批准的协议撤销凭据。已建立的转发连接在内核按设备标记阻断，连接跟踪保留设备标记供双向识别。Mihomo 用 `inboundUser` 和连接 API 关闭能匹配的会话，检查已有 HY2 QUIC 连接不能再开转发流。覆盖不足时按既定策略重启业务监听并记录影响。官方 HY2 先拒绝新认证再按 ID `/kick`。原包 VPN 撤销证书、连接和路由授权，先封锁转发，再处理活动会话。回滚继续执行最新的撤销记录。 [Mihomo 连接 API](https://wiki.metacubex.one/en/api/#connectionsid) · [HY2 会话 API](https://v2.hysteria.network/docs/advanced/Traffic-Stats-API/)
- 整台设备撤销使用共享出站标记阻断。单条入站凭据撤销按 `entry_id` 和 `device_id` 限定影响范围，撤销该凭据并关闭对应入站会话，设备其余授权仍可用。
- 证书续期、规则更新和核心升级独立执行。出站不健康时对应地址族失败关闭。未观测到哪项操作成功时报告实时状态，离线撤销保持待同步。恢复主机后优先加载撤销规则，再开放业务。业务失败仍可经独立管理服务控制主机。

### 1 核 1 GB 上的运行边界

常态运行单个 Mihomo、单个面板托管 Xray、单个 Caddy、Cloudflare Tunnel 与管理服务。原包入口和 IPv6 网关连接按配置运行，DCO 仅在实测可用的内核上启用。日志轮转控制在 32～64 MiB。容量验收以常驻业务 RSS 约 500～600 MiB、`MemAvailable` 保留约 200 MiB 为设计目标，同时记录 CPU、softirq、steal、上下行和内核丢包。规则抓取和配置生成由控制端或按需作业承担。宿主机管理与业务分 slice，防止业务负载占满管理资源。

版本锁记录发行版、架构、官方制品及校验摘要。设计基准为 Mihomo v1.19.34、3X-UI v3.11.0 附带 Xray v26.10.21、官方 Hysteria 2.14.0、Caddy 2.11.9、GOST 3.3.3、OpenVPN 2.7.9。真实端到端兼容性随被测组合记录，核心升级按该组合重新验收。 [Mihomo](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.34) · [3X-UI 与 Xray](https://github.com/MHSanaei/3x-ui/releases/tag/v3.11.0) · [Hysteria](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.0) · [Caddy](https://github.com/caddyserver/caddy/releases/tag/v2.11.9) · [GOST](https://github.com/go-gost/gost/releases/tag/v3.3.3) · [OpenVPN](https://github.com/OpenVPN/openvpn/releases/tag/v2.7.9)

## 真实设备验收

自控接收端使用一台独立且已授权的双栈服务器，配置 IPv4-only、IPv6-only、双栈 HTTPS、HTTP/3、UDP echo、自控 DNS/DoH、STUN/TURN 与 WebRTC 实际音视频及 DataChannel。记录请求 ID、来源 IP、地址族、实际端口、媒体字节数、DNS 查询来源和解析器，采集 TCP SYN 原始字节与 `TCP_INFO`。第三方同时使用 CleanIP TCP、BrowserLeaks、DNSLeakTest、test-ipv6.com、IPLeak 或 1ms 的多个独立检测站交叉核对。目标站 IP 信誉评分不纳入验收。

使用同一台设备、客户端版本、线路、时间窗和接收端，比较直连、HY2 原生出口、HY2 按设备出口、RAW、XHTTP、OpenVPN 原包。桌面和 Android 验证 Mihomo 配置与系统状态，iPhone 验证实际小火箭导入。每种模式在 WLAN 实测，移动端加测蜂窝。握手、TLS/H2、HTTP/3 和媒体使用实际流量。TCP 对照要求新建连接，从目标端记录 SYN 的窗口、WS、MSS、选项和 TTL；持续连接另记 `srtt`、`min_rtt`、重传和应用层耗时。抓包覆盖客户端物理接口、TUN、VPS 公网及目标接收端，线上校验结果以接收端抓包为准。

目标接收端同时记录 UA 与 Client Hints、JA3／JA4、ALPN、HTTP/2 SETTINGS、QUIC 协商、UDP 源端口和空闲映射续存。对照客户端直连时的值，核对 DNS 的 AAAA 与 HTTPS/SVCB、ECS、解析器和 TURN 来源。浏览器时区、语言、字体和定位权限属于设备侧配置，在验收中单独记录。

| 场景                                   | 通过条件                                                                                                                                                                        |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| IPv4-only 基线                         | IPv4、DNS、真实 UDP、QUIC 和 WebRTC 经 VPS 工作，IPv6-only 目标明确失败，客户端物理 IPv6 无直连发包。状态标记为 IPv4-only。                                                     |
| 双栈模式                               | IPv4 和 IPv6-only 目标均成功，双栈 DNS、普通 UDP、HTTP/3、WebRTC 音视频与 DataChannel 皆有有效收发。来源符合 Lisahost IPv4 和已登记的路由 IPv6。                                |
| IPv6 站点链路断开                      | IPv6-only 请求失败，物理网络上无 IPv6 直连，IPv4 业务与管理建立新连接。上游恢复后重新实测双栈。                                                                                 |
| WebRTC                                 | 记录 STUN 映射、实际 ICE candidate pair、媒体字节和 TURN 接收端看到的入站来源。从客户端物理接口确认媒体没有直达目标服务。                                                       |
| 核心退出、TUN 消失、网络切换和睡眠恢复 | 记录各平台在现有系统 VPN 设置下的实际出口及恢复行为。TUN 活跃时，主备全部失败的公网请求由代理拒绝。                                                                             |
| DNS 主用与规则服务故障                 | DNS 备用仍经 VPS，物理接口无本地公网 DNS 回退。配置继续使用最后有效快照。                                                                                                       |
| HY2 端口迁移                           | 支持跳端口的客户端在连续下载或媒体流中完成至少十次迁移，同时验证固定端口版本可用；不支持时只发布固定端口。                                                                      |
| 撤销和回滚                             | 旧凭据与订阅无法新建业务；旧会话按策略终止；回滚后撤销依旧生效；SSH 和救援可建立新连接。                                                                                        |
| TCP 外观和原包模式                     | 按设备逐字段对照，覆盖 TCP 新建、重传、TLS 和长流。原包模式还需对照两端 TCP 序号、选项及持续 RTT，并记录 NAT、MTU、TTL/MSS 的实际变化。                                         |
| 有效吞吐与资源                         | 各方向分别比较单流和四流分钟级稳态。用同条件、同方向持续裸链路作基线，代理有效吞吐目标约为基线的 90%，同时保留正常交互和实时媒体。记录 CPU、RSS、steal、UDP drops、重传和时延。 |

Lisahost 的历史短测是端口筛选和负载设计的输入。正式交付以实际客户端握手、应用传输、目标接收记录和故障状态共同验收。当前 IPv6 上游尚无已授权、已实测的网关，节点状态从 IPv4-only 基线开始呈现。
