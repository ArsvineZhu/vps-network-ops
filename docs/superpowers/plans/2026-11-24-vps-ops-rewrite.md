# VPS-OPS 实施计划

**目标**　实现新的 IPv4-only VPS-OPS，在隔离环境验证三条入站、按设备出站、订阅撤销，以及 TUN 活跃时的 IPv6 拒绝。

**规格**　[2026-11-24 VPS-OPS 架构设计](../specs/2026-11-24-vps-ops-design.md)。

**边界**　只用隔离环境的地址、测试凭据、证书和服务。恢复使用规格中的管理入口须单独授权。新配置从一个明确的模型开始，旧实现与配置仅作参考，替换实际 CLI 和发布路径，没有旧格式读取或转换。

## 工作区、身份与入口

- `src/vps_ops/fleet.py` 定义 `Fleet`、`Device`、`EntryPorts`，用明确字段校验入口和管理端口，验证唯一设备 ID、TLS 身份、证书和 IPv4-only。私有工作区由 `workspace.py` 创建并加载，凭据由 `device add` 随机生成，撤销记录原子写回。
- `src/vps_ops/bundle.py` 把清单编译成发布目录。三条 Mihomo listener 以 `IN-USER` 指向带认证的设备 SOCKS5。Xray 根据 `inboundTag` 绑定设备出站，IPv6 字面量请求先走拒绝，域名只用 IPv4 地址出站。未知身份、无匹配的 SOCKS 入口均拒绝。Caddy 负责 HTTPS、h2c 和仅匹配精确令牌的发布路径。
- `src/vps_ops/clients.py` 生成 Mihomo 严格 TUN 配置和 Shadowrocket 原生订阅。每个客户端可选主备、实时 UDP、下载、DNS 和各服务组。社区规则从仓库现有锁和数据发布，分流覆盖由控制端处理。只有经过探测或隔离验证的公网端口进入导出。
- 官方 HY2 可接管同一个端口池，HTTP 认证与 Mihomo 使用同一协议凭据。静态客户端导出无须因为替换 HY2 实现改变。真实握手及套接字路由分别验证。

## 阻断、原包与独立管理

- `src/vps_ops/firewall.py` 生成服务器专用 nftables 表，负责 HY2 UDP 端口映射、按设备撤销和 IPv6 出站阻断。管理规则与业务规则独立。
- 客户端在 TUN 活跃时拒绝 IPv6 目标。Windows 使用 gVisor TUN，移动设备的断线行为随系统 VPN 设置验收。
- OpenVPN 服务端按设备证书、TLS 控制通道密钥和受管地址识别转发源。IPv4 经 Linux NAT，IPv6 在该版本显式拒绝。GOST 和救援 sshd 使用独立证书、进程、回环目标和管理端口。
- NFQUEUE 出站整形只处理带设备标记的主动 SYN，保持标记、地址族和校验连续性。原生出口是缺省策略，要求整形的路径故障时拒绝新 TCP。OpenVPN 数据通道按实际可用的 DCO 与 PMTU 验收。

## 发布、撤销与运维

- `src/vps_ops/deployment.py` 编排发布、配置校验、作用域限定的规则生效、依赖顺序和定时恢复。3X-UI 的回环 API 使用单独凭据更新由 VPS-OPS 所有的 Xray 模板块。控制端保留现有 SSH 信任和独立确认路径。
- 设备撤销先撤回订阅和当前设备流量授权，再关闭相应的活动连接。回滚继续应用最新撤销状态。节点保留最后有效发布与有限的诊断信息。规则、证书和核心可单独更新，状态输出区分期望与实测。
- `src/vps_ops/cli.py` 公开初始化、设备、编译、发布、状态、测量和规则入口。将旧 sing-box、原生 WG、Tailscale 和未采用的调用路径与专属测试随 CLI 替换一起移除，保留直接复用的通用能力和规则资产。

## 隔离验收

- Linux 使用独立命名空间与本地目标双栈分段，安装生成的服务配置，真实执行 Mihomo、与面板同版本的 Xray、Caddy。使用测试证书和虚拟设备；RAW 的 REALITY 目标在隔离网络内运行。Ubuntu 24.04 VM 覆盖受控 systemd 发布、管理保活与回滚。
- 通过每个真实入站访问目标 TCP 和 UDP，核对设备分离及认证。在双栈隔离网络测量 TUN 活跃时的 IPv4 转发和 IPv6 拒绝，并验证服务端撤销能切断对应设备的流量。
- 用交互式桌面与实际移动真机核对订阅导入、DNS、UDP、QUIC 及 WebRTC，测网络切换、断线、旧凭据、IPv6-only 和管理新连接。不同环境各自报告实际通过项目。基准吞吐采用持续流并采集 CPU、丢包和 RTT。
