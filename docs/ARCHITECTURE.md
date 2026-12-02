# VPS-OPS 数据路径

一份 YAML 明确发布地址、TLS 身份、管理端口、候选已验证端口和 IPv4-only 状态。私有 Ansible Vault 保存每设备独立认证、两个 VLESS UUID、订阅令牌和出站参数。

Mihomo 的 HY2 与 RAW 监听公网 IPv4，XHTTP 只监听回环，由 Caddy 经 h2c 转入。每条业务入口以经过认证的用户关联专属本机 SOCKS5，Xray 在对应出站以 IPv4 建连。nftables 只管理业务专用表，为 HY2 主端口重定向端口池，并按设备出站标记拒绝撤销设备和 IPv6 流量。

3X-UI 通过认证的回环 API 接收归属 VPS-OPS 的 Xray 模板项。其余模板项目和管理监听由原所有者维护。Caddy 静态发布独立设备订阅和公共规则资产。节点应用命令启动自己的服务单元，使用独立的定时回滚，确认前可退回上一发布。

UDP 救援使用独立的 GOST QUIC 服务和证书信任域，只转发到专用的回环 OpenSSH。客户端同时验证 GOST 证书名和独立的 SSH 主机公钥。两个救援服务不参与业务发布和回滚。

启用按设备 TCP 出口配置时，Xray 设置该设备的 socket 参数。服务器的专用 nftables 表调整已配置的 TTL，并只把带相应标记的初始 IPv4 SYN 送入队列。原包模式由 OpenVPN 接收，服务器内核按设备授权转发 IPv4 并做 SNAT，原始 TCP 连接延续到目标站。见[出口配置与测量](EGRESS.md)。

客户端在 TUN 活跃时捕获流量并拒绝 IPv6 目标。Windows 配置使用 gVisor TUN。TUN 退出后由操作系统处理路由，原有默认路由可能恢复。
