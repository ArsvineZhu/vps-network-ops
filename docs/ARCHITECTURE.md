# VPN Hop 架构

入口协议和所有连接转发由 sing-box 处理。认证用户名指定设备与出站。商业 SOCKS5 出口在设备侧和服务器侧都按其 UDP 能力配置。Alice 直出由服务器解析目标域名，优先连接 IPv6，次选 IPv4。客户端维持 IPv4 隧道与本机 IPv6 阻断。

直出 socket 带 `SO_MARK`，命中各设备外观的策略路由表。Linux 内核生成 Hop Limit、窗口缩放和 ECN。nftables 除了阻断 VPN 与订阅服务进程访问本机回环和私网地址以隔离同机 Web 服务外，只把 Windows 和 iOS 标记的初始 TCP SYN 交给 Go 守护进程 `vps-hop-syn`。它保留由链路决定的 MSS，重排选项，更新窗口与校验和。Linux 外观、常规 TCP 数据包和 UDP 无须进入队列。若队列无监听者，Windows 和 iOS 的初始 SYN 由内核拦截。

| 外观    | 初始 TTL / Hop Limit | 窗口上限 | 窗口缩放 | 时间戳 | ECN |
| ------- | -------------------- | -------- | -------- | ------ | --- |
| Windows | 128                  | 64240    | 8        | 关     | 关  |
| iOS     | 64                   | 65535    | 6        | 开     | 开  |
| Linux   | 64                   | 64240    | 7        | 开     | 关  |

`hop_config.py` 管理私有设置和设备状态，`hop.py` 构建服务端发布，`subscriptions.py` 生成客户端订阅，`hop_routing.py` 与 `routing.py` 定义客户端分组。Python 节点命令维护 systemd 服务和当前发布。所有 IP 证书由订阅 Caddy 签发，续期后同步文件，sing-box 热加载；Caddy 隐藏 `Server` 响应头并要求独立资产令牌访问 `/r/<令牌>/ping` 与 `/r/<令牌>/rules/*`。

AnyTLS 接入机场作为客户端到 Hop 的中转并开启入站 TCP Fast Open，HY2 使用带 Salamander 混淆的直接 UDP 入口和 BBR 拥塞控制，VLESS REALITY 使用 `xtls-rprx-vision` 流控与入站 TCP Fast Open 作为直连 TCP 备线；带宽由连接动态探测。Windows 测速程序和 iOS 模块走候选线路下载数据来选路，和服务器的 TCP 转发各自独立。测吞吐应分开测设备到 Hop、Hop 到目标、以及经商业出口的完整路径。
