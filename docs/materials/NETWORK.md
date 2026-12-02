# VPS-OPS 网络观测

HY2 的传输建立在 QUIC 上。公网入口可达性先用真实 HY2 握手和 UDP 转发确认。RAW 与 XHTTP 需要分别验证 TCP 建连、REALITY 或 TLS 握手，以及认证后的应用流量。XHTTP 的 Caddy 到 Mihomo 链路使用回环 h2c。

代理路径上，Xray 为目标站建立新的连接。目标端看到的是 VPS 的 TCP SYN、MSS 和目标方向的 RTT。浏览器的 HTTPS 内容由应用维持，页面耗时还包括设备与 VPS 之间的传输。抓包需要标明观测点和方向，发送端的校验和或分段有时由网卡完成。

DNS 查询、普通 UDP、HTTP/3 与 WebRTC 可以用独立接收端分别验证。IPv4-only 配置在代理路径拒绝 IPv6 目标。记录 TUN 活跃时的出口来源以及 TUN 退出后的系统路由，区分应用配置和设备系统行为。

- [隔离验收命令](../DEVELOPMENT.md)
- [Linux 校验和卸载](https://docs.kernel.org/networking/checksum-offloads.html)
- [Let’s Encrypt DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge)
