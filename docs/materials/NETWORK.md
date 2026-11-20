# 网络资料

原生 WireGuard 和 Tailscale 转发客户端创建的 IP 包，远端 TCP 往返时间涵盖客户端到出口的链路。VLESS、Hysteria2 和 AnyTLS 在代理侧重建目标连接，远端 TCP 往返时间主要由代理出口到目标的链路决定。浏览器请求耗时还包含传输、调度和应用处理。

可选 TCP 外观只重排 IPv4 纯 SYN 中已存在的选项。窗口、缩放、时间戳协商和有效 MSS 由真实连接决定。原生三层路径保留客户端 TCP 行为。

抓包时，接收端的 SYN 可用于检查实际出站选项。宿主机发送方向的校验和或分段可能在网卡上完成，排查时应考虑卸载。WireGuard MTU 按外层地址族和路径 MTU 计算，MSS 只收紧已有值。隧道超时应同时查看 UDP、握手、丢包和路径 MTU。

- [sing-box 配置](https://sing-box.sagernet.org/configuration/)
- [内核 TProxy](https://www.kernel.org/doc/html/latest/networking/tproxy.html)
- [Linux 校验和卸载](https://docs.kernel.org/networking/checksum-offloads.html)
- [Tailscale DNS 与出口节点](https://tailscale.com/docs/how-to/set-up-dns)
- [Let’s Encrypt DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge)
