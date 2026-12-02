# 出口配置与测量

设备的 HY2、RAW 和 XHTTP 认证都映射到该设备的 Xray 出站。默认出站由 Linux 生成 TCP 和 UDP。需要校准主动 TCP 连接时，在私有 `fleet.yaml` 内按设备 ID 配置 `tcp_egress`，再构建和发布。

```yaml
tcp_egress:
  laptop:
    window_clamp: 4194240
    ttl: 97
    syn_window: 28000
    drop_timestamp: true
    options: [mss, nop, ws, nop, nop, sack]
```

示例使用隔离验收的参数。生产配置按同一设备的直连抓包和目标接收端读数设置。窗口和可选的 `max_segment` 上限通过 Xray 的真实 socket 参数交给内核，SYN 整形最多收窄初始通告窗口。未配置 `max_segment` 时保留内核生成的 MSS。在 MTU 1500 的 IPv4 测试链路上，原生出口和整形出口都通告 MSS 1460。TTL 作用于配置设备的 IPv4 TCP 出站。

启用 SYN 选项、时间戳抑制或初始窗口调整时，节点需要 `libnetfilter-queue1` 和内核 NFQUEUE 支持。队列服务停止时，配置设备的主动 TCP SYN 无法通过，已建立连接和 UDP 继续走原有路径。

在目标侧记录 SYN 的 TTL、MSS、窗口、WS、选项顺序和重传。在持续 HTTPS 传输期间同时记录 `TCP_INFO` 的平滑 RTT 和最小 RTT。浏览器的请求耗时另外记录。CleanIP 的 TCP 探针和 1ms.dog 的浏览器报告可以补充这些观测。每份结果保留客户端、时间、实际出口及网络条件。

比较 RTT 时，使用同一目的地和同一测量口径。20 ms 可作为近端验收目标。1ms.dog 公开源码使用浏览器请求耗时与 TCP RTT 的差值和比例。它按 SYN MSS 推算 MTU 并推测隧道类型，链路容量和隧道类型仍以实际抓包为准。 [CleanIP TCP 探针](https://cleanip.io/en-US/browser-tools/tcp) · [1ms.dog 公开判定源码](https://github.com/yt1988/who-are-you/blob/main/src/infer.mjs)

## OpenVPN 原包模式

在节点的私有清单启用原包模式。IPv4 转发由节点管理员配置。节点需要 OpenVPN，设备使用 OpenVPN Connect 或兼容客户端。

```yaml
openvpn:
  port: 63217
  subnet: 10.118.42.0/24
  dns: 1.1.1.1
  mtu: 1400
  dco: false
```

端口和内层子网按节点实际环境分配。避开已有路由和服务，DNS 地址经隧道可达。控制端使用 OpenVPN 生成独立的 `tls-crypt-v2` 控制密钥，并将 CA 和设备授权保存在 Vault 中。

```sh
uv run vps-ops --workspace "$W" --vault-password-file "$P" device openvpn laptop
uv run vps-ops --workspace "$W" --vault-password-file "$P" \
  device export laptop --format openvpn --output "$W/laptop.ovpn"
uv run vps-ops --workspace "$W" --vault-password-file "$P" build --output "$W/packet-release"
```

按[部署指南](DEPLOYMENT.md)检查和应用。按设备私下交付 `.ovpn` 文件。服务端按已登记的隧道地址和证书授权，转发 IPv4 并使用节点 IPv4 做 SNAT。MSS 限制根据内层 MTU 计算，服务器丢弃该路径的 IPv6 流量。切换到 OpenVPN 时，设备由 OpenVPN 接管 VPN 路由。

OpenVPN 在客户端和目标之间保留同一条 TCP 连接。目标侧仍会看到 SNAT、TTL 和路径 MSS 的变化。DCO 需要节点内核支持，设置 `dco: true` 的发布要在节点确认 OpenVPN 实际建立了 DCO 接口。

内层 MTU 按外层实际容量选择。OpenVPN 2.7.9 隔离试验中，内层 1400、外层 1500 时，接收端看到 MSS 1360，完整外层 IP 包为 1456 字节。内层 1500、外层 1600 时，接收端看到 MSS 1460，完整外层 IP 包为 1556 字节。两组都未发生外层分片。公网配置须按实际路径和加密封装实测。
