# 出口配置与测量

## 客户端可选的 TCP 外观

边缘节点与中转跳板的直出连接都同时提供 `Windows`、`iOS`、`Linux` 三种外观，客户端可以在订阅的直出分组里随时切换，不需要修改服务器配置。每个设备的订阅自动把自身平台对应的外观排在首位。

| 外观    | TTL | 初始窗口 | 窗口缩放 | 时间戳 | ECN | SYN 选项顺序                                    |
| ------- | --- | -------- | -------- | ------ | --- | ----------------------------------------------- |
| Windows | 128 | 64240    | 8        | 关     | 关  | `mss, nop, ws, nop, nop, sack`                  |
| iOS     | 64  | 65535    | 6        | 开     | 开  | `mss, nop, ws, nop, nop, timestamp, sack, 0, 0` |
| Linux   | 64  | 64240    | 7        | 开     | 关  | 内核默认                                        |

出站连接按 `SO_MARK` 命中对应策略路由表。路由指标 `hoplimit`、`window`、`initrwnd`、`features ecn` 让内核直接生成目标 TTL、窗口缩放与 ECN 标记；`vps-ops-syn` 或 `vps-hop-syn` 进程通过 `libnetfilter-queue1` 处理标记为 `Windows` 和 `iOS` 的初始 IPv4 SYN，重排选项、对 Windows 移除时间戳，并将 iOS 的初始窗口设为 65535，由 256 KiB 的 `tcp_rmem` 默认接收缓冲提供实际缓冲支撑。`Linux` 外观不经过队列。

队列服务停止时，`Windows` 与 `iOS` 外观的新建 TCP SYN 被内核阻断，不会静默退化成 Linux 指纹；此时客户端仍可切到 `Linux` 外观或商业出口。商业 SOCKS5 出口的目标连接由上游机器发起，外观机制只作用于本机直出。

## 观测与核对

在目标端或公网出口抓包核对 SYN 的 TTL、窗口、缩放、ECN 标志与选项顺序，再配合 CleanIP TCP 探针或 JA4T 回显接口交叉确认。持续传输时记录 `TCP_INFO` 的平滑 RTT、最小 RTT 和重传。

- [CleanIP TCP 探针](https://cleanip.io/en-US/browser-tools/tcp)
- [1ms.dog 公开判定源码](https://github.com/yt1988/who-are-you/blob/main/src/infer.mjs)

## OpenVPN 原包模式

在边缘节点的 `fleet.yaml` 启用 `openvpn` 后，客户端的原始 TCP 连接直接经服务器 NAT 转发到目标站。启用前需由宿主机开启 `net.ipv4.ip_forward=1` 并安装 OpenVPN。

```yaml
openvpn:
  port: 63217
  subnet: 10.118.42.0/24
  dns: 1.1.1.1
  mtu: 1400
  dco: false
```

```sh
uv run vps-ops --workspace "$W" --vault-password-file "$P" device openvpn laptop
uv run vps-ops --workspace "$W" --vault-password-file "$P" \
  device export laptop --format openvpn --output "$W/laptop.ovpn"
uv run vps-ops --workspace "$W" --vault-password-file "$P" build --output "$W/packet-release"
```

内层 MTU 需匹配外层链路容量。外层 1500 时使用内层 1400 可避免分片，目标站看到 MSS 1360。启用 `dco: true` 前需确认内核支持 DCO 模块。
