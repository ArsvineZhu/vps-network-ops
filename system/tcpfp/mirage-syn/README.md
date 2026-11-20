# SYN 队列处理进程

该进程在 `vps-win` 或 `vps-apple` 网络空间中处理直接出口的 IPv4 TCP 初始 SYN。内核决定 MSS、窗口缩放和时间戳的值，处理器仅重排已有选项和调整填充。携带数据、扩展标志或其他不支持的选项组合的 SYN 原样通过。

```sh
go build -o mirage-syn ./cmd/mirage-syn
ip netns exec vps-win mirage-syn check -c /etc/vps-ops/tcp/win.json
```

节点先启动 `vps-syn-win.service` 或 `vps-syn-apple.service`，再由对应的捕获单元挂载队列规则。队列不可用时原始 SYN 继续通过。状态日志记录改写、跳过、错误和内核丢包计数。

本目录包含 [HuanPP/Mirage](https://github.com/HuanPP/Mirage) `mangler/syn` 的 GPL-3.0 代码，来源提交为 `70f545f08061939fa4ac75b129bf081a4f6b965d`；完整许可见 [LICENSE](LICENSE)，依赖许可见 [licenses](licenses/)。
