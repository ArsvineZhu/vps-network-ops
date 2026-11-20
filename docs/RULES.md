# 客户端规则与订阅

在 `fleet.yaml` 中用 `client_rule_groups` 配置国内直连、广告拦截、拒绝的服务和 TUN。策略的 `client_rule_group` 指定设备使用哪一组规则。Mihomo 订阅携带完整配置，Shadowrocket 订阅提供节点 URI，分流与 DNS 由客户端管理。

订阅 URL 的 `format` 选择 Mihomo 或 Shadowrocket，`profile` 选择设备已获授权的 `native`、`Windows` 或 `Apple`。Mihomo 的 `auto` 列出主订阅的全部已授权外观，并用 User-Agent 设置默认项。Shadowrocket 的 `auto` 返回自动选中外观的节点。原生 WireGuard 独立导出。

Mihomo 提供 26 个分组，覆盖代码托管、AI、流媒体、游戏、开发、系统服务和国内流量。多数业务默认跟随 `Nodes`，Bilibili 和 China 默认直连，Anthropic 按配置选择。使用 [`subscription exits`](USAGE.md#按业务选择出口) 添加链式出口后，可以在每个业务组独立选择 VPS 或链式出口。锁定的规则文件由订阅服务静态提供，各个设备共用一份快照。

商业出口可单独发放订阅，并设为该订阅的默认出口。协议连接 VPS，由 VPS 通过所选商业出口转发 TCP 和 DNS。上游失联时，请求会失败。
