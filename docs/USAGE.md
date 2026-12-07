# 客户端和订阅

构建后从私有 `clients/subscriptions.json` 获取每台设备的 URL。Mihomo 导入完整 YAML；小火箭先导入节点订阅，再导入原生规则配置并使用「全局路由 → 配置」。Windows 在客户端启用 TUN 后使用系统流量分流，iOS 和 Android 的设备接管行为由客户端控制。

## Alice 中转选路

Alice 直出按域名优先使用服务器的 IPv6，目标只有 IPv4 时使用 IPv4。客户端仍拒绝 IPv6 字面地址，以避免暴露设备本地 IPv6；固定 ISP 出口保持原有的 SOCKS5 转发。

在 Clash Verge 配置的脚本覆写中填入机场订阅地址后，`Alice-Transit` 可以手选线路或使用 `Alice-Transit-Auto`。Windows 运行下列程序时，自动组每 30 分钟经候选线路从 Alice 的规则文件先读取 128 KiB 热身，再在同一连接下载 1 MiB，比较下载速度和建连耗时；测速流量经过机场和 Alice，不经过商业 ISP 出口。接近的结果保持现有线路，以减少切换。尚无测速选择或已选线路不可用时，自动组使用延迟选路；测速程序停止后保留上次选择。

每轮最多测速四条线路，最多下载约 4.5 MiB；按全天运行计算，30 天最多约 6.3 GiB，计入机场订阅流量。

```powershell
uv run --no-sync python -m vps_ops.transit
```

将命令放入 Windows 登录启动项可持续自动选路。单次测速使用 `--once`；指定 `--log-file` 可将结果写入仓库外的文件。手动选定 `Alice-Transit` 时，自动测速会暂停。

手机 Clash 在使用机场覆写后，可导入订阅服务器 `/rules/<跳板名>-mobile-transit.plugin` 模块，并启用 HTTPS Decryption、信任 Clash 的证书，以运行请求脚本。模块每小时最多经四条候选线路各下载 512 KiB，优先选择可用机场线路；接近的结果保持原线路，手动选择 `Alice-Transit` 时不干预。按全天运行计算，每月最多约 1.4 GiB，计入机场流量；实际执行时间受 Clash 和 iOS 调度影响。

## 订阅路径

应用发行版后，Caddy 在清单指定的订阅主机和端口提供以下路径。

| 路径                          | 内容                 |
| ----------------------------- | -------------------- |
| `/s/<令牌>/mihomo.yaml`       | 完整 Mihomo 配置     |
| `/s/<令牌>/shadowrocket`      | 小火箭节点订阅       |
| `/s/<令牌>/shadowrocket.conf` | 小火箭分组与规则配置 |
| `/rules/<文件名>`             | 发布的规则资产       |

每台设备使用独立令牌。规则文件地址已经写入导出的客户端配置。按私有凭据交付订阅链接和配置。节点应用设备撤销后，原令牌对应的订阅下线。见[规则与分组](RULES.md)。
