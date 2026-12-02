# 客户端和订阅

从已有私有工作区导出 Mihomo 配置。

```sh
uv run vps-ops --workspace "$W" --vault-password-file "$P" \
  device export laptop --format mihomo --output "$W/laptop.yaml"
```

Mihomo 配置包含 TUN、应用 DNS、节点、分组与 IPv6 拒绝。Windows 默认使用 gVisor，关闭 `strict-route` 和 `auto-redirect`。TUN 退出后的流量由系统处理。Android 的断线行为取决于系统的始终开启 VPN 设置。

小火箭按设备导出节点订阅和原生配置，先导入节点，再导入规则配置。

```sh
uv run vps-ops --workspace "$W" --vault-password-file "$P" \
  device export iphone --format shadowrocket --output "$W/iphone-nodes.txt"
uv run vps-ops --workspace "$W" --vault-password-file "$P" \
  device export iphone --format shadowrocket-config --output "$W/iphone.conf"
```

## 订阅路径

应用发行版后，Caddy 在清单指定的订阅主机和端口提供以下路径。

| 路径                          | 内容                 |
| ----------------------------- | -------------------- |
| `/s/<令牌>/mihomo.yaml`       | 完整 Mihomo 配置     |
| `/s/<令牌>/shadowrocket`      | 小火箭节点订阅       |
| `/s/<令牌>/shadowrocket.conf` | 小火箭分组与规则配置 |
| `/rules/<文件名>`             | 发布的规则资产       |

每台设备使用独立令牌。规则文件地址已经写入导出的客户端配置。按私有凭据交付订阅链接和配置。节点应用设备撤销后，原令牌对应的订阅下线。见[规则与分组](RULES.md)。
