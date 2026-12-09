# 构建、部署与运维

控制端在仓库根目录使用 Python 3.14、uv、Go 1.26.8 或更新版本及 curl。将 [hop.yaml](../examples/hop.yaml) 复制到仓库外的私有目录。填写新 VPS 的公网 IPv4、入口端口、REALITY 目标、商业 SOCKS5 出口和设备列表。

```sh
HOP_DIR=/path/to/private/hop
OUT=/path/to/private/output
uv sync --locked
uv run vps-ops package --arch amd64 --output "$OUT"
uv run vps-ops build --dir "$HOP_DIR" --output "$OUT/release" --clients "$OUT/clients"
```

`state.json` 保存设备凭据、订阅令牌、Hysteria2 混淆密钥、公开资产令牌和 REALITY 密钥。迁移时复用这个文件可以保留凭据，客户端需要导入新地址生成的订阅。发布包中的配置和 `clients/subscriptions.json` 含私有数据。

在 Debian 13 或 Ubuntu 24.04 准备 systemd、Python 3.12+、iproute2、nftables 和 OpenSSL，并安装安全自动更新组件：

```sh
sudo apt-get update && sudo apt-get install -y unattended-upgrades
```

将节点命令、`runtime` 和 `release` 目录传至目标 VPS，再在目标机执行：

```sh
sudo install -m 0755 vps-hop-node.pyz /usr/local/bin/vps-hop-node.pyz
sudo vps-hop-node.pyz install-runtime --runtime ./runtime
sudo vps-hop-node.pyz harden-host --bundle ./release
sudo vps-hop-node.pyz check --bundle ./release
sudo vps-hop-node.pyz apply --bundle ./release
sudo vps-hop-node.pyz status
```

`harden-host` 会写入 SSH 加固配置（仅允许公钥登录并收紧认证尝试）、`vps-hop-ingress` 主机入站防火墙（按 `hop.yaml` 精确放行端口，并限制 SSH 速率与丢弃无效状态包）及自动安全更新策略。`vps-hop-network.service` 每次启动都会同步写入 `/etc/sysctl.d/90-vps-hop.conf` 并应用传输缓冲（含 16 MiB 套接字上限、BBR、`fq`、关闭空闲慢启动、服务端 TFO、`tcp_rmem` 外观基准）与内核安全参数（松散反向路径过滤与指针/BPF 加固）。Hop 的输出 nftables 表处理标记连接的初始 SYN，并阻断 `vps-hop-relay` 与 `vps-hop-sub` 访问本机回环和私网地址，防止穿越到同机部署的 Web 服务。主机防火墙若全量清空 nftables，需保留 Hop 表，或在载入后重启 Hop 的网络和转发服务。

首次应用时订阅服务会申请短期 IP 证书。应用后通过另一条 SSH 会话确认管理通道，从设备实测订阅、IPv4/IPv6 直出和固定出口，然后运行 `sudo vps-hop-node.pyz confirm`。超过 300 秒未确认时自动回滚，也可运行 `sudo vps-hop-node.pyz rollback`。日志用 `journalctl -u vps-hop-network -u vps-hop-syn -u vps-hop-relay -u vps-hop-subscriptions` 查看；详细加固与隐蔽机制见 [隐蔽性、分流隐私与主机加固](materials/STEALTH_AND_HARDENING.md)。

### 与网站共用 VPS

Hop 的协议入口和订阅使用 10000 以上的端口。网站通过 Cloudflare Tunnel 连接本机回环源站，源站保留私有证书及主机名校验。Hop 的公网 TCP 80 用于 IP 证书的 HTTP-01 验证。若需要由另一服务接收 HTTP-01 请求，可将 `http_challenge_port` 设为独立的内部端口，例如 18080，并让验证转发器保留公网 IP Host 和挑战路径。只允许本机访问该内部端口。以公网 IP 和 18080 为例，验证转发器若是 Caddy，可使用：

```caddyfile
http://198.51.100.10 {
    handle /.well-known/acme-challenge/* {
        reverse_proxy 198.51.100.10:18080
    }
    respond 404
}
```

### 撤销设备

从私有 `hop.yaml` 的 `devices` 移除该设备，构建并确认新发布。该设备的入口认证与订阅同时下线。若日后用同名重新登记且需要轮换凭据，先从私有 `state.json` 移除该设备的状态，再构建。
