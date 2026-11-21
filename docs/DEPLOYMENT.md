# 部署节点

在 Linux 或 WSL 中准备 uv、OpenSSH、curl，使用自己的 SSH 密钥。目标机需要 Ubuntu 24.04、Ubuntu 26.04 或 Debian 13，以及供应商控制台访问权限。先确认初始 SSH 用户、端口、主机公钥和控制端的公网地址。

```sh
uv sync --locked --python 3.14
uv run vps-ops init
W=~/.local/share/vps-network-ops
```

默认工作区是 `~/.local/share/vps-network-ops`。使用 `--workspace` 指定其他目录。交互式命令会询问 Vault 密码，自动执行时用 `--vault-password-file` 指向仅自己可读的密码文件。

把 [host-only.yaml](../examples/host-only.yaml) 或 [direct-egress.yaml](../examples/direct-egress.yaml) 复制为工作区的 `fleet.yaml`。中转示例见 [wg-relay.yaml](../examples/wg-relay.yaml) 和 [commercial-relay.yaml](../examples/commercial-relay.yaml)。将文档地址、私钥文件、管理员公钥和管理 CIDR 换成自己的值。`management.emergency_ipv4_cidrs` 或对应 IPv6 列表应允许当前控制端通过 SSH 管理节点。

在供应商防火墙和宿主机防火墙登记当前 SSH 与公开协议端口。宿主机入口策略可参考 [host-firewall.nft](../examples/host-firewall.nft)，通过现有防火墙独立加载，保留其他业务入口。原生 WireGuard、Tailscale 出口和 TCP 外观需要宿主机在自己的 sysctl 配置启用 `net.ipv4.ip_forward=1`。承载 IPv6 转发时同时启用 `net.ipv6.conf.all.forwarding=1`，依赖 IPv6 路由通告的 WAN 接口设 `accept_ra=2`。

启用公开入口或订阅时，准备自有 cover 域名和订阅域名。域名应直接解析到节点，订阅在 TCP 8443 提供服务。用 `uv run ansible-vault edit "$W/secrets.vault.yaml"` 写入节点的 `cloudflare_dns`。格式见 [secrets.example.yaml](../examples/secrets.example.yaml)，其中的值仅供示例。Cloudflare token 需允许修改指定区域的 DNS TXT 记录。节点协议密钥由控制端生成并保存在 Vault。

```sh
uv run vps-ops principal add --name Owner
uv run vps-ops node apply edge --bootstrap
uv run vps-ops status edge
```

首次部署可使用已授权的云镜像账户。部署安装 `vps-admin` 公钥，验证独立登录与 sudo 后，启用本机回滚计时器，再应用 SSH 和防火墙配置。成功后日常更新使用 `uv run vps-ops node apply edge`。若网络配置导致失联，节点在 300 秒到期后回滚；恢复后可查看当前状态再重试。

## 登记客户端

```sh
uv run vps-ops device add --node edge --principal Owner --name Laptop --policy daily
uv run vps-ops subscription export Laptop --format mihomo --profile auto --output "$W/exports/laptop.url"
```

在 Mihomo 中导入导出的私有订阅 URL。iPhone 的 Shadowrocket 使用 `--format shadowrocket` 导出的链接。订阅格式可以独立选择 `auto`、`native`、`Windows` 或 `Apple`；策略须授权所选外观。TUN 由 `client_rule_groups` 的 `tun_enabled` 控制。

双栈直出需要在节点 `public.ipv6` 填写公网 IPv6，同时开启直出 `egresses.<id>.ipv6` 和设备 `policies.<id>.ipv6`。Windows、Apple 外观用于 IPv4 TCP。IPv6 TCP 通过同一个 VPS 的原生出口发送。没有验证 IPv6 的商业出口继续拒绝 IPv6 目标。

Mihomo 的策略组可设 `domestic_direct: false`，使国内公网默认也走节点。选择 `preferred_protocol: hysteria2` 可把 HY2 设为初始节点，已有客户端保存的选择由客户端管理。Mihomo 使用节点公网 IPv4 连接代理和拉取规则，业务目标可以通过已授权的 IPv6 出口访问。

启用 TUN 后会接管普通 DNS 和 WebRTC 的 UDP 流量。IPv4-only 策略在 TUN 内拒绝 IPv6，DNS 不返回 AAAA。所选出口只支持 TCP 时，匹配该业务组的 UDP 请求会被拒绝。订阅保留各组手动直连选项、局域网访问和节点管理入口。要求代理进程退出后也能阻断联网时，由客户端系统防火墙提供这层保护。Shadowrocket 的节点列表由应用自己的 VPN 和 DNS 设置控制。

使用原生 WireGuard 时，先登记公钥或生成独立密钥，再导出客户端配置。

```sh
uv run vps-ops device wireguard Laptop --generate
uv run vps-ops wireguard export Laptop --output "$W/exports/laptop.conf"
```

启用 Tailscale 后需完成网页登录、出口批准和设备授权。在设备上选择该出口并开启 `accept-dns`。把出口节点的 Tailnet IP 设为 Tailnet 的全局 DNS，启用 **Use with exit node** 与 **Override DNS servers**，并对登记客户端开放 TCP/UDP 53。登记设备时提供其 Tailnet 节点 ID 和地址。

```sh
uv run vps-ops node inspect edge --tailscale-login-output "$W/exports/tailscale-login.url"
uv run vps-ops device tailscale Laptop --tailnet-node-id NODE_ID --ipv4 100.101.102.104
```

受控 WireGuard 中转先部署远端，让远端 peer 和 NAT 生效，再应用入口。商业代理先运行 `probe egress` 并核对所观察的出口，再分配该策略。未验证的 UDP 与 IPv6 路径保持关闭。
