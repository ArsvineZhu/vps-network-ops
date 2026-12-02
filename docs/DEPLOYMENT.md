# 构建与应用发布

在 Linux 或 WSL 的仓库目录运行控制端命令。运行时下载使用 `curl`。用 `uv sync --locked` 安装控制端依赖。将 [IPv4-only 示例](../examples/ipv4-only.yaml) 复制到仓库外的私有目录，填入节点地址、TLS 证书名、经验证的公网端口和 REALITY 目标。准备证书链 `certificate.pem`、对应私钥 `tls.key`，以及与清单公钥配对的 URL-safe Base64 REALITY 私钥 `reality.key`。一级目录可用 `umask 077` 创建，Vault 密码文件须为 0600。

```sh
W="$HOME/.local/share/vps-network-ops"
P="$HOME/.config/vps-ops/vault-password"
OUT="$HOME/.local/share/vps-ops/build"
umask 077
mkdir -p "$OUT"
uv run vps-ops --workspace "$W" --vault-password-file "$P" init \
  --fleet /path/to/private/fleet.yaml --certificate /path/to/private/certificate.pem \
  --tls-key /path/to/private/tls.key --reality-key /path/to/private/reality.key
uv run vps-ops --workspace "$W" --vault-password-file "$P" device add laptop --platform windows
uv run vps-ops --workspace "$W" --vault-password-file "$P" build --output "$OUT/release"
uv run vps-ops package-node --output "$OUT/vps-ops-node.pyz"
uv run vps-ops package-runtime --arch amd64 --output "$OUT/runtime"
```

节点使用已有的 3X-UI、nftables、iproute2、OpenSSL、systemd 与 Python 3.12。运行时包提供私有 Mihomo 和 Caddy。选择官方 HY2 后端时，打包命令加 `--hysteria`。Mihomo 的 amd64 包采用 x86-64-v1，以支持未暴露 v3 指令集的 VPS。发行制品和官方 SHA-256 见 [artifacts.lock.yaml](../artifacts.lock.yaml)。

通过已有管理通道传输 `vps-ops-node.pyz`、`runtime` 和私有 `release`。运行时安装后，把私有 `panel.json` 安装到 `/etc/vps-ops/panel.json`，权限为 0600。填写当前面板的回环 HTTP 基地址及获准修改 Xray 设置的 API 令牌。使用自定义面板路径时，将基路径写入 `url`。节点应用器会拼接 API 路径。默认发行版配置路径为 `/etc/vps-ops/current`。

```json
{
  "url": "http://127.0.0.1:64814",
  "token": "<3X-UI API token>"
}
```

```sh
sudo install -m 0755 vps-ops-node.pyz /usr/local/bin/vps-ops-node.pyz
sudo vps-ops-node.pyz install-runtime --runtime ./runtime
sudo install -m 0600 /path/to/private/panel.json /etc/vps-ops/panel.json
sudo vps-ops-node.pyz check --bundle ./release
```

运行时安装只更新 VPS-OPS 自己的可执行程序路径。控制端构建会检查 TLS 私钥、证书有效期和订阅域名。节点检查校验发行版、地址、端口、核心配置、3X-UI API 和 nftables 语法。该检查只读运行状态。

切换前保留已有 SSH，通过实际客户端确认备用入口可用。正式应用会切换业务服务并加载 VPS-OPS 专用 nftables 表。用独立管理连接确认订阅、HY2、RAW、XHTTP 与出站可用，再确认发行版。

```sh
sudo vps-ops-node.pyz apply --bundle ./release
sudo vps-ops-node.pyz status
sudo vps-ops-node.pyz confirm
```

通过独立管理连接确认服务与数据路径后执行 `confirm`。默认 300 秒超时回滚。节点启动时，业务服务等待 `vps-ops-network` 校验当前发布和撤销记录，并加载专用 nftables 表。发布遗漏撤销记录或在未确认时重启，业务服务保持停止。若是重启打断发布，经 SSH 执行 `vps-ops-node.pyz rollback`。控制端和节点输出的发布及订阅材料应按凭据保密。隔离 Ubuntu 验收操作见 [开发指南](DEVELOPMENT.md)。

## 独立 UDP 救援

使用 [救援配置样例](../examples/rescue.yaml) 选择独立 UDP 端口、回环 sshd 端口和非 root 管理账户。这个账户的登录属性和 sudo 权限由节点管理员配置。准备专用 CA 的 `ca.pem`，以及签发的 `server.pem`、`server.key`、`client.pem`、`client.key`。服务端证书须包含 `server_name` 的 DNS SAN 和 `serverAuth`，客户端证书须包含 `clientAuth`。CA 私钥离线保存。另准备独立的 ED25519 SSH 主机密钥和管理员 OpenSSH 公钥。

```sh
uv run vps-ops rescue build --fleet fleet.yaml --spec rescue.yaml --pki rescue-pki \
  --host-key rescue_host_ed25519 --authorized-key admin.pub --output "$OUT/rescue"
```

在节点上放置锁定版本的 `/usr/local/bin/gost`。通过已有管理通道传送 `rescue/server`，在该目录内安装以下文件。

```sh
sudo install -d -m 0755 /etc/vps-ops-rescue
sudo install -m 0600 ca.pem server.pem server.key gost.yaml sshd_config \
  ssh_host_ed25519_key /etc/vps-ops-rescue/
sudo install -m 0644 authorized_keys /etc/vps-ops-rescue/
sudo install -m 0644 ./*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vps-ops-rescue.service
```

在管理设备的 `rescue/client` 目录运行 `gost -C gost.yaml`，在同目录另开终端运行 `ssh -F ssh_config -i /path/to/admin_key rescue-<fleet-name>`。保留原管理连接直到救援端口建立了一次新的 SSH 登录。`endpoint` 默认为清单中的 VPS IPv4，经过端口转发时可显式指定拨号 IPv4。
