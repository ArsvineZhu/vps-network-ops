# 构建与应用发布

在仓库目录使用 Python 3.14 和 `uv` 运行控制端命令，`uv sync --locked` 安装依赖。所有运行时制品摘要锁定在 [artifacts.lock.yaml](../artifacts.lock.yaml)。

## 边缘节点

将 [ipv4-only.yaml](../examples/ipv4-only.yaml) 复制到仓库外的私有目录并填写节点参数，准备 TLS 证书链、私钥和 REALITY 私钥。Vault 密码文件权限设为 0600。

```sh
W="$HOME/.local/share/vps-network-ops"
P="$HOME/.config/vps-ops/vault-password"
OUT="$HOME/.local/share/vps-network-ops/build"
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

节点需要 3X-UI、nftables、iproute2、OpenSSL、libnetfilter-queue1、systemd 和 Python 3.12+。将 `vps-ops-node.pyz`、`runtime`、`release` 和 0600 权限的 `panel.json` 传至节点后执行：

```sh
sudo install -m 0755 vps-ops-node.pyz /usr/local/bin/vps-ops-node.pyz
sudo vps-ops-node.pyz install-runtime --runtime ./runtime
sudo vps-ops-node.pyz check --bundle ./release
sudo vps-ops-node.pyz apply --bundle ./release
sudo vps-ops-node.pyz status
sudo vps-ops-node.pyz confirm
```

## 中转跳板

将 [hop.yaml](../examples/hop.yaml) 复制到仓库外的私有目录并填写节点地址、REALITY 目标、商业 SOCKS5 出口和设备列表。构建命令会自动生成并持久化 `state.json`，同时输出节点发布包和客户端订阅清单。

```sh
uv run vps-ops hop build --dir /path/to/private/hop --output "$OUT/hop-release"
uv run vps-ops package-node --output "$OUT/vps-ops-node.pyz"
uv run vps-ops package-runtime --kind hop --arch amd64 --output "$OUT/hop-runtime"
```

在 Debian 13 或 Ubuntu 24.04 节点安装运行时并应用发布。`hop apply` 会配置 nftables 白名单、SSH 参数、BBR、自动安全更新、策略路由、SYN 队列服务以及 sing-box 与 Caddy 单元，并启用 300 秒回滚计时器。确认新 SSH 登录、订阅和直出/商业出口正常后执行 `confirm`。

```sh
sudo install -m 0755 vps-ops-node.pyz /usr/local/bin/vps-ops-node.pyz
sudo vps-ops-node.pyz install-runtime --runtime ./hop-runtime --root /etc/vps-hop
sudo vps-ops-node.pyz hop apply --bundle ./hop-release
sudo vps-ops-node.pyz hop status
sudo vps-ops-node.pyz hop confirm
```

## 独立 UDP 救援

使用 [rescue.yaml](../examples/rescue.yaml) 配置救援端口与回环 sshd，准备专用 CA 与客户端/服务端证书后构建：

```sh
uv run vps-ops rescue build --fleet fleet.yaml --spec rescue.yaml --pki rescue-pki \
  --host-key rescue_host_ed25519 --authorized-key admin.pub --output "$OUT/rescue"
```

将 `rescue/server` 安装到 `/etc/vps-ops-rescue/` 并启用 `vps-ops-rescue.service`。管理端在 `rescue/client` 启动 `gost -C gost.yaml` 后用 `ssh -F ssh_config` 登录。
