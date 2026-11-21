# 日常运维

在配置所属工作区运行控制端。以下命令以 `edge` 为节点名。

```sh
uv run vps-ops status edge
uv run vps-ops node inspect edge
uv run vps-ops node plan edge --output /tmp/edge-plan.json
uv run vps-ops node apply edge
```

`status` 查看运行状态和外部授权，`inspect` 查看节点事实，`plan` 展示端口、路径、路由和服务。加 `--json` 可供脚本读取。已确认的配置更新可用 `node rollback edge` 回退，同时保留最新撤销记录。

VPN 与网站共用主机时，使用宿主机的独立入口防火墙和转发配置。VPN 更新期间，可在另一个终端通过网站公网地址和本地 Web 网关各发一次请求，并用 `systemctl show UNIT -p MainPID -p InvocationID` 检查网站服务是否重新启动。

设备丢失时运行 `device revoke ID`。只需更换订阅地址时运行 `device rotate-token ID`，然后重新导出链接。节点离线时，控制端会保存意图并返回退出码 4。节点恢复后运行 `security sync edge`。

```sh
uv run vps-ops node update edge --component sing-box
uv run vps-ops node maintenance edge --reboot
uv run vps-ops diagnose edge --duration 10m --output "$HOME/vps-diagnosis"
```

第三方核心按制品锁更新。系统安全更新由发行版定时任务处理。重启会等待当前部署事务结束。诊断临时记录连接信息，输出目录应只允许自己的账户访问。

## 公开 TCP 入口的 BBR

在需要 BBR 的主机上，将 `system/tcp-congestion/public-tcp.py` 安装为 root 所有的 `/usr/local/libexec/vps-ops/public-tcp.py`，并将 `30-tcp-congestion.conf` 放入 `/etc/systemd/system/vps-public.service.d/`。运行 `systemctl daemon-reload`，再运行以下命令应用到在线监听。

```sh
sudo python3 /usr/local/libexec/vps-ops/public-tcp.py bbr
sudo python3 /usr/local/libexec/vps-ops/public-tcp.py read
```

新建的 VLESS 和 AnyTLS 连接继承监听 socket 的算法。HY2 和系统默认 TCP 算法保持原设置。systemd 在 VPN 公共入口启动时重用同一处理。撤下 drop-in 并重新加载 systemd 后，可运行同一工具的 `cubic` 操作将在线监听切回 CUBIC。

## 商业出口额度

在商业出口配置 `quota_bytes` 后，节点每五分钟保存该代理端点的字节计数。以该出口为默认策略的 Mihomo 订阅在 Clash Verge 刷新后显示已用和总额度，实际上传与下载可在 CLI 查看。

```sh
uv run vps-ops quota status edge uk-isp
uv run vps-ops quota calibrate edge uk-isp --used-bytes 123456789 \
  --cycle-start 2026-11-01T00:00:00+00:00 --cycle-end 2026-12-01T00:00:00+00:00
```

校准时填写供应商后台的已用字节和当前计费周期的起止时间，例如 IPRoyal 的 30 天周期。校准前显示节点从启用起的估算，校准后在供应商用量基础上累加节点新流量。`--order-expiry` 可填订单到期时间。

## 加密备份与迁机

在节点的 `backup` 中指定已初始化的 Restic 仓库和 Vault 凭据引用。节点备份保存 VPN 撤销记录和证书数据。日常节点备份使用 SFTP，首次使用前应验证仓库主机公钥。工作区备份使用以下命令。

```sh
uv run vps-ops backup create edge
uv run vps-ops backup restore edge --snapshot SNAPSHOT_ID --target-dir "$HOME/vps-restored"
```

恢复会创建新目录，并合并工作区和备份中的撤销记录。迁机沿用逻辑节点和协议密钥，新节点使用新的 SSH 主机公钥及 Tailscale 身份。

```sh
uv run vps-ops node move prepare edge --target new-node.yaml
uv run vps-ops node move cutover edge
uv run vps-ops node move cutover edge --verify
uv run vps-ops node move retire edge
```

在供应商侧授权新出口 IP，批准新的 Tailnet 节点与 DNS 权限。按 `cutover` 输出切换业务 DNS，再运行 `--verify`。原生 WireGuard 客户端需要重连以重新解析端点。确认新路径可用后退役旧节点。
