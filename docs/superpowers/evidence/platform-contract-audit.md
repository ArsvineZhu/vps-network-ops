# 主机、状态与操作合同核对

核对对象：[ArsvineZhu/vps-network-ops @ 3b1212f6bf7dfb85d6efce9999f16290f5d0aabf](https://github.com/ArsvineZhu/vps-network-ops/tree/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf)。本文件为最终规格提供实现决策；仓库保持只读。

## 1. 已有实现与重写边界

| 真实路径 | 当前行为 | 新实现的处理 |
| --- | --- | --- |
| `pyproject.toml` | 项目 `vps-network-ops`、包 `vps_ops`、入口 `vps-ops`，Python ≥3.12 | 保留三种命名，在同仓工作分支重写；控制端采用 Python 3.14，目标辅助程序保持 Python 3.12 标准库兼容 |
| `src/vps_ops/deploy/client.py`、`bootstrap.sh` | SSH 上传安装包，在 VPS 安装 Ansible 后以 localhost 执行；部署持有 `/var/lib/vps-ops/deploy.lock` | 改为 Linux 控制端执行 Ansible，通过 SSH 管理目标；目标只装限定事务辅助程序 |
| `src/vps_ops/deploy/preflight.py` | 明确拒绝 Ubuntu 24.04/AMD64/root 之外的环境；订阅域名只接受当前单一 A 记录，拒绝 AAAA | 用三发行版、两架构的事实检测替换；双栈按路径能力启用 |
| `src/vps_ops/deploy/base.yaml` | 安装 UFW、启用公开 SSH 放行、强制 systemd-timesyncd；执行系统升级 | 移除 UFW。沿用发行版时间同步服务；SSH 来源和服务监听由 ExposureSpec 管理；更新和重启分离 |
| `src/vps_ops/deploy/apply.yaml` | root 公钥登录继续允许；Tailscale 源固定 Ubuntu noble；forwarding 全局开启 | 建立 `vps-admin`、验证其 sudo 后禁 root 远程登录；按 os-release 选择官方源；仅模块需要时开启 forwarding |
| `src/vps_ops/deploy/server.py` | 生成配置与安装混合；按功能启停单元及 UFW；全体服务 restart；下载 AMD64 Mihomo/Go | 编译纯函数与 Ansible 资源编排分离；按发布差异选择服务；制品按 OS/架构和锁文件选择 |
| `src/vps_ops/forwarding.py` | 自有 nft 表、UFW route allow、直接编辑 ufw-user-forward；WG IPv6 全拒绝；Tailscale 根据 timestamp 推断 profile | 保留按表原子替换的方式，删除 UFW/旧 profile 推断；统一资源分配与原生 L3 语义 |
| `system/tcpfp/network.sh`、`network.py` | netns/veth/sysctl/iptables 混合设置；依赖 UFW 具体链；固定 1.1.1.1 DNS、MTU1500 | 由专门 Ansible 角色和生成网络清单管理；DNS按出口；路径 MTU；NFQUEUE 单引擎 |
| `system/mihomo/mihomo.service` | 非 root、NET_BIND_SERVICE、NoNewPrivileges、只读系统、私有工作目录 | 保留隔离原则，改 sing-box 公共实例；去掉每次 public 服务启动中带 `+` 的 root nft 写入 |
| `system/tcpfp/systemd/tcpfp-windows-test.service` | systemd 加入已建 netns，DynamicUser、无 capabilities、LoadCredential | 复用此成熟权限分离；两个 helper 只改变最终 TCP 的受限部分 |
| `src/vps_ops/deploy/components.py` | 官方 URL+SHA256、下载校验、临时文件原子安装 | 保留思路；锁清单集中管理两架构，编译在控制端/构建环境完成 |
| `src/vps_ops/devices.py`、`identity.py` | VPS `/etc/vps-ops/identity.json` 是权威，先存意图后生成；部署与设备操作共用非阻塞 flock | 移除主机身份写入口，权威移至控制端 Vault；主机保留最新撤销事实以保护回滚 |
| `system/caddy/`、现有 subscription renderer | 静态文件和 Caddy UA 分发已实现 | 继续静态发布，不增加数据库和订阅 Web 应用；拆分请求提示与服务端授权 |

源码链接以固定 commit 的对应路径为准。对 `rollback`、`restore`、`DOCKER`、部署锁和 nft 调用的源码检索后，当前仓库没有网络变更的本机定时回滚，也没有 Docker 共存合同。旧 SQLite 用于用量记录；新身份模型不需要数据库。

## 2. 选定的数据与身份所有权

控制端工作区包含 `fleet.yaml`、`secrets.vault.yaml`、`known_hosts`、`receipts/`。`fleet.yaml` 保存非秘密节点与策略；一个 Vault 文件保存身份目录、协议秘密、订阅 token、WG 密钥、上游秘密和撤销事件。身份元数据一起放入 Vault，保证添加设备或撤销仅需原子替换一个权威文件。不同逻辑节点使用不同身份绑定，设备无需 OS 字段。此工作区与公开仓库分开。

`vps-ops device add/rotate-token/revoke` 是身份的唯一写入口；`vps-ops security sync` 将节点已经持有、控制端缺失的撤销事件合并回 Vault。撤销集合只增不减；撤销设备重新注册必须获得新 Device ID。常规配置修改不创建自动数据迁移层。

目标主机只存生成发布、部署收据和 `/var/lib/vps-ops/security/revocations.json`。没有主机上的 `device add`，没有可写公网 API，没有自研常驻协调进程。撤销文件记录事件 ID、时间、设备 ID、认证名、WG 公钥/源地址、Tailscale 源地址及订阅 token 的 SHA256；不保存原始 token。活动生成物可从控制端重建，撤销事实从备份恢复时取并集。

秘密只在控制端解密内存和受保护的临时目录出现；目标只得到需要运行的子集。Ansible 的相关 task 使用 `no_log: true`、`diff: false`。CLI JSON 和日志只包含标识、状态和路径，默认不输出 token、私钥或密码。完整订阅 URL 只有 `subscription export --output FILE` 写入指定 0600 文件。

## 3. 固定操作合同

### 锁和并发

控制端 `workspace.lock` 使用 `flock(LOCK_EX)`，在读取并原子替换 Vault、生成一次一致快照时持有。网络操作前释放控制端锁。远端 `/run/lock/vps-ops.lock` 串行执行 activate、confirm、rollback、revoke、证书安装。任何代码都不得持有远端锁后再申请控制端锁。

上传与制品下载在远端锁外进行。一个节点同时最多一个 pending deployment；第二个 apply 返回 busy。撤销允许在 pending deployment 期间执行。每次 activate、confirm、rollback 都重新读取撤销集合；准备阶段缓存的集合不能覆盖它。证书续期只安装证书并受控重载相关服务，不改身份。

### 网络变更事务

1. 在目标生成 staging，运行组件 check、nft check、SSH有效配置检查和资源冲突检查。
2. 保存本项目可恢复的规则、路由、SSH drop-in、服务配置和旧发布位置。首次部署保留云镜像的 SSH 配置；不快照整个系统 ruleset。
3. 写 `pending.json`，记录随机 transaction ID、前后发布、deadline、当前 security epoch；先启用 300 秒回滚 timer，再修改网络。
4. 使用 nft 单个 batch 提交自有表；按依赖启动私有 origin、核心、订阅。SSH 保留现有会话，控制端用新 session 验证新管理员、公钥和端口；随后运行该节点启用路径的健康检查。
5. 成功调用 confirm，取消 timer、更新 current 收据。失败或 deadline 到期由本机 rollback 执行。开机 recovery 单元也读取 pending，过期立即回退。
6. rollback 先用最新撤销文件过滤旧发布中的所有用户数组、WG peers 和 Caddy token route，再验证并激活。旧发布不得替换撤销文件。旧发布恢复失败时停止受保护数据面，恢复管理入口并报告 failed-closed。

目标端只实现固定的 `prepare/activate/confirm/rollback/revoke/status` 子命令和固定生成文件类型；不执行清单提供的任意命令。

### 撤销及返回值

先将撤销事件持久化到控制端 Vault，再向节点提交。节点先持久化本地事件和源地址 deny（位于已建立连接放行之前），然后移除 Caddy token route、WG peer、sing-box users 并重启受影响的核心实例。原生连接同步删除对应 conntrack；公共代理按实例 restart，接受小团队短暂停顿。普通 reload 不作为断开现有认证连接的完成标准。

返回码固定为：0 完成；2 配置或参数不满足；3 应用失败且已回退/关闭数据面；4 已保存意图但节点离线或尚未生效；5 节点忙；1 其他运行错误。JSON 必须有 `status`（applied、persisted_pending、rolled_back、failed_closed、busy）、`node_id`、`transaction_id`（无则 null）、`security_epoch` 和具体失败项。离线 revoke 不输出“已生效”。

## 4. nft、路由与共存资源

| 资源 | 固定归属 |
| --- | --- |
| `inet vps_security` | 撤销源地址集合；input/forward priority -20；不随发布回退 |
| `inet vps_guard` | input priority 10、forward priority -10、output priority 10；服务、来源、出口及私网 ACL |
| `inet vps_tproxy` | prerouting priority -150；仅明确 WG/Tailscale 入接口和授权源的透明接入 |
| `ip vps_nat`、`ip6 vps_nat` | postrouting priority 100；只有本项目需 NAT 的源和出口 |
| `mark 0x01000000/0xff000000` | TProxy local routing；设置时保留低 24 位 |
| 路由表 10000 / pref1000 | TProxy 的 IPv4/IPv6 local default lo |
| 路由表 10101–10132 / pref1101–1132 | WG egress `route_slot=1..32`；接口 `wg-eg1..wg-eg32`，按代理绑定源地址选路 |
| pref2002–2254 | 原生 WG device slot2..254，按 peer `/32`、`/128`选 WG egress 表 |
| 接入 WG | `wg-clients`，默认 IPv4 `10.88.0.0/24`；IPv6 ULA 由节点显式配置，冲突必须在 apply 前拒绝 |
| netns | `vps-win`、`vps-apple`；veth `vp-win0`、`vp-apl0`；范围由配置给定并校验不与已有路由重叠 |

Tailscale 默认规则优先级 5210 起；项目 source/mark PBR 位于其前，只匹配项目业务，保留 table52 及 Tailscale 内部对象。Tailscale 使用 bits16–23，本项目仅分配最高8位。[官方规则范围](https://tailscale.com/docs/reference/troubleshooting/network-configuration/lan-traffic-overlapping-subnets)、[官方源码](https://github.com/tailscale/tailscale/blob/main/util/linuxfw/linuxfw.go)

WG 表的工作 default metric100；永久 `unreachable default metric32760`。OUTPUT 在 ct established 之前禁止绑定 WG 源地址经其他接口发送；原生 WG 受限来源的 FORWARD 同样限定出口。WG 外层 endpoint UDP 不打项目 mark，按 underlay 发送。删默认路由、删 ip rule、删接口地址和远端断线均应关闭受保护业务。

UFW 不进入新安装。nft 不执行 `flush ruleset`，不改 Tailscale 表，不清空其他网站规则。INPUT 由主机角色管理默认拒绝并声明已有服务；FORWARD 仅强约束项目入口/namespace/出口，其他流量继续交给其所有者。未经声明的 WAN→容器发布由 Docker 接入规则拒绝。

同机网站默认非特权 systemd 服务或 rootless Podman，监听 loopback。可选 Docker 固定 `firewall-backend=iptables`、iptables-nft、`ip-forward-no-drop=true`、`allow-direct-routing=false`，保留 Docker 的规则生成。项目在 DOCKER-USER 只管理一个带注释 jump 到 `VPS-OPS-DOCKER`，链中处理 WAN→容器原始目的端口的允许列表与拒绝；其他流量 RETURN。重启 Docker 后重新确认 jump 存在；不改 Docker 内部链或整表。项目自己的 nft drop 仍优先阻断隧道旁路。[Docker backend 和 forward 行为](https://docs.docker.com/engine/network/packet-filtering-firewalls/)、[DOCKER-USER 与 DNAT 原目的匹配](https://docs.docker.com/engine/network/firewall-iptables/)

## 5. SSH、依赖与证书确定项

控制端 Python3.14、ansible-core2.22.0、Pydantic2.14.3、PyYAML6.0.3、cryptography50.0.2，生成并提交 uv.lock。目标仅依赖发行版 Python3.12+ 与标准库。Ansible2.22 controller要求Python3.13+，目标支持Python3.9–3.15；这组选择覆盖三种目标系统。[Ansible](https://docs.ansible.com/projects/ansible-core/2.22/reference_appendices/release_and_maintenance.html)、[Pydantic](https://pypi.org/project/pydantic/)、[PyYAML](https://pypi.org/project/PyYAML/)、[cryptography](https://cryptography.io/en/stable/changelog/)

首次 SSH 使用工作区专用 known_hosts 与 `StrictHostKeyChecking=accept-new`，将首次观察 key 和 fingerprint 写入收据；已有 key 改变时立即失败。节点清单可预置提供商控制台取得的 Ed25519 host public key，该模式首连即 strict=yes。迁移显式登记新机器 host key，不删除全局 known_hosts，不使用 `StrictHostKeyChecking=no`。首次 bootstrap 可使用云端 root/Ubuntu 管理账户；新 `vps-admin` 公钥和 sudo -n 验证通过后才关闭 root 和密码登录。

DNS-01 固定 acme.sh3.1.6、Cloudflare dns_cf、Let's Encrypt、ECDSA P-256。代码只读 `/opt/vps-ops/acme/3.1.6`，账户/中间证书目录 `/var/lib/vps-ops/acme` 归专用 `vps-acme`。CF_Token 与 CF_Zone_ID 从 systemd LoadCredential 读取，只传给该 oneshot 的 acme 子进程；account.conf 保持0600。逐域执行 `--issue --dns dns_cf --dnssleep 60 --keylength ec-256 --server letsencrypt`；日 timer执行 `--cron`，禁脚本自升级。根权限安装 hook 校验 SAN、密钥匹配、期限，原子复制到 `/etc/vps-ops/tls/<certificate_id>/`，随后重载/重启明确消费者。

Caddy拆三个实例：cover用户 `vps-cover`，读取 cover证书组；subscription用户 `vps-sub`，读取 subscription证书组和静态订阅；web用户 `vps-web`，只读网站根目录。公共 sing-box 加入 cover TLS组，不能读 subscription文件；web账户没有任何代理/订阅秘密访问。证书issuer不运行公开 listener。[acme.sh3.1.6](https://github.com/acmesh-official/acme.sh/releases/tag/3.1.6)、[Cloudflare插件](https://github.com/acmesh-official/acme.sh/blob/3.1.6/dnsapi/dns_cf.sh)

## 6. 必须进入实施计划的外部行为验证

1. `test_pending_apply_revoke_then_rollback_never_restores_device`：pending apply期间撤销，timer回退旧发布，旧token404、旧三协议认证失败、旧WGpeer不存在。
2. `test_offline_revoke_returns_persisted_pending`：Vault已写事件、节点不可达，exit4；恢复后security sync/apply完成，exit0。
3. `test_docker_restart_preserves_tunnel_egress_and_blocks_public_publish`：未声明0.0.0.0发布被拦；loopback网站正常；Docker重启不改变WG/TS出口。
4. `test_wg_route_failures_do_not_use_main`：删rule/route/interface逐项尝试，公网抓包没有受保护目标流量，管理可达。
5. `test_first_deploy_recovers_ssh_after_deadline`：不confirm，300秒后旧管理路径恢复；成功部署后root和密码登录被拒。
6. `test_service_file_permissions`：web/cover/sub/core各用户读取不属于自己的秘密失败；公开核心cap只含NET_BIND_SERVICE。
7. 三发行版实际VM各完成一次clean apply、重复apply、重启、故意断联回滚；amd64与arm64各至少一套完整出口路径。

下一份最终Spec将把本文件的合同与协议/上游源码核对合并，附完整示例、接口和任务路径。这里没有实现生产平台。
