# VPS Network Ops 实现规格

读者：Arsvine 与接手实现的 Coding Agent。日期：2026-11-19。

## 1. 要交付的产品

在现有 [ArsvineZhu/vps-network-ops](https://github.com/ArsvineZhu/vps-network-ops) 的新工作分支重写当前产品，保留项目名 `vps-network-ops`、Python 包 `vps_ops` 和 CLI `vps-ops`。固定参考 commit 为 `3b1212f6bf7dfb85d6efce9999f16290f5d0aabf`。实现者直接修改源头、调用方、示例和有效测试，删除被替换的实现；不维护新旧产品并行、旧状态格式升级或兼容入口。已有真实用户凭据不作为开发残留删除，实施期间不自动修改现有生产节点。

产品服务个人和小型可信群体，覆盖三个可组合场景：

1. **Host**：新 VPS 的账户、SSH、权限、防火墙、更新、证书、健康检查、备份和同机网站隔离。
2. **Egress**：VPS 本身作为出口，提供 VLESS + REALITY + Vision、Hysteria2、AnyTLS、原生 WireGuard 和 Tailscale；管理 MTU/MSS，按需启用范围有限的 TCP 外观。
3. **Relay**：将授权流量送往第二台受控 WireGuard 出口或商业 SOCKS5/HTTP CONNECT 出口，使出口身份稳定、DNS 同路、失败关闭。

一台 VPS 可以同时运行三个场景和普通网站。管理、更新、证书续期和网站服务独立于用户的商业出口。实现结果必须可以从干净 VPS 完整部署，迁往另一台新机器，再撤销旧机器授权。

选用成熟协议、内核网络、现成客户端、Ansible、Caddy 与 restic。自研范围限于配置和授权模型、生成器、薄 CLI、受限节点事务、能力探针和一个可选 SYN 处理器。自研密码协议、完整 OS TCP 模拟、ACK/RTT 延迟伪装、流量机器学习对抗、全新跨平台客户端、通用 MASQUE、多路径系统与独立匿名网络不进入本轮。

本文件包含实现必需的决定；实施计划给出文件、任务依赖和验收命令；交接包 `reference/` 给出完整示例和格式合同。`evidence/` 是固定源码的追溯材料，实施无需前次聊天或旧规格。

## 2. 支持矩阵与固定技术栈

| 层 | 选择与要求 |
| --- | --- |
| 目标 OS | Ubuntu 24.04 LTS、Ubuntu 26.04 LTS、Debian 13；amd64 和 arm64 |
| 系统基线 | Ubuntu24：Linux6.8/systemd255；Ubuntu26：Linux7.0/systemd259；Debian13：Linux6.12/systemd257；应用当前安全更新，按实际能力检测 |
| 虚拟化 | 完整 VM/KVM；需要 TUN、kernel WireGuard、netns、nftables、cgroup v2 |
| 控制端 | Linux、uv 管理 Python3.14、argparse CLI；Pydantic2.14.3、PyYAML6.0.3、cryptography50.0.2、ansible-core2.22.0 |
| 目标辅助程序 | `/usr/bin/python3`，兼容 Python3.12–3.15，仅标准库，不安装控制端依赖和 Ansible |
| 配置与秘密 | `fleet.yaml` + 一个 `secrets.vault.yaml`；Ansible Vault，密码留控制端；无身份数据库 |
| 连接数据面 | sing-box1.14.4，同一制品运行公共实例和必要的私有实例 |
| 原生三层 | Linux WireGuard、官方 tailscaled，Tailscale kernel mode |
| Web | Caddy2.11.9，cover/订阅/网站三个隔离实例；可选 cloudflared |
| 证书 | acme.sh3.1.6、Cloudflare DNS-01、Let's Encrypt、ECDSA P-256 |
| 网络 | nftables + iproute2；无 UFW；不用全主机 sing-box TUN 自动路由 |
| TCP 外观 | 缩减重写现有 Go/NFQUEUE；一个生产引擎，两个可选 netns helper |
| 备份 | restic；权威工作区及必要节点/网站数据加密保存 |

Ubuntu24标准安全维护至2029年，Ubuntu26至2031年；Debian13完整支持至2028-08-09、LTS至2030-06-30。Ubuntu26 AMD64云镜像检查 AMD64v3 CPU 要求。Windows通过 WSL/Linux 环境运行控制端；正式部署验收使用 Linux。

版本依据：[Ubuntu生命周期](https://ubuntu.com/about/release-cycle)、[24.04](https://documentation.ubuntu.com/release-notes/24.04/)、[26.04](https://documentation.ubuntu.com/release-notes/26.04/changes-since-previous-interim/)、[云镜像CPU](https://documentation.ubuntu.com/release-notes/26.04/summary-for-lts-users/)、[Debian13](https://www.debian.org/releases/trixie/)、[Ansible2.22矩阵](https://docs.ansible.com/projects/ansible-core/2.22/reference_appendices/release_and_maintenance.html)、[Pydantic](https://pypi.org/project/pydantic/)、[cryptography](https://cryptography.io/en/stable/changelog/)、[sing-box1.14.4](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4)、[acme.sh3.1.6](https://github.com/acmesh-official/acme.sh/releases/tag/3.1.6)。

`uv.lock` 锁 Python 依赖；`artifacts.lock.yaml` 锁第三方版本、每架构 URL、SHA256 和上游校验来源。sing-box禁止使用1.15预发布字段。Tailscale、cloudflared、restic由实施任务从官方稳定源生成实际锁条目；首次apply在缺少条目时失败，不临时拉latest。发行版安全包按安全仓库更新。Go构建沿用1.27.4及go.sum，不在VPS安装编译工具链。

## 3. 数据路径与权限边界

```mermaid
flowchart TD
    Client[现成客户端] --> Public[三协议公共实例]
    Client --> Native[内核 WG / Tailscale]
    Public --> Direct[VPS 直出]
    Public --> WG[内核 WG 上游]
    Public --> Proxy[商业连接代理]
    Native --> Kernel[内核源授权与路由]
    Kernel --> Direct
    Kernel --> WG
    Kernel --> TProxy[受限私有 TProxy]
    TProxy --> Proxy
    Control[控制端配置与 Vault] -. 生成并部署 .-> Public
    Control -. 配置 .-> Kernel
```

| 路径 | 目标侧 TCP 起点 | 目标看到的 IP | 语义 |
| --- | --- | --- | --- |
| 三协议→VPS | VPS代理/profile helper | VPS | 连接代理 |
| 原生 WG/Tailscale→VPS NAT | 客户端系统 | VPS | 原始三层转发 |
| Mihomo WG outbound→VPS | 客户端用户态栈 | VPS | TCP在客户端生成，RTT包含客户端→VPS |
| 原生 WG/Tailscale→受控 WG | 客户端系统 | 第二台出口 | 保持三层 |
| 三协议→内核 WG | 入口VPS | 第二台出口 | VPS建立最终TCP，再经WG |
| 任一入口→商业 SOCKS/CONNECT | 提供商代理 | 商业出口 | 连接代理；无通用ICMP，UDP按能力 |

`client_tls_profile`影响客户端到入口的TLS；`egress_tcp_profile`影响本VPS建立的最终TCP。它们不改变浏览器Cookie、浏览器HTTP/TLS、ASN、IP历史或提供商建立的TCP。不给用户HTTPS做MITM。国内直连及广告/业务分流在客户端执行；已进入VPS的流量不能变成客户端本地直出。[Tailscale两种路由模式](https://tailscale.com/docs/reference/kernel-vs-userspace-routers)

### 3.1 进程和文件权限

| 单元/用户 | 网络与能力 | 可读秘密及可写位置 |
| --- | --- | --- |
| `vps-public.service` / `vps-proxy` | TCP443、UDP443、TCP9443；仅 NET_BIND_SERVICE | 自己的sing-box配置、cover证书；`/var/lib/vps-ops/public` |
| `vps-transit.service` / `vps-transit` | TProxy IPv4 15080 / IPv6 15081；NET_RAW、NET_BIND_SERVICE（回复 UDP 53） | 自己的上游/路由配置；无订阅权限 |
| `vps-tcp-win.service`、`vps-tcp-apple.service` | netns内SOCKS1080；NetworkNamespacePath；无capability | 各自LoadCredential，无宿主密钥目录权限 |
| `vps-syn-win.service`、`vps-syn-apple.service` / `vps-syn` | 对应netns，NFQUEUE4949，Type=notify；仅NET_ADMIN，AF_NETLINK/AF_UNIX/AF_INET | 固定队列配置，只有计数，不读代理/订阅秘密 |
| `vps-cover.service` / `vps-cover` | 127.0.0.1:10443 TLS、10480 HTTP | `vps-cover-tls`证书组、只读`/srv/vps-cover` |
| `vps-sub.service` / `vps-sub` | TCP8443 directTLS、私有Unix admin socket | `vps-sub-tls`证书组、只读订阅树 |
| `vps-web.service` / `vps-web` | 127.0.0.1:8080 | 网站根和声明的本机应用地址，无代理秘密 |
| `cloudflared.service` / `cloudflared` | 主动连接Cloudflare、访问8080 | 当前tunnel credential |
| `vps-cert-renew.service` / `vps-acme` | 短时HTTPS/DNS出站，无监听 | DNS credential、ACME账户和中间证书 |
| tailscaled / 内核WG | 官方daemon/内核权限 | 各自密钥，不复用公共实例权限 |
| 节点事务 / root oneshot | nft、iproute2、wg、systemd、固定文件 | staging/release/ledger，无网络管理API |

`vps-proxy`和`vps-cover`加入`vps-cover-tls`；`vps-sub`独占`vps-sub-tls`。目录0750、证书私钥0640、原始秘密0600。公共服务统一NoNewPrivileges、ProtectSystem=strict、ProtectHome、PrivateTmp、UMask0077、LimitCORE0，逐项声明ReadWritePaths和AddressFamilies。公共核心不获得NET_ADMIN、SYS_ADMIN或setns。固定版 sing-box 的 TProxy UDP 回复需要绑定原始源端口，私有 transit 用 NET_BIND_SERVICE 回发 UDP 53，并用 NET_RAW 设置透明套接字。

## 4. 唯一状态所有者与模型

### 4.1 控制端工作区

默认 `~/.local/share/vps-network-ops/`，位于公开仓库外，目录0700。

| 路径 | 用途 |
| --- | --- |
| `fleet.yaml` | 人工编辑节点、策略、出口、曝光、网站和备份设置 |
| `secrets.vault.yaml` | 唯一身份/秘密权威：Principal、Device、凭据、token、密钥、撤销事件 |
| `known_hosts` | 工作区SSH host key，改变时拒绝连接 |
| `workspace.lock` | 控制端flock，短时保存身份和生成一致快照 |
| `capabilities/<node>/<egress>.json` | 端点能力结果，可重新探测，不授权新出口 |
| `receipts/<node>.json` | 部署状态、安全epoch、机器指纹和健康结果，无秘密 |
| `exports/` | 显式导出的订阅URL/WG配置，0600，不进入日志 |

身份元数据与秘密放同一Vault，添加或撤销只原子替换一个权威文件。用`ansible-vault view`读取到内存；保存时仅workspace.py的私有Vault serializer递归读取SecretStr真实值，将UUID/时间转换为规范字符串，通过stdin调用`ansible-vault encrypt --output <temporary>`，fsync后os.replace。不能用SecretStr默认model_dump输出重新保存Vault。密码来自`--vault-password-file`或交互输入，不接受argv明文密码。秘密Ansible task统一no_log=true、diff=false。

明文staging优先放`$XDG_RUNTIME_DIR/vps-ops/<transaction_id>`，0700目录和0600/0640文件，操作后清理。目标只接收运行子集，不接收整个Vault或解锁密码。

### 4.2 目标状态

`/var/lib/vps-ops/releases/<generation>/`保存root-only生成发布；`current`标记活动发布。generation由规范化节点输入、秘密输入、影响配置的facts、security epoch、制品锁及renderer代码revision计算SHA256；文件各自的SHA256另存manifest，避免路径摘要循环。保留当前及最近两个可用发布。服务读取按组授权的`/etc/vps-ops/`活动副本；静态订阅复制到root:vps-sub的独立树。不能让服务通过root-only release目录的symlink读取文件。

`/var/lib/vps-ops/security/revocations.json`是主机持久安全事实；`/var/lib/vps-ops/transaction/pending.json`是未确认事务；`receipt.json`是完成状态。均root:root0600。目标没有`device add`或策略编辑入口，一次性helper只处理固定事务、撤销、状态与证书安装。

`security sync NODE`合并控制端与节点撤销事件，取并集写回Vault。节点epoch较高时，apply先同步并重编译。撤销集合只增不减，重新注册使用新Device ID。旧发布或旧备份不得替换当前撤销集合。

### 4.3 类型合同

Pydantic统一extra=forbid，解析后对象不可变。引用使用稳定ID，显示名仅展示。字段集合及约束如下，具体输入见第5节和reference文件。

| 类型 | 字段和约束 |
| --- | --- |
| `Fleet` | nodes:dict[str,NodeSpec]，key为小写slug1–32字符 |
| `NodeSpec` | ssh、roles、public、ingress、management、egresses、policies、dns、client_rule_groups、tcp_appearance、website、containers、maintenance、backup；host角色必有 |
| `SSHSpec` | host、port、bootstrap_user、admin_user固定vps-admin、identity_file、host_key可空；未知key首连accept-new，其余strict=yes |
| `Principal` | UUID、display_name、active；停用时撤销全部Device |
| `Device` | UUID、kind:client/relay、principal_id、node_id、slot2..254、name、policy_id、status、created_at、subscription、variants、wireguard、tailscale；slot按节点单调分配且不复用；无OS必填项；relay只持WG材料 |
| `CredentialVariant` | UUID、profile:native/Windows/Apple、auth_name、vless_uuid、hy2_password、anytls_password；vless_uuid也是秘密，验证UUID格式后按SecretStr保存 |
| `WireGuardDevice` | public_key、private_key可空、ipv4/32、ipv6/128可空；地址由Device.slot分配，导入公钥不生成私钥 |
| `TailscaleDevice` | tailnet node ID、IPv4、可选IPv6；管理员登记，tailnet grants授权 |
| `DirectEgress` | kind=direct、ipv4、ipv6 |
| `WGEgress` | kind=wireguard、route_slot1..32、peer_node_id、peer_device_id、secret_ref、mtu；endpoint、公钥和本端地址从远端node/relay peer唯一派生 |
| `CommercialEgress` | kind=commercial、protocol:socks5/http-connect/https-connect、endpoint、authentication、identity、udp、ipv6_targets、tls_server_name仅https-connect使用 |
| `PolicySpec` | egress、resolver、allowed_tcp_profiles、udp、ipv6、require_encrypted_upstream、client_rule_group；failure固定block |
| `TcpAppearanceSpec` | enabled、profiles；disabled只允许native；本轮Windows/Apple只用于IPv4-only direct policy，授权非native与ipv6=true组合拒绝 |
| `ExposureSpec` | service、listen地址、protocol、port、sourceCIDRs、owner；同IP/协议/端口唯一所有者 |
| `CapabilityResult` | endpoint_digest、tested_at、probe_version、tcp/udp/ipv6/tls状态、observed_exit、reason |
| `ResolvedPath` | Device/variant→入口→egress、tcp_origin、packet_forwarding、DNS tag、UDP/IPv6、encrypted_hops；由编译器生成 |
| `RevocationEvent` | event_id、kind:device/subscription_token、node_id、security_epoch、created_at、device_id、auth_names、token_sha256、wg_public_keys、source_cidrs；token事件只有token_sha256集合非空 |
| `CompiledNode` | node_id、input_digest、security_epoch、NodeSpec、所需秘密子集、devices、paths、exposures、network_plan、services、device_index、health_checks；render_bundle再生成文件，无用户自定义脚本 |

三协议users[].name必须明确且非空：`p_<principal_uuid无连字符>__v_<variant_uuid无连字符>`。同变体三协议共用name，不同变体不同name。auth_user精确匹配此字段。VLESS UUID和两种密码独立且全实例不重复；AnyTLS按密码索引用户。[稳定源码](https://github.com/SagerNet/sing-box/tree/v1.14.4/protocol)

校验拒绝未知引用、重复认证名/秘密、端口冲突、子网重叠、未授权profile、商业direct fallback、HTTP CONNECT UDP、SOCKS TLS字段、缺失地址族、DNS循环、未验证商业能力及资源冲突。修改endpoint的host/port/protocol/auth模式后，原CapabilityResult失效。

## 5. 完整最小配置

这是本产品模型，renderer再生成sing-box/Caddy/WG/nft配置。真实值写入独立工作区；文档地址用于示例。

```yaml
nodes:
  edge:
    ssh:
      host: 203.0.113.10
      port: 22
      bootstrap_user: root
      admin_user: vps-admin
      identity_file: ~/.ssh/id_ed25519
      host_key: null
    roles: [host, egress]
    public:
      ipv4: 203.0.113.10
      ipv6: null
      endpoint_host: edge.example.net
    management:
      admin_public_keys: ["ssh-ed25519 REPLACE_WITH_ADMIN_PUBLIC_KEY"]
      emergency_ipv4_cidrs: [198.51.100.20/32]
      emergency_ipv6_cidrs: []
      tailscale_admin_ipv4_cidrs: [100.101.102.103/32]
      tailscale_admin_ipv6_cidrs: []
      fail2ban: false
    ingress:
      reality: {enabled: true, port: 443, cover_host: cover.example.net, target: "127.0.0.1:10443"}
      hysteria2: {enabled: true, port: 443, server_name: cover.example.net}
      anytls: {enabled: true, port: 9443, server_name: cover.example.net}
      subscription: {enabled: true, host: sub.example.net, port: 8443}
      wireguard: {enabled: true, port: 51820, ipv4_pool: 10.88.0.0/24, ipv6_pool: null, mtu: auto}
      tailscale: {enabled: true, advertise_exit_node: true, tag: "tag:vps-edge"}
    dns:
      resolvers:
        default:
          url: https://cloudflare-dns.com/dns-query
          bootstrap_ipv4: [1.1.1.1, 1.0.0.1]
          bootstrap_ipv6: []
    egresses:
      local: {kind: direct, ipv4: true, ipv6: false}
    policies:
      daily:
        egress: local
        resolver: default
        allowed_tcp_profiles: [native]
        udp: true
        ipv6: false
        require_encrypted_upstream: false
        client_rule_group: personal
    client_rule_groups:
      personal: {domestic_direct: true, adblock: true, reject_services: [openai, anthropic], tun_enabled: false}
    tcp_appearance: {enabled: false, profiles: []}
    website:
      enabled: false
      hostname: www.example.net
      root: /srv/vps-web
      tunnel_secret_ref: cloudflare_tunnel
    containers: {runtime: none, public_ports: []}
    maintenance:
      security_updates: true
      automatic_reboot: false
      reboot_calendar: "Sun *-*-* 19:00:00 UTC"
      journal_max_use: 256M
      journal_retention: 7d
    backup: {enabled: false, repository: null, secret_ref: null, include_paths: []}
```

Vault解密后包含node_secrets、upstream_secrets、principals、devices、revocations。node_secrets按启用能力要求：REALITY才需私钥/shortID，原生WG才需WG私钥，公开TLS服务才需CloudflareDNS credential和ACME email；纯Host/纯WG出口不要求无用秘密。principal/device命令生成实际UUID、256-bit token、独立密码和密钥，不复制示例常量。reference/secrets.example.yaml给出完整client例；secrets-wg-relay.example.yaml包含无CF/REALITY材料的纯WG远端。

启用TCP外观时，同时设置`tcp_appearance: {enabled: true, profiles: [Windows, Apple]}`和策略`allowed_tcp_profiles: [native, Windows, Apple]`。原生WG固定native；商业以及本轮受控WG代理路径固定native。只生成实际授权的凭据变体。

## 6. 主机安全与网络所有权

### 6.1 新机器初始化

等待cloud-init结束，读取os-release、架构、CPU、默认路由/接口、公共地址、IPv6、已监听端口、nft/iprule/路由、磁盘和必要内核能力。接口名来自事实，不复制旧网卡名。保留云镜像的主地址、DHCP、netplan/systemd-networkd配置。

首次SSH使用工作区known_hosts和accept-new，记录指纹；预置host public key则strict=yes，已知key变化立即失败。bootstrap可用云端root/Ubuntu账户；创建vps-admin及公钥、授予sudo管理权，新SSH session执行`sudo -n true`成功后，才设PermitRootLogin=no、PasswordAuthentication=no、KbdInteractiveAuthentication=no、PubkeyAuthentication=yes、MaxAuthTries=3、LoginGraceTime=30、MaxStartups=10:30:60。drop-in取得确定优先位置，运行`sshd -t`和`sshd -T -C user=vps-admin,host=<host>,addr=<controller_ip>`。不用StrictHostKeyChecking=no。

SSH仅允许管理CIDR/tailnet；公开break-glass来源显式登记。fail2ban默认关闭，启用时只保护外露SSH，使用journal/nft banaction并忽略管理CIDR。支持PerSourcePenalties的OpenSSH使用其默认保护，Ubuntu24不生成不支持的选项。保留AppArmor。ICMP错误、ICMPv6、NDP和PMTU报错保持可用，不为减少扫描数关闭它们。

### 6.2 唯一网络资源分配

**主机INPUT默认drop；FORWARD的base policy为accept，只约束本项目接入、出口和容器曝光。** 未归本项目所有的转发交给其服务管理。OUTPUT base policy为accept，对代理UID、WG绑定源、helper和受保护出口精确限制。这一选择用于所有模板和验收。

| 资源 | 固定用途 |
| --- | --- |
| `inet vps_security` | input/forward priority -20，撤销来源deny；不随发布回滚 |
| `inet vps_guard` | input priority10、forward priority-10、output priority10；曝光、项目源/出口、私网/metadata ACL |
| `inet vps_tproxy` | prerouting priority-150；指定WG/TS源的TPROXY |
| `ip vps_nat`、`ip6 vps_nat` | postrouting priority100，仅匹配项目源与出口 |
| mark `0x01000000/0xff000000` | TProxy local route；写入时`(old & 0x00ffffff) | 0x01000000` |
| rule pref1000、table10000 | 标记流量→local default dev lo，按已启地址族生成 |
| pref1101..1132、table10101..10132 | route_slot1..32的WG绑定源；接口wg-eg1..wg-eg32 |
| pref2002..2254 | 原生WG Device slot2..254的/32、/128源→对应WG表 |
| pref3002..3254 | 已登记Tailscale Device slot2..254的/32、/128源→对应WG表 |
| `wg-clients` | 接入WG；默认10.88.0.0/24；IPv6池显式配置 |
| UDP 51901–51932 | 受控 WG `route_slot` 对应的本地外层端口，仅向锁定端点放行 |
| `vps-win`、`vps-apple` | TCP外观netns；veth vp-win0/vp-apl0；默认10.89.1.0/30、10.89.2.0/30 |
| TProxy监听 | IPv4端口15080，IPv6端口15081；按nfproto捕获，不开启未支持的地址族 |

预检拒绝已有编号和子网冲突，不抢占其他服务。只替换上述自有表，用单个nft batch提交；禁止flush ruleset。撤销deny、受保护WG源的出口限制先于ct established/related允许规则。[nft原子替换](https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement)

Tailscale使用netfilter-mode=on，保留table52、5200–5500优先级和bits16–23的mark。项目PBR位于其前但只匹配项目业务。tailnet访问宿主按服务/来源授权，不全接口放行。客户端源由WG AllowedIPs和Tailscale身份/grants保护；禁止冒用未登记源、peer互访和访问宿主私有服务。[Tailscale规则](https://tailscale.com/docs/reference/troubleshooting/network-configuration/lan-traffic-overlapping-subnets)、[mark源码](https://github.com/tailscale/tailscale/blob/main/util/linuxfw/linuxfw.go)

### 6.3 同机网站、容器和Cloudflare

默认网站为非特权systemd进程或rootless Podman，应用/数据库绑定loopback，Caddy8080反代。Cloudflare Tunnel主动连接→Caddy8080；公共网站正常访问，管理后台独立使用tailnet或Cloudflare Access。

选Docker时固定daemon参数firewall-backend=iptables、iptables-nft、ip-forward-no-drop=true、allow-direct-routing=false，保留Docker规则生成。项目在DOCKER-USER只拥有一条带vps-ops注释的jump及自己的VPS-OPS-DOCKER链：放行已声明公网端口和来源，拒绝WAN发起的其他DNAT连接，其余RETURN；匹配conntrack原目的端口。Docker重启后确认jump存在。不清空DOCKER-USER，不改Docker内部链；默认容器无公网publish。外部测试覆盖误发布0.0.0.0、loopback网站、Docker重启和WG/TS并存。[Docker](https://docs.docker.com/engine/network/packet-filtering-firewalls/)、[DOCKER-USER](https://docs.docker.com/engine/network/firewall-iptables/)

WARP默认关闭；经WARP的流量出口成为Cloudflare并可能被trace识别。仅Tunnel保护网站入口不会改变独立代理出站。普通橙云/Tunnel不承担REALITY/WG/HY2通用入口。Cloudflare可读取其终止TLS的HTTP，因此订阅使用directTLS8443或tailnet。公开代理IP仍有L3和带宽攻击面；网站需要独立IP时部署另一节点。[Tunnel防火墙](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/tunnel-with-firewall/)、[WARP出口](https://developers.cloudflare.com/warp-client/known-issues-and-faq/)

## 7. 三协议、cover、证书

| 服务 | 默认监听 | 响应/证书 |
| --- | --- | --- |
| VLESS+REALITY+Vision | TCP443 | 自有cover域名，target127.0.0.1:10443 |
| Hysteria2 | UDP443 | cover域名公开证书；masquerade→127.0.0.1:10480 |
| AnyTLS | TCP9443 | cover域名证书，备选协议，无HTTP fallback |
| 订阅 | TCP8443 directTLS | sub独立证书，仅精确token路径 |
| WireGuard | UDP51820 | 内核接口 |
| tailscaled | UDP41641 | 官方daemon |
| cover Caddy | 127.0.0.1:10443 TLS、10480 HTTP | 同一静态内容，无管理/订阅/业务入口 |
| 网站Caddy | 127.0.0.1:8080 | Tunnel的HTTP origin |

公网每协议只建一个listener：IPv4节点listen=0.0.0.0，公网IPv6启用且预检通过时listen=::双栈。不得同协议/同端口同时增加0.0.0.0和::监听。TProxy因地址族分流使用15080/15081。

REALITY仅允许配置SNI，target是真实TLS1.3/H2服务。cover Caddy仅启H1/H2，关闭automatic_https和HTTP80自动重定向，不绑定UDP10443，不发内部Alt-Svc或回环Location。HY2独占UDP443并呈现相同cover内容，Alt-Svc默认不发布。禁止target回公共443形成环路。用户目的ACL与核心访问固定origin例外分开。

本期只支持自有cover，REALITY target固定127.0.0.1:10443。第三方目标留作后续条件：有独立IP或明确独占端口、通过TLS1.3/H2与SNI/SAN互通验证后再设计；当前配置和renderer不接受第三方target，也不构造SNI/QUIC复用器。

证书固定acme.sh3.1.6。代码`/opt/vps-ops/acme/3.1.6`只读；账户、中间证书、account.conf在`/var/lib/vps-ops/acme`，归vps-acme，目录0700、文件0600。插件会将CF token保存进account.conf，按秘密管理并加密备份。token限定所需zone的DNS Edit；CF_Token/CF_Zone_ID由LoadCredential读取，只传入issuer子进程，不进入公共服务或shell历史。[插件](https://github.com/acmesh-official/acme.sh/blob/3.1.6/dnsapi/dns_cf.sh)

每个certificate ID执行独立命令：

```sh
/opt/vps-ops/acme/3.1.6/acme.sh --home /opt/vps-ops/acme/3.1.6 \
  --config-home /var/lib/vps-ops/acme --cert-home /var/lib/vps-ops/acme/certs \
  --server letsencrypt --issue --dns dns_cf --dnssleep 60 --keylength ec-256 \
  --accountemail admin@example.net -d cover.example.net
```

订阅域名执行同形独立命令。daily timer用相同home/config-home/cert-home调用--cron，禁脚本自升级。root安装hook验证SAN、期限、key/cert匹配，原子复制到`/etc/vps-ops/tls/<certificate_id>/{fullchain.pem,key.pem}`；持节点锁重载Caddy并重启相应sing-box。续期失败保留当前有效证书并报告。

Caddy管理口固定为`unix//run/vps-cover/admin.sock`、`unix//run/vps-sub/admin.sock`、`unix//run/vps-web/admin.sock`。各RuntimeDirectoryMode=0700、UMask=0077；reload精确使用对应`caddy reload --address unix//run/vps-sub/admin.sock --config <new-json>`，无默认localhost:2019。内部证书与监听选项依据[Caddy配置](https://caddyserver.com/docs/caddyfile/options)、[自动HTTPS](https://caddyserver.com/docs/automatic-https)。

已完成的小试：sing-box1.14.4配置check、Caddy TLS1.3/H2 200；环境netlink权限阻止核心启动。REALITY/HY2端到端、H3和真实客户端仍列入VM验收。

## 8. 身份、订阅与客户端输出

### 8.1 身份生命周期

`principal add`创建用户；`device add --node --principal --name --policy`创建设备，不询问OS。Device属于一个逻辑节点和策略。迁机保留逻辑node_id，复制所需身份材料；不同逻辑节点单独授权。默认只发native变体；可选Windows/Apple变体与native拥有相同出口/业务权限，仅TCP外观不同。

订阅token为32个随机字节的base64url无padding，43字符，URL为`https://sub.example.net:8443/s/<token>.yaml`。token存在控制端Vault和Caddy精确路由中，不作为磁盘文件名，不记录URI/token访问日志。rotate-token在同一Vault事务保存新token、旧token的subscription_token事件并推进epoch；旧URL失效，已导入协议凭据继续有效。device事件撤销全部变体、WG/TS源和订阅。token-only应用仅更新订阅并reload Caddy，不重启核心。

### 8.2 静态订阅，无Web应用

生成目录固定`/srv/vps-subscriptions/releases/<generation>/<device_uuid>/<format>/<client_hint>/<profile>.txt`，root:vps-sub目录0750/文件0640；current原子切换。Caddy JSON内每设备一条精确路径route，id为`sub_<device_uuid无连字符>`，内部静态文件只通过该route访问。不存在可浏览的根目录或任意路径反代。

请求合同：

- 仅GET/HEAD；其他method返回405，Allow为GET, HEAD。
- format白名单为mihomo/shadowrocket；profile为auto/native/Windows/Apple。未知或重复参数返回400；显式未授权profile返回404。
- format显式值优先，否则Shadowrocket UA选择shadowrocket，其余mihomo。
- ClientRenderHint仅由UA决定：明确Shadowrocket/iPhone/iPad/Darwin/CFNetwork/Mac为Apple；明确Windows/Win64为Windows；通用Mihomo/Clash不猜，未知neutral。
- profile缺省等同auto。auto只在策略授权相应profile时选Apple或Windows，否则native；未知UA为neutral/native。
- profile只选择已有凭据变体和静态文件，不修改服务端授权。伪造UA不获得其他出口、设备或策略。
- 响应`Cache-Control: no-store`；未知token、已撤销token、路径越界均404；HEAD无body，Content-Type与对应GET一致。

Caddy用精确path、method、query和header_regexp matcher生成有序route；先显式参数校验和授权，再UA选择，最后native。每Device最多2格式×3client_hint×3profile=18份文件，屏幕默认只展示所选出口/profile的三协议节点。不存在固定9/12节点展开。

Mihomo输出UTF-8 YAML，包含3个代理、策略组、DNS与规则；TUN默认关闭，仅按client_rule_group.tun_enabled的显式设置生成，UA不得改变路由模式。Windows/Apple hint只改已证实支持的客户端TLS字段。Shadowrocket输出UTF-8逐行URI、末尾LF后标准padded Base64，仅提供节点连接参数；DNS/TUN/规则由其现有客户端配置管理。三URI固定格式：

```text
vless://UUID@HOST:443?encryption=none&type=tcp&security=reality&sni=SNI&fp=FP&pbk=PUBLICKEY&sid=SHORTID&flow=xtls-rprx-vision#LABEL
hysteria2://AUTH@HOST:443/?sni=SNI&insecure=0#LABEL
anytls://AUTH@HOST:9443/?sni=SNI&insecure=0#LABEL
```

AUTH作为单字段percent-encode，不拆username:password、不单独Base64。IPv6 host加[]；query value/fragment按UTF-8百分号编码，空格%20。VLESS REALITY fp明确提供；AnyTLS官方URI无fp，不擅加。密码、token与所有URI不进入普通输出。[VLESS URI](https://github.com/XTLS/Xray-core/discussions/716)、[HY2 URI](https://v2.hysteria.network/docs/developers/URI-Scheme/)、[AnyTLS URI](https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md)

旧仓库已有Mihomo renderer和静态Caddy分发，可选择性复制；Shadowrocket renderer是新实现，验收必须包含真实导入。第三方规则源在构建/更新时按允许URL拉取并记录digest，订阅服务只发固定快照；不开放任意HTTP代理。个人原有国内直连、广告、OpenAI/Anthropic默认reject是可编辑rule group，不硬锁服务业务。

### 8.3 原生WireGuard与Tailscale

原生WG配置单独导出0600 `.conf`，可附QR；默认不塞入订阅。`device wireguard --generate`明确代生成，`--public-key-file`接受客户端公钥并让私钥留客户端。首次登记之后，相同输入幂等，不同公钥返回exit2，改用新Device并撤销旧Device。每peer精确/32和可选/128，不复用已撤销地址。导出DNS固定为VPS的WG接口地址（IPv4池的.1；双栈另列::1）。客户端AllowedIPs按明确的全隧道/网段选择生成。Mihomo WG兼容输出仅显式启用，私钥按订阅秘密保护，固定native。

Tailscale使用官方kernel-mode daemon、netfilter on、accept-routes=false、accept-dns=false，不将本VPS选为另一个exit node。管理与出口grants分开；外部审批和DNS设置未完成显示pending_external。Device的tailnet node ID/源地址仅首次登记或相同输入幂等；重新入网身份变化须新Device并撤销旧Device，不能覆盖旧binding。迁机创建新node identity，不复制tailscaled.state。

首版一个fleet只支持一个受管Tailscale出口/DNS gateway，其他VPS可仅作tailnet管理节点。Tailnet DNS把该VPS数字Tailnet IP设为唯一自定义global nameserver，开启Use with exit node和Override DNS servers；受管客户端accept-dns=true并选择该exit。grants允许登记客户端到该VPS的TCP53与UDP53。其他tailnet客户端也须登记DNS策略/权限，或显式accept-dns=false；启用全局设置前列清影响范围。VPS宿主resolver保持独立，不指向100.100.100.100或自身Tailnet IP。该设置使用户DNS以客户端Tailnet源到达已有transit入口，避开默认exit PeerAPI DNS路径。[Tailscale DNS](https://tailscale.com/docs/how-to/set-up-dns)、[exit node DNS](https://tailscale.com/docs/features/exit-nodes)

## 9. 三类出口与DNS

### 9.1 direct

三协议由VPS创建目标连接，原生WG/TS保持客户端IP包并NAT。公网IPv6在host和路径支持时启用；未配置的路径拒绝IPv6目标及AAAA，不全局关闭宿主IPv6。普通UDP可保留多目的语义，公共核心OUTPUT、原生FORWARD及远端规则逐包拒绝私网/metadata/宿主目标。目标域名还必须经过下一节的解析后IP检查。

### 9.2 受控WireGuard上游

WG接入和WG出站使用不同接口。WGEgress引用同fleet的peer_node_id和peer_device_id；该远端Device必须kind=relay，只有WireGuard材料，没有订阅或三协议凭据。远端Node的public.endpoint_host和WG端口形成endpoint，远端node_secrets的WG公钥是server public key，远端peer的/32及/128是入口本端地址。secret_ref指向控制端唯一WG私钥，编译器计算其公钥并确认等于远端peer公钥。没有重复手填endpoint/public key/local address。公共sing-box用inet4_bind_address/inet6_bind_address绑定该地址，root预置source PBR，不给公共核心SO_MARK、bind_interface或setns权限。

每WG表常驻`unreachable default metric32760`，工作default metric100。OUTPUT先禁止绑定源经非对应wg-eg接口发送；原生WG/TS源的FORWARD限制同样生效。WG外层endpoint UDP留underlay，不打项目mark，不捕获。缺一族bind时sing-box会用普通源，因此IPv4-only出口必须拒绝IPv6字面目标、AAAA，并使用resolve strategy=ipv4_only。删rule、删route、删接口地址或停远端，业务均关闭，管理仍可达。

原生WG/TS→WG在入口仅对授权源、仅在对应wg-egN出接口SNAT到本端link地址，保留客户端TCP端点与选项。远端wg-clients peer只接受该link /32、/128，按远端direct policy允许FORWARD并NAT到WAN；无需传递所有下游源地址。两端都由同fleet编译部署：先远端peer/forward/NAT生效并确认，再启入口路径。reference/wg-relay.yaml及secrets-wg-relay.example.yaml是完整双端例。三协议→WG最终TCP由入口VPS创建，本轮native。远端停机、peer缺失或NAT缺失均验证失败关闭。

### 9.3 商业出口

protocol固定socks5、http-connect、https-connect。SOCKS5配置没有TLS容器，禁止写tls.enabled；https-connect才配置证书验证/SNI。目标HTTPS与代理传输加密是不同段。要求上游链路加密的policy只能选已验证HTTPS CONNECT或自控WG。提供商支持来源IP认证时优先使用，避免向明文代理发送认证密码；供应商秘密只在服务端。[SOCKS配置](https://sing-box.sagernet.org/configuration/outbound/socks/)、[HTTP配置](https://sing-box.sagernet.org/configuration/outbound/http/)

会话固定到声明出口，静态/sticky参数按产品合同保持；不根据短期评分自动轮换。上游故障、认证失败或DNS失败都block，无VPS direct后备。TCP/UDP不得悄悄走不同出口。商业TCP由provider建立，本地TCPprofile不适用。

IPRoyal ISP官方提供独享IPv4、订阅期稳定、TCP/UDP及每IP每月100GB后限速；轮换住宅主要TCP。实际endpoint仍需测试SOCKS5 UDP_ASSOCIATE、relay地址、QUIC/STUN、IPv6和TLS；未验证商业UDP/IPv6禁用。probe不采购服务。[官方快速指南](https://iproyal.com/quick-start-guides/static-residential-proxies/)、[协议支持](https://help.iproyal.com/en/articles/7222799-which-internet-protocols-does-iproyal-support)

### 9.4 UDP明确支持范围

sing-box稳定版的公开协议UDP session可承载后续不同目的，route决策以session为单位；udp_connect=true会把会话固定到首个目标。首版按下表实现，避免多目的流量误送和商业代理代解析绕过IP ACL。

| 路径 | 内层UDP |
| --- | --- |
| 公开三协议→direct/受控WG | 按协议能力保留；宿主/受控远端执行逐包目标ACL；不全局udp_connect |
| 公开三协议→commercial | 一律reject；HY2外层UDP承载TCP仍工作，订阅明确此策略为TCP-only |
| 原生WG/TS→direct/受控WG | 保持L3和逐包ACL |
| 原生WG/TS→TProxy→commercial | 仅verified SOCKS5 UDP；每目的五元组独立映射，见下一节 |
| HTTP/HTTPS CONNECT | TCP-only |

commercial TProxy inbound使用udp_mapping和udp_filtering的address_and_port_dependent，UDP最终route加udp_connect=true，每个目的单独会话；先解析/ACL再路由。上游relay地址/端口只向该实例放行，并确认返回路径。未完成endpoint实测时不生成该UDP路由。

### 9.5 DNS与私网封锁

每个`egress_id × provider_session_id × resolver配置digest`建立独立DNS transport tag，direct/WG的provider_session_id为空。HTTPS server显式detour到该egress。sing-box1.14.4缓存键已包含transport tag，independent_cache已弃用，禁止生成它；禁止selector换出口却复用同一tag。更换sticky session会更换tag并受控重启清理连接池；同策略设备允许共享此缓存，不启用持久化或optimistic stale cache。[稳定DNS源码](https://github.com/SagerNet/sing-box/tree/v1.14.4/dns)、[DoH](https://sing-box.sagernet.org/configuration/dns/server/https/)

节点上游endpoint的bootstrap与用户DNS分开。endpoint可用固定IP，或经专用bootstrap resolver解析；用户DoH通过对应egress。DoH服务器初始地址用清单bootstrap IP、TLS server_name和证书校验。DNS失败不退回ISP/direct resolver。

路由顺序固定：确认Device/源身份→禁止字面私网/metadata/宿主目标→按该policy resolver执行action=resolve→检查解析后IP→应用域名/IP规则→进入唯一授权egress→最后reject。SOCKS5默认可把域名交上游解析；显式resolve是本产品执行目标IP ACL的必要步骤。IPv4-only policy的resolve.strategy=ipv4_only。已知私网、loopback、链路本地、CGNAT、组播、保留段、宿主公网IP和管理网段一并禁止；核心origin/upstream/control依赖只有固定内部例外。

客户端自行DoH/ECH或只提供IP时按Device默认egress继续，不因缺域名放行direct。只要存在原生WG/TS授权源，就启动已有vps-transit的DNS路径；direct-only也生成15080/15081、mark/table10000及仅TCP/UDP53捕获。source/inbound确认后先hijack-dns，再执行普通私网/自机deny；按精确源选择对应cohort。所有原生源的53在FORWARD中先于ct established拒绝裸转发，停DNS实例、删mark或路由都不能改走外部53。宿主DNS不捕获。加密DNS作为普通受保护连接出站，无HTTPS MITM。

## 10. 原生中转、TProxy与MTU

WG/Tailscale→商业SOCKS使用已有私有transit，在原生DNS捕获之外增加商业业务捕获，形成连接代理。只匹配明确入接口和已授权源；host OUTPUT、管理、endpoint、Tailscale控制、网站和origin不参与。未被transit正常接收的商业来源在FORWARD最终drop。删除最后一个商业egress时，如仍有原生DNS源，transit继续运行DNS路径。[Linux TProxy](https://www.kernel.org/doc/html/latest/networking/tproxy.html)

路由表/mark编号采用第6节。TProxy IPv4监听15080，IPv6监听15081；nft按nfproto指定端口。源地址与Device/policy映射来自编译器，不靠入站端口猜用户。单个私有transit实例服务所有需要它的授权源，供应商endpoint只从其自身OUTPUT发出。

`mtu:auto`取WG endpoint外层route MTU减IPv4约60/IPv6约80开销；地址族不确定用80。没有实测PMTU时初值为`min(1400, route_mtu-overhead, 用户显式上限)`。更大的1420等值需测量后显式采用。多层隧道逐段计算；内层IPv6可用MTU低于1280时报配置不满足，选择显式IPv4-only，不能设置非法IPv6接口MTU。Tailscale维持自己的MTU。

MSS只能降低到路径上限，保留客户端已有更小值；不为JA4T强塞1460。保留ICMP PTB/fragmentation-needed。WG超时同时检查UDP可达、丢包、CPU、上游限速和keepalive，不能全部归因MTU。

## 11. 可选TCP外观与有限实验

默认native，普通使用不创建netns/helper/队列。Windows/Apple本期仅IPv4；授权它们的policy必须ipv6=false，compiler拒绝冲突，native可双栈。启用后每profile一个共享SOCKS helper，使用同一sing-box制品；systemd加入预创建netns，公共进程没有setns能力。helper入口仅宿主对应veth、固定SOCKS用户名和随机密码，用户不能直接连接helper。

仅处理VPS新建最终目标TCP且直接出站的初始IPv4 SYN：完整包、无payload、无fragment、无IP options、没有未知或重复TCP选项。允许重排已存在MSS/WS/SACK/TS、合法NOP/EOL/padding、更新实际长度和校验和。WS、窗口、TS/SACK协商值由真实内核socket决定；不无状态增删。Windows netns预先tcp_timestamps=0、Apple=1；输入与期望不符就原样旁路。ECN/ECE/CWR/NS、TFO/MPTCP、IPv6和复杂布局全部旁路。数据、ACK、SYNACK不修改。

保留旧NFQUEUE readiness、队列计数和完整包处理；删除其Windows剥离已存在TS的行为，并扩展安全旁路。capture仅匹配两个namespace，不排队整个WAN或原生WG/TS流量。正常转发TTL递减保留，不全连接刷新TTL。MSS只执行路径收紧；不固定“OS对应MSS”。

每netns运行一个vps-syn-win/vps-syn-apple consumer，同一mirage-syn二进制、queue4949、Type=notify，仅NET_ADMIN。固定vps-capture-win/vps-capture-apple oneshot加入对应netns加载SYN capture；正常启动顺序为netns→consumer READY→capture→SOCKS helper。capture使用queue bypass，consumer配置fail-open以处理队列满。运行期consumer崩溃只标degraded并旁路外观；helper不以BindsTo绑定consumer。helper故障则该profile阻断，不换出口。单一NFQUEUE引擎，eBPF不进入生产。原生WG/TS保留客户端TCP，commercial profile不适用。

有限实验只包含：REALITY/HY2自有cover一致性、最小SYN子集、WG MTU/PMTU、真实商业endpoint能力，以及三OS断网回滚。每项以已有稳定组件为基础。收益不足时缩小可选功能，不阻塞成熟基础路径。ACK延迟/RTT伪装、完整TCP栈仿真、行为流量调度器、ML对抗在出现明确实际问题且有低成本上游实现后再评估。

## 12. 部署、撤销与回滚事务

### 12.1 固定接口与锁顺序

控制端identity与compile使用workspace.lock；读取Vault、修改、加密原子保存或形成冻结快照后释放。远端调用前不持控制端锁。远端所有activate、confirm、rollback、revoke、证书安装共用`/run/lock/vps-ops.lock`。不得持远端锁再申请控制端锁。

prepare下载、上传和本地check在远端锁外完成；activation短时串行。节点最多一个pending deployment；第二次apply返回busy。pending期间仍允许revoke，confirm/rollback每次重新读取ledger。证书续期下载签发在锁外，安装和服务动作在锁内。

Python模块的公共接口固定如下。类型由models.py定义，路径使用pathlib.Path，ID使用uuid.UUID，日期为UTC aware datetime。只有OperationResult和显式公开投影可直接model_dump(mode='json')；SecretsCatalog、Device、CompiledNode和RenderedFile不得直接用于CLI JSON或日志。device show/list、plan使用允许字段的公开投影，剔除VLESS UUID、密码、token和文件内容。Vault使用第4.1节独立私有serializer。

```python
load_workspace(path: Path, vault_password_file: Path | None) -> WorkspaceSnapshot
validate_workspace(snapshot: WorkspaceSnapshot) -> tuple[ValidationIssue, ...]
compile_node(snapshot: WorkspaceSnapshot, node_id: str, facts: NodeFacts,
             capabilities: tuple[CapabilityResult, ...]) -> CompiledNode
render_bundle(node: CompiledNode) -> ReleaseBundle
add_device(snapshot: WorkspaceSnapshot, request: AddDeviceRequest) -> IdentityMutation
revoke_device(snapshot: WorkspaceSnapshot, device_id: UUID) -> IdentityMutation
render_subscription_set(node: CompiledNode) -> tuple[SubscriptionArtifact, ...]
apply_node(workspace: Path, node_id: str, bootstrap: bool = False) -> OperationResult
probe_egress(node: NodeSpec, egress_id: str, tests: tuple[str, ...]) -> CapabilityResult
sanitize_release(bundle: ReleaseBundle, ledger: RevocationLedger) -> ReleaseBundle
```

`WorkspaceSnapshot`含Fleet、解密SecretsCatalog、CapabilityResult集合和输入摘要。`IdentityMutation`含新SecretsCatalog、待发送RevocationEvent元组和受影响node IDs。`RenderedFile`含relative_path、kind、content(bytes)、owner、group、mode、secret、validator枚举；它不接受任意validator shell命令。`ReleaseBundle`含manifest和RenderedFile元组。compile/render纯函数不读/etc、不联网、不创建随机密钥、不修改catalog。

`OperationResult`固定字段：status、node_id、transaction_id可空、generation可空、security_epoch、checks、affected_services、message。status为applied/persisted_pending/rolled_back/failed_closed/busy/pending_external。返回码：0完成；2配置/参数错误；3应用失败且已回退或关闭数据面；4意图已保存但未生效或外部批准未完成；5忙；1其他运行错误。不得将离线撤销输出为已生效。

### 12.2 ReleaseDeviceIndex与可操作发布清单

每个发布有root只读`manifest.json`、`device-index.json`和生成配置。manifest记录generation、node_id、security_epoch、前一generation、文件SHA256/权限/消费者、所选binary版本、网络对象和health check枚举。每项文件kind只允许singbox/caddy/wireguard-model/nft/route-plan/systemd/sysctl/static。拒绝绝对路径、..、symlink、非普通文件、未知kind和越过本项目管理目录的target。

`ReleaseDeviceIndex`是device ID到下列结构的映射；完整JSON例见reference/runtime-manifest.json：

```json
{
  "device_id": "86fcab64-1a32-4c6e-a7d1-f12620333d80",
  "auth_names": ["p_f640be545f3b4a99997f0551375b07ce__v_f0e5417ed0be4da795beecaf4a658fe4"],
  "singbox_users": [
    {"file": "singbox/public.json", "inbound_tag": "in_reality", "auth_name": "p_f640be545f3b4a99997f0551375b07ce__v_f0e5417ed0be4da795beecaf4a658fe4"},
    {"file": "singbox/public.json", "inbound_tag": "in_hy2", "auth_name": "p_f640be545f3b4a99997f0551375b07ce__v_f0e5417ed0be4da795beecaf4a658fe4"},
    {"file": "singbox/public.json", "inbound_tag": "in_anytls", "auth_name": "p_f640be545f3b4a99997f0551375b07ce__v_f0e5417ed0be4da795beecaf4a658fe4"}
  ],
  "caddy_routes": [{"file": "caddy/sub.json", "id": "sub_86fcab641a324c6ea7d1f12620333d80", "token_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}],
  "subscription_root": "subscriptions/86fcab64-1a32-4c6e-a7d1-f12620333d80",
  "wireguard_peers": [{"file": "wireguard/clients-model.json", "public_key": "REPLACE_WITH_PEER_PUBLIC_KEY"}],
  "source_cidrs": ["10.88.0.2/32"],
  "instances": ["vps-public.service"]
}
```

示例digest只是格式值，真实值从token计算。所有公共users与所有订阅route必须被index完整覆盖；缺失、多重归属、tag/name不匹配时拒绝发布。

`sanitize_release`只处理项目生成的固定结构：

1. 先按event.kind分流。device事件按device/auth_name/peer/source索引删除整设备；subscription_token事件仅按token_sha256定位旧Caddy route，不能按device_id删除设备。token事件的auth_names/wg_public_keys/source_cidrs必须为空。读取位置必须与index完全匹配。
2. 从指定sing-box inbound.users删除对应name；route.rules和dns.rules中的auth_user列表移除这些name。普通身份规则变空则删除；最前的“未知身份reject”规则重建为剩余全部认证名的反向匹配，零剩余时变无条件reject并停该公共listener实例。
3. device事件删除index指定@id的设备route及设备文件。subscription_token事件只删除digest匹配的旧route；当前新token route和同Device文件保留，原协议/WG不变。新发布的route ID仍按Device稳定，判定必须同时比较token digest，不能仅凭相同route ID误删新token。
4. wireguard-model.json是结构化生成对象，含Interface字段和Peer对象列表；按public_key删peer，再用固定renderer输出INI。禁止文本搜索替换WireGuard配置。
5. 从路由source映射移除撤销源；vps_security deny保留。计算新generation和当前epoch，运行组件check后生成新的恢复发布，不原地修改旧release。

未知发布结构、校验失败或index不完整时，停止受影响数据面并恢复管理通路，返回failed_closed。helper不靠猜测任意JSON层级来删凭据，不执行输入清单中的脚本。

### 12.3 apply序列

1. 获取真实facts和security epoch，必要时security sync；读取冻结工作区，编译和渲染；上传root-only staging。调用sing-box check、caddy validate、nft -c和sshd有效配置检查。主机资源先由Ansible准备，公开数据面此时不新启动。
2. 远端加锁。要求staged security_epoch等于当前ledger epoch；较旧返回stale_security，不修改运行态，控制端同步重编译。若另有pending则busy。
3. 保存本项目当前规则、路由、SSH drop-in、服务配置和旧release位置。首次部署保存云镜像管理路径。写pending.json：transaction_id、before/after generation、started_at、deadline、security_epoch、状态armed。
4. **先**启动300秒本机回滚timer，再原子提交nft和路由/文件切换；按origin→private helper→public/transit→subscription/web顺序启动，写状态activated。timer必须脱离SSH会话；同时安装开机recovery读取pending，过期立即回退。
5. 控制端保持原连接，并用新的SSH session验证vps-admin、公钥和sudo，再检查启用协议、DNS、出口、管理与网站。全部通过才confirm；确认时重新读取ledger并核对当前发布已经过滤所有最新撤销。
6. confirm取消timer，写收据并标记current可用。失败/控制端消失/deadline触发本机rollback。普通repeat apply在输入、facts和epoch无变化时不重启服务、不换身份。

Ansible普通rescue处理可达错误；本机timer处理断联。rollback只恢复本项目可恢复配置，先sanitize旧release再激活，永不恢复旧ledger。apt安全更新本身不由此事务降级；核心二进制采用版本目录和current链接，保留上一受控版本以支持回退。

### 12.4 revoke序列和并发

控制端在workspace锁内先写不可回滚事件并fsync，再释放锁发送节点。device事件在节点加锁并持久化ledger后先提交WG/TS源deny，再停止包含旧凭据的public/transit，sanitize当前发布，移除WGpeer/conntrack/订阅route，check后restart核心；其他设备经历短中断。subscription_token事件只替换订阅内容/route并reload相应Caddy，协议核心和peer保持运行。不能用普通reload代替device事件的现有会话终止。

filter/render/check失败时旧代理实例保持停止，原生deny保持，返回failed_closed。离线时控制端返回persisted_pending/exit4；`security sync`或下次apply重试完成。pending deployment期间revoke更新活动发布和ledger，原deadline继续；随后rollback也过滤同一新ledger。target的安全epoch必须单调，旧stage不得复活撤销项。

Tailscale Device撤销立即阻断本VPS访问；tailnet全局节点注销由tailnet管理员处理，报告范围明确。node retire可在旧机器执行tailscale logout，但不会冒充拥有tailnet后台管理API权限。

## 13. 日常运维、日志、备份与迁移

生产sing-box固定`log.disabled=true`，不采集完整目的地址/域名时间线；Caddy订阅访问日志关闭，错误日志不输出包含token的配置。保留systemd状态、nft命名计数器、接口/WGpeer字节和握手、证书期限、路径探针和资源。三协议逐设备持久累计不进入本轮；旧Mihomo collector和数据库不部署。

`diagnose NODE --duration 10m --output DIR`显式开启临时核心日志或抓包，最高60分钟；目录0700、文件0600，systemd截止任务恢复log.disabled并删除节点侧临时材料。输出有目的元数据提示，默认不上传外部服务。普通status不触发抓包。

系统安全更新自动；内核/安全包按发行版来源，第三方核心按锁文件受控升级。默认不自动重启，`node maintenance NODE --reboot`显式执行；automatic_reboot=true时使用配置维护窗口，先检查无pending事务并保留管理恢复。重启后验证当前release、ledger、WG/TS、网站和路径，不循环重启。

`backup create NODE`使用restic加密保存控制端fleet/Vault/known_hosts/撤销事件与节点ACME账户、必要证书/密钥、网站声明数据。仓库代码不作为业务备份核心，派生产物可重建。节点backup通过LoadCredential取得密码和存储认证，保留7日/4周/6月；数据库需要已配置的一致性dump，禁止直接备份活动DB文件并宣称一致。未启用backup配置时命令返回具体缺失项，不猜存储目的地。

`backup restore NODE --snapshot ID --target-dir DIR`只还原到新目录，校验清单并合并撤销并集；不覆盖正在运行节点。迁机使用同逻辑node_id的新target和现有身份/服务器协议密钥；新SSH host key、新Tailscale node identity单独登记，不克隆网卡/IP/machine-id/tailscaled.state。

迁移命令分三个明确动作：

1. `node move prepare NODE --target NEW_NODE_YAML`：上游allowlist先加新公网IP，部署新机、导入必要数据、验证协议/固定出口/双栈/管理。旧endpoint保留。Tailscale先批准新node和53 grants，准备将global nameserver改为新Tailnet IP；供应商或tailnet批准未完返回pending_external，不切业务DNS。
2. `node move cutover NODE`：验证prepare收据和健康，生成精确FQDN记录值，操作者在DNS后台完成后用--verify确认；本期不复用ACME token自动改业务DNS。受管TS gateway迁移还需更新Tailnet global nameserver并确认客户端DNS源已到新VPS，再进入retire。原生WG可能只在启动解析域名，要求客户端重连；旧TCP/QUIC连接重建。
3. `node move retire NODE`：确认新路径后排空旧节点，旧机器tailscale logout、停服务，撤旧上游allowlist/旧SSH授权。保留明确回退endpoint，retire前可把DNS切回旧地址；新撤销集合同时送两台机器。

迁移不建设旧格式导入。真实旧系统需要的身份/数据由用户选择保存为新工作区材料，不自动转换旧identity.json。

观测仅保存source、timestamp、scope、parameters、raw_result。scope为ip/subnet/asn/fingerprint/connection/unknown；unknown只展示。Cloudflare JA4Signals是同指纹近一小时全网统计；IPQS参数和CleanIP组合规则影响读数。可达率、出口IP、DNS泄漏、异常直连、p95、丢包/重传和资源用于运维，信誉标签只辅助人工选择上游，不自动“净化IP”。[JA4Signals](https://developers.cloudflare.com/bots/additional-configurations/ja3-ja4-fingerprint/signals-intelligence/)、[IPQS参数](https://www.ipqualityscore.com/documentation/proxy-detection-api/advanced-options)、[CleanIP FAQ](https://cleanip.io/en-US/faq)

## 14. CLI、文件落位与旧实现处理

### 14.1 命令界面

全局参数固定`--workspace PATH`、`--vault-password-file PATH`、`--json`。命令返回OperationResult或对应只读模型；所有身份参数接受UUID或唯一显示名，歧义返回exit2。

```text
vps-ops init --workspace PATH
vps-ops validate
vps-ops principal add --name NAME
vps-ops principal revoke ID
vps-ops device add --node NODE --principal ID --name NAME --policy POLICY [--kind client|relay] [--wg-secret-ref NAME]
vps-ops device show ID
vps-ops device list --node NODE
vps-ops device rotate-token ID
vps-ops device revoke ID
vps-ops device wireguard ID (--generate | --public-key-file FILE)
vps-ops device tailscale ID --tailnet-node-id ID --ipv4 IP [--ipv6 IP]
vps-ops subscription export ID --format mihomo|shadowrocket --profile auto|native|Windows|Apple --output FILE [--content]
vps-ops wireguard export ID --output FILE [--qr FILE]
vps-ops node inspect NODE
vps-ops node plan NODE --output FILE
vps-ops node apply NODE [--bootstrap]
vps-ops node update NODE --component sing-box|caddy|tailscale|cloudflared|all
vps-ops node rollback NODE
vps-ops node maintenance NODE --reboot
vps-ops security sync NODE
vps-ops probe egress NODE EGRESS --tests tcp,udp,ipv6,tls
vps-ops status NODE
vps-ops diagnose NODE --duration 10m --output DIR
vps-ops backup create NODE
vps-ops backup restore NODE --snapshot ID --target-dir DIR
vps-ops node move prepare NODE --target FILE
vps-ops node move cutover NODE [--verify]
vps-ops node move retire NODE
```

`init`创建未含真实秘密的工作区并初始化Vault，不偷偷部署。`node plan`输出端口、用户/capabilities、路由、服务和重启影响，无秘密。`subscription export`写URL与所选参数到0600文件，普通stdout只显示文件路径；直接离线导出配置用`--content`显式标记。`wireguard export`只对已生成私钥的peer输出完整conf，只有客户端公钥时输出服务端登记结果并要求客户端保留自己的私钥。

`device add/rotate/revoke`先保存意图再应用，离线exit4。kind默认client；relay必须提供wg-secret-ref，原子生成该上游WG私钥及远端peer公钥，只登记WG，不生成订阅/三协议身份。已存在secret_ref只在公钥匹配时使用。wireguard/tailscale登记只允许首次或相同值幂等，改变binding须新Device并撤销旧项。只读命令不重建身份，不提供旧member create/rtt/按OS成员入口。

### 14.2 新源码树

```text
pyproject.toml / uv.lock / artifacts.lock.yaml
src/vps_ops/
  cli.py              # argparse与命令分派
  models.py           # 本规格类型、约束和JSON Schema导出
  workspace.py        # YAML/Vault/锁/冻结快照
  identity.py         # 唯一身份、token、peer和撤销写入口
  compile.py          # 引用、路径、授权、资源分配
  files.py            # 受管目标的原子写入、fsync和权限
  transport.py        # OpenSSH参数向量、known_hosts、会话
  artifacts.py        # 锁清单、下载与校验
  operations.py       # Ansible、节点事务、更新和迁机
  probes.py           # 端点/路径/服务能力与状态
  output.py           # 中文人类输出和JSON，无秘密
  render/
    singbox.py        # public/transit/helper/DNS
    network.py        # nft、route-plan、WG模型与INI
    web.py            # Caddy三实例、静态分发
    mihomo.py         # 完整YAML
    uri.py            # 三URI与Base64
    subscription_policy.py
    systemd.py
  node/
    transaction.py   # Python3.12 stdlib限定事务入口
    kernel.py        # 固定nft/iproute/WG/netns动作
    certificates.py  # 校验证书、受锁保护的安装hook
ansible/
  ansible.cfg / inventory.template.yaml / site.yaml
  roles/{base,access,packages,network,certificates,services,maintenance,backup}/
system/
  tcpfp/mirage-syn/   # 保留并收紧Go实现和许可证
  cover/index.html
examples/{host-only,direct-egress,wg-relay,commercial-relay}.yaml
examples/secrets.example.yaml
rules/{sources.lock.yaml,personal.yaml}
tests/{test_models,test_identity,test_compile,test_render,test_subscription_dispatch,test_transactions,test_mtu,test_operations}.py
tests/integration/{test_protocols,test_routes,test_revoke,test_host,test_clients}.py
tests/fixtures/{fleet,secrets,revocations,ua,uri,packets}/
docs/{ARCHITECTURE,DEPLOYMENT,OPERATIONS,DEVELOPMENT}.md
```

模型/编译器使用Pydantic；目标node目录只用标准库并单独打包为`/usr/local/libexec/vps-ops/node.pyz`，运行`python3 node.pyz <subcommand> <validated-json-path>`，不成为常驻agent。Ansible只复制受管文件、声明package/user/service和调用固定helper，秘密内容不进入命令行参数。

### 14.3 现有路径的明确处理

| 现有路径 | 新去向 |
| --- | --- |
| pyproject、uv.lock、Makefile、README、INDEX、AGENTS与开发工具配置 | 保留项目与CLI名，更新依赖/目录/命令；遵守原仓库指引 |
| files.py的原子写、transport.py的OpenSSH参数、certificate_check.py的证书检查 | 选择性复制到files/transport/node certificates；增加受管目标与目录fsync |
| clash_profile.py、deploy/render.py的协议节点构造 | 提取到render/mihomo.py；去除创建时OS、固定9/12节点、服务端写文件副作用 |
| subscription_policy.py纯configure | 移到render/subscription_policy.py；删除其独立写文件/发布CLI |
| identity.py、devices.py、new_member.py | identity.py按新Vault重写；删除devices.py和new_member.py写入口与pending旁路 |
| capabilities.py、exit_profiles.py | models.py/compile.py替换；删除旧mode/feature/rtt结构 |
| deploy/整个目录 | ansible角色、render及operations替换；删除目标localhost Ansible、旧bootstrap和server writer |
| wireguard.py、forwarding.py、tailscale.py | 密钥原语/状态解析可提取；由新network renderer/node kernel/probes承接；删除UFW和原生L3指纹推断 |
| system/mihomo、system/caddy旧样例、system/subscriptions服务 | 新renderer和受管单元替换，删除旧发布/collector服务 |
| observed_usage.py、usage_daemon.py、Mihomo API采集与专属SQLite | 本轮不迁入；保留所需WG/接口计数解析，不保留旧DB |
| tcpfp/network.sh、network.py、engines.py、旧nft模板、旧systemd | 新角色和network renderer替换，不继续依赖ufw-user-forward |
| system/tcpfp/mirage-syn | 保留路径、许可证与有效测试，修正TS/ECN等行为 |
| system/tcpfp/ebpf | 不进入产品；仅在已有实验确有用途时移experiments参考，生产依赖全部删除 |
| experiments/tcp-rtt | 可保留短期分析器，不进入安装或ACK改写路径 |
| 旧CLI shell/arguments/prompts/output专属能力 | CLI/output重写当前命令，移除淘汰命令和专属测试，不保留别名 |
| 其他旧业务模块与文档 | 按上述职责归属吸收需要的纯函数；未有新产品调用方的旧专属文件删除 |

固定源码核对详情见同包repository-audit.md。复制源保留实际许可证；不为保持旧测试而恢复已淘汰接口。

## 15. 交付与验收定义

最小日用交付是Host+三协议+静态订阅+nativeWG/TS，随后接入商业TCP、受控WG及私有TProxy。TCP外观作为独立可选项，失败不阻塞前述基础能力。

| 验收层 | 必须完成的行为 |
| --- | --- |
| 纯模型/编译 | 完整示例可解析；重复编译字节稳定；无随机身份副作用；错误能力/引用/端口/出口泄漏在apply前拒绝 |
| 真实Caddy | 精确token、GET/HEAD、UA与显式profile、两格式、404/405/no-store、未知UA、撤销后失效、内部路径不可访问 |
| 真实sing-box配置 | 固定1.14.4所有生成配置check；SOCKS TLS负例拒绝；未知身份最终reject |
| VM协议 | REALITY/HY2/AnyTLS真实客户端请求、错误认证、cover H2/H3一致、私网/metadata/自机封锁 |
| 路由失败 | 删WG rule/route/interface、停transit、丢mark、坏上游/DNS/UDPrelay；保护流量无WAN旁路，管理继续可达 |
| 撤销/并发 | 旧长连接终止；旧token404；WGpeer移除；pending apply期间revoke后rollback仍失效；离线状态准确 |
| 主机共存 | 三OS、两架构；SSH新管理员验证后硬化；错误策略300秒回滚；Docker重启、Tailscale、网站和端口扫描 |
| 客户端 | Windows Mihomo完整YAML；iPhone Shadowrocket三URI导入；原生WG独立conf；TUN只按显式设置 |
| 迁移 | 新机完整重建、上游新IP白名单、FQDN切换、WG重连、新Tailscale identity、旧endpoint可回退、撤销不复活 |

本次已有5个稳定核心配置正例通过check，SOCKS TLS负例按预期失败；结果位于evidence/checks。它们是字段集成验证，VM转发、断联恢复、真实客户端和供应商endpoint测试由实施任务完成。单元测试不伪装真实网络成功，当前环境缺少kernel权限时记录明确skip原因。

最终完成标准：新机器可按文档部署、启用路径可用且故障关闭、身份和订阅可撤销、同机服务隔离、更新可退回、异机可重建；所有实际未通过项在操作结果中显示，不由CLI宣称ready。
