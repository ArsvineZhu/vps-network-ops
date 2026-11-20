# vps-network-ops 代码审计与可复用模块合同

## 1. 审计基线与结论

本报告面向将最终 Spec 落实为代码的 Coding Agent。目标是在现有仓库的新工作分支中重建平台，保留项目名 `vps-network-ops`、Python 包 `vps_ops` 和命令 `vps-ops`。旧实现提供经过实际编码的参考模块；新配置模型、状态主权和网络策略直接替换旧入口，不增加旧格式升级器。

本次重新通过 GitHub 远端查询默认分支与提交，再建立只读本地快照；没有沿用上一次报告中的提交值作为事实来源。

| 项目 | 实际值 |
|---|---|
| 仓库 | `ArsvineZhu/vps-network-ops` |
| 默认分支 | `main` |
| 固定提交 | `3b1212f6bf7dfb85d6efce9999f16290f5d0aabf` |
| Git tree | `16422994d2174ce303d481d520a9a5734663a25e` |
| 提交说明 | `Set WireGuard MTU default to 1400` |
| 提交时间 | `2026-11-17T04:20:41Z` |
| 本地只读快照 | `/workspace/scratch/09f21e10b7dd/temp/repository-audit` |
| 审计日期 | 2026-11-19 |

[固定提交](https://github.com/ArsvineZhu/vps-network-ops/commit/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf)。文中的源码链接均固定在此提交。本轮审计阅读源码、模板和测试，未部署 VPS，未执行该仓库的网络实验或测试套件；快照工作区保持干净。

**直接保留的价值集中在小型模块：原子文件写入、OpenSSH 参数构造、证书基础检查、Mihomo 客户端参数构造、订阅规则纯函数、X25519 密钥生成、NFQUEUE 的解析和校验和处理、少量隐私友好的流量计数逻辑。** 身份模型、服务端渲染、部署事务、网络资源编译和客户端格式分发应按新合同重写。现有三层指纹修改、离线 pending 成员路径和生产 eBPF 双引擎退出新平台。

## 2. 仓库实际结构与执行入口

| 目录或文件 | 实际职责与入口 | 处理决定 |
|---|---|---|
| `pyproject.toml` | 包名 `vps-network-ops`；Python `>=3.12`；入口 `vps-ops = vps_ops.cli:main`；依赖 PyYAML、cryptography | 保留项目标识，按最终模型增加必要依赖 |
| `src/vps_ops/cli.py` | `main → execute → _execute`；本地部署命令和服务器运维命令同一分发器 | 保留 CLI 名称，重写命令边界 |
| `src/vps_ops/arguments.py` | argparse 参数定义；`device add` 接受 platform；另有 `member create` | 删除 OS 必填和 pending 成员入口 |
| `src/vps_ops/deploy/client.py` | `load → bundle → _apply`；本地打 wheel，tar 流通过 SSH 送到 VPS | 复用传输原则，重写事务与产物模型 |
| `src/vps_ops/deploy/bootstrap.sh` | 在目标主机安装依赖、运行本地 Ansible `base.yaml/apply.yaml`，最后进入运维 shell | 拆出受控 bootstrap 与 activation |
| `src/vps_ops/deploy/server.py` | `prepare/start/finish/reconcile`；目标主机直接安装、写配置、启动服务 | 从新架构中移除该总控职责 |
| `src/vps_ops/identity.py` | `/etc/vps-ops/identity.json` 为身份权威；`create/add/revoke/ensure_profiles` | 控制端 identity catalog 与 Vault 替代 |
| `src/vps_ops/devices.py` | 服务器上的设备增删、render、核心 reload、WG sync、会话关闭 | 变为控制端身份操作及节点应用合同 |
| `src/vps_ops/deploy/render.py` | 身份补全、模板改写、直接写 `/etc`、静态订阅发布混在 `render` 中 | 拆成无副作用的独立 renderer |
| `src/vps_ops/clash_profile.py` | `generate` 构造 Mihomo VLESS 客户端配置 | 提取参数构造和验证，拆开两类 profile |
| `src/vps_ops/subscription_policy.py` | `configure` 是纯函数；另含批量写入 CLI | 保留纯函数，删除独立发布旁路 |
| `src/vps_ops/wireguard.py` | X25519、固定地址池、服务端 WG 配置、Mihomo WG 节点 | 保留密钥原语，重写 peer 和 renderer |
| `src/vps_ops/forwarding.py` | WG 防火墙、NAT、三层指纹队列、隧道用量快照 | 保留局部原则，按 owned resources 重写 |
| `system/tcpfp/` | netns、SOCKS helper、NFQUEUE、eBPF、网络模板 | 提取受限 NFQUEUE，替换部署层 |
| `experiments/tcp-rtt/` | ACK 时序实验与 pcap 汇总 | 保留小型分析器；不进入生产路径 |

固定来源：[项目配置](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/pyproject.toml)、[CLI](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/cli.py)、[参数](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/arguments.py)、[部署客户端](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/deploy/client.py)、[bootstrap](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/deploy/bootstrap.sh)。

当前已有 Ansible。新工作是重建配置主权、事务和跨发行版合同，不能把 Ansible 本身列成从无到有的能力。

## 3. 身份与配置：真实格式和替换边界

### 3.1 现有身份格式

`identity.create()` 生成下列结构；此处只列字段，不含实际秘密：

```text
identity.json
  reality: {private, public, short}
  backends: {windows: password, ios: password}
  wireguard: {server: {private, public}, next_peer: integer}
  devices:
    <device_uuid>:
      id, name, platform, active, token
      profiles:
        default | windows | ios:
          user: <device_uuid>.<profile_key>
          uuid, hy, tls
          wireguard: {private, public, address}
```

`platform` 允许 `Default/Windows/Apple`，创建时必填。每台设备固定分配三套身份，包含三套 WG 客户端私钥。`identity.add()` 在确认活动名称唯一后才分配地址；`allocate_addresses()` 单调增加序号，撤销后不复用地址。`identity.revoke()` 删除 token 和 profiles、保留 ID/名称/platform/active=false；`user_labels()` 保留历史计数标签。

`identity.ensure_profiles()` 会在配置渲染过程中补发凭据并写入身份文件；新 renderer 必须移除这一副作用。密钥只能由显式身份操作创建，普通 render 必须可重复且不产生随机数。

来源：[identity.py：`ClientDevice/create/add/principal/revoke/ensure_profiles`](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/identity.py)、[wireguard.py：`allocate_addresses`](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/wireguard.py)。

### 3.2 现有身份操作顺序

`devices.add/revoke/sync` 获取 `/var/lib/vps-ops/deploy.lock` 的非阻塞 flock。新增或撤销先保存身份 intent，再执行 `reconcile`：

1. `render` 将新文件直接写入生效路径。
2. 执行 Mihomo 配置检查；Caddy 内容变化时检查 Caddy。
3. 通过 Unix socket `PUT /configs?force=true` 热更新 Mihomo。
4. 撤销时枚举 `/connections`，按 `metadata.inboundUser` 关闭对应会话。
5. 执行 `wg-quick strip`、`wg syncconf`、路由和 peer firewall 更新。
6. Caddy 有变化则发送 USR1。

持久化先于运行态更新的思路可保留。新版本需改为控制端权威状态、暂存产物先校验、节点事务激活。节点只保留生成态和不可由旧部署回滚覆盖的撤销账本。旧 `reconcile` 不可直接成为新 activation：它在校验前已改写生效文件，也依赖 Mihomo 特有接口。

来源：[devices.py：`node_lock/controller/reconcile/add/revoke/sync`](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/devices.py)。

### 3.3 应删除的第二条创建入口

`new_member.create()` 只离线生成 `profile.yaml`、`provider.yaml`、`server-user.pending.json`，没有向实际设备 registry 注册。CLI 同时存在 `member create` 和 `device add` 两条不同语义的入口。

新平台仅保留一套身份创建/轮换/撤销操作。导出客户端材料读取已存在的授权身份，禁止导出时暗中新建未生效用户。

来源：[new_member.py：`create`](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/new_member.py)。

### 3.4 新身份合同

建议在新模型中明确以下记录，字段命名由主 Spec 统一采用，不保留旧 `platform` 字段：

| 记录 | 必需数据 | 不变量 |
|---|---|---|
| Device | `id, name, principal_id, policy_id, state` | 创建无需 OS；ID 不随改名变化 |
| Principal | `id, device_id, state` | 与设备授权关联；不承担客户端检测职责 |
| CredentialBinding | `id, principal_id, egress_tcp_profile, auth_name, credential_refs` | 只为已授权 profile 创建；`auth_name` 在节点内唯一且非空 |
| SubscriptionToken | `id, device_id, token_sha256, secret_ref, state` | 256-bit 随机 bearer；原文只在秘密仓与生成的服务配置中 |
| WireGuardPeer | `id, device_id, public_key, address_v4, address_v6?, private_key_ref?` | 原生 WG 单独身份；profile 固定 native；默认一台设备一个 peer |

`credential_refs` 分开指向 VLESS UUID、HY2 password、AnyTLS password。不要通过 profile 显示名派生密码。三协议的同一 binding 使用同一 `auth_name`，服务端编译器将其绑定到同一 Policy 和具体 TCP profile。native WG 接受客户端公钥；需要服务器代生成时才保存客户端私钥，并通过单独导出交付。

Identity mutation 的输入是明确命令和当前 catalog；输出为新的 catalog、秘密变更集合、撤销 intent。renderer 只能读取冻结 snapshot。`device revoke` 删除订阅及协议可用凭据，注销 WG peer，并保留无秘密历史标签；具体激活与持久撤销次序由运维合同实现。

## 4. 订阅：已有静态分发可以延续，profile 语义须拆开

### 4.1 现有行为

旧 `render.profile_nodes()` 为设备构造三个 profile，每个 profile 包含 VLESS/HY2/AnyTLS；开启 `rtt` 再加 WG，因此每份订阅包含 9 或 12 节点。

`identity.subscription_files()` 返回三个文件：`<token>.yaml`、`<token>.Windows.yaml`、`<token>.Apple.yaml`。Caddy 对外只开放 `/s/<43-character-token>.yaml`，根据 UA 选择内部文件。Apple 匹配优先于 Windows；Unknown UA 走无后缀文件，该文件的默认项依赖创建时的 `device.platform`。三份文件中的凭据集合相同，变化的是默认选择和部分客户端参数。

旧 Caddy 已具有 GET/HEAD 限制、`Cache-Control: no-store`、`Referrer-Policy: no-referrer`、`Vary: User-Agent`，其余路径 404。`tests/test_subscription_dispatch.py` 中已有真实 Caddy 子进程测试和 UA fixture，可重用测试方式。

来源：[render.py：`profile_nodes/render`](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/deploy/render.py)、[Caddyfile.example](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/system/caddy/Caddyfile.example)、[订阅 fixture 与 Caddy 测试](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/tests/test_subscription_dispatch.py)。

### 4.2 新的两个独立维度

| 字段 | 值 | 能影响的内容 |
|---|---|---|
| `ClientRenderHint` | `neutral/Windows/Apple` | renderer 确实支持的客户端参数，包括适用协议的 `client_tls_profile` 和 TUN 设置建议 |
| `egress_tcp_profile` | `native/Windows/Apple` | 服务端已授权 credential binding、选定出口 helper、客户端默认选中的三协议节点 |

`client_tls_profile` 只作用于客户端到 VPS 的外层 TLS。Mihomo 官方配置允许 VLESS 与 AnyTLS 使用 `client-fingerprint`，HY2 使用其 QUIC/TLS 实现；内部网站 HTTPS 继续由真实应用处理。`egress_tcp_profile` 仅用于 VPS 自建目标 TCP 且直接出站的可选 profile；原生 WG、Tailscale和商业代理最终 TCP 不使用这一 helper 合同。

订阅解析顺序固定为：

1. token 精确匹配一个活动设备，未知或撤销 token 返回 404。
2. 外部参数只定义 `format=mihomo|shadowrocket` 和 `profile=auto|native|Windows|Apple`。format 明确给出时优先；缺省时 Shadowrocket UA 选择 shadowrocket，其余选择 mihomo。ClientRenderHint 从 UA 得出，未知为 neutral，不另设 client_hint 查询参数。
3. 明确选择 native/Windows/Apple 必须属于设备策略授权集且当前节点已启用；未授权或非法值返回 404。非法 format 同样返回404，不猜测其他格式。
4. 缺省或`profile=auto`时，Apple/Windows UA 可选择同名且已授权 profile，否则使用 native；Unknown UA 固定 native。Apple提示识别Shadowrocket/iPhone/iPad/Darwin/CFNetwork/Macintosh/Mac OS X并优先处理；Windows只识别Windows/Win64等明确平台标识，通用Mihomo/Clash UA不猜Windows。
5. 输出所选 binding 的三个协议节点；不恢复 9/12 节点矩阵。

UA 只影响渲染，不创建身份、不扩大授权、不改变 Policy，也不用来认证。`Windows` 在配置、节点显示名、帮助文案中保持大写。可以保留 native 的直观显示名 `Default`，领域值统一使用 `native`。

### 4.3 不新增动态订阅服务的实现合同

控制端一次生成最多 2 种格式 × 3 个 client hint × 3 个授权 egress profile，即18个静态文件。每个文件只含对应 profile 的三个协议节点。设备仅授权 native 时最多6个文件。客户端不支持的参数由 renderer 能力表过滤。

建议文件布局：

```text
subscriptions/<device_uuid>/<format>/<client_hint>/<egress_tcp_profile>.txt
```

文件路径使用设备 ID，不含 bearer token。catalog 保存 token SHA-256 用于展示和查找，原 token 从 Vault 读取后，仅进入权限受限的 Caddy route 配置。Caddy 生成每个活动 token 的精确外部路径匹配，再将已枚举的 client/profile 组合重写到对应静态文件；不允许用户参数直接拼接磁盘路径。所有 GET/HEAD 路径先执行 token match，私有目录没有独立静态总入口。

建议 renderer 接口：

```python
render_mihomo(
    device: Device,
    binding: CredentialBinding,
    resolved_path: ResolvedPath,
    hint: ClientRenderHint,
    client_capabilities: ClientCapabilities,
    secrets: SecretsSnapshot,
) -> dict

render_subscription_set(
    catalog: IdentitySnapshot,
    node: CompiledNode,
    client_capabilities: ClientCapabilities,
    secrets: SecretsSnapshot,
) -> tuple[RenderedFile, ...]

render_subscription_routes(
    subscriptions: tuple[SubscriptionArtifact, ...],
    token_values: Mapping[TokenId, SecretString],
) -> RenderedFile
```

这三个接口均为纯函数：不调用外网、不生成密钥、不读 `/etc`、不改文件、不创建用户、不读取真实客户端 UA。UA 条件由已生成的 Caddy 配置执行。`format`决定响应类型及序列化，内部统一.txt文件名不承担格式推断。每个 `RenderedFile` 明确相对路径、字节内容、owner/group、mode、sensitivity、所需 validator；subscription 与含 token 的 route 配置都标为 secret。

活动集是唯一发布集合。撤销后删除整个设备 artifact 集合及对应 token route；重复发布保持字节稳定。显式 `profile` 仅选择 egress binding，ClientRenderHint 仍由 UA 得出，不能沿用旧 `generate(target=...)` 一个参数同时控制三层含义的设计。

### 4.4 客户端格式范围

当前实际已有 **Mihomo YAML**。`clash_profile.generate()` 构造 VLESS 的 `type/network/tls/flow/servername/client-fingerprint/reality-opts`；`render.profile_nodes()` 构造 HY2、AnyTLS 的 `type/server/port/password/sni/skip-cert-verify`。这些字段是可以直接提取的参考。

当前仓库没有 Shadowrocket renderer、对应 fixture 或客户端导入测试。新版本新增以三协议官方 URI 为基础的独立 renderer，合同见下节，目标客户端验收使用真实 Shadowrocket。原生 WG `.conf`/二维码也需要独立 renderer，旧 `wireguard.client_node()` 只生成 Mihomo 的 WireGuard outbound。

来源：[clash_profile.py：`generate/generate_file`](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/clash_profile.py)、[test_profiles.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/tests/test_profiles.py)。

### 4.5 三协议 URI renderer 的固定合同

本节在2026-11-19直接核对三个协议项目的一手格式规范。使用通用 URI serializer，不引入 libXray 为运行依赖。

```text
vless://UUID@HOST:PORT?encryption=none&type=tcp&security=reality&sni=SNI&fp=FP&pbk=PUBLIC_KEY&sid=SHORT_ID&flow=xtls-rprx-vision#LABEL
hysteria2://AUTH@HOST:PORT/?sni=SNI&insecure=0#LABEL
anytls://AUTH@HOST:PORT/?sni=SNI&insecure=0#LABEL
```

以上大写标识为独立字段占位符。VLESS 的 UUID 来自对应 binding，`pbk` 填 REALITY 可供客户端使用的公开材料，绝不输出服务端私钥。`fp` 显式填写能力表选定值，`sid` 使用已配置 short ID，`flow` 固定 Vision，`type` 固定 tcp。默认不发 ALPN、spx、pqv、ECH、额外多路复用参数。HY2 和 AnyTLS 的 AUTH 都是该协议独立 password，作为单个 userinfo 字段百分号编码，不拼接用户名密码二元组；HY2 不发带宽 up/down、混淆或跳端口扩展。AnyTLS 的官方 URI 字段没有 fp，故 URI renderer 不添加该字段。

固定编码规则：

| 位置 | 序列化合同 |
|---|---|
| HOST | 已验证ASCII域名或IP；国际域名先转ASCII；IPv6字面量加方括号；不接受zone ID |
| PORT | 显式十进制1至65535；即使443也不省略 |
| UUID/AUTH | 每字段UTF-8，再按RFC3986百分号编码；只保留字母数字及`-._~` |
| query value | 同上；空格必须`%20`，不用form-style `+`；参数只出现一次 |
| LABEL | 使用相同UTF-8百分号编码；禁止真实秘密进入显示名 |
| query顺序 | 固定为上面模板顺序，方便稳定fixture |
| URI清单 | VLESS、HY2、AnyTLS顺序；每行一个URI；末尾一个LF；不包含注释 |
| 订阅包装 | 对完整清单UTF-8字节做标准Base64，保留`=` padding；输出ASCII，可附单个LF；不使用URL-safe Base64 |

renderer 接口补充：

```python
render_uri_nodes(
    binding: CredentialBinding,
    resolved_path: ResolvedPath,
    hint: ClientRenderHint,
    client_capabilities: ClientCapabilities,
    secrets: SecretsSnapshot,
) -> tuple[str, str, str]

encode_uri_subscription(uris: tuple[str, str, str]) -> bytes
```

URI订阅只交付节点连接参数。Mihomo YAML 可附 DNS、TUN、路由配置；Shadowrocket 的节点 URI 没有同等规则字段，客户端已有规则配置保持独立管理。不要把三条URI包装成已同步DNS/TUN规则的完整客户端配置。

新增fixture必须覆盖：含`@:/?#% +`的测试AUTH、中文/空格节点名、IPv6 host、public key与short ID、Base64解码后恰好三条URI、无重复query字段、严格证书校验值、Apple hint与native egress交叉组合。URI round-trip后字段必须等于输入，真实Shadowrocket导入后检查三协议及REALITY关键字段，并各完成一个请求。客户端不识别某个可选TLS profile时，能力表使用已验收默认值；不修改服务端egress授权。

一手来源与检索记录：

- [AnyTLS URI规范](https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md)，tool ref `turn114644908view0`。
- [Hysteria2 URI规范](https://v2.hysteria.network/docs/developers/URI-Scheme/)，tool ref `turn114644908view1`。
- [XTLS VLESS分享规范 #716](https://github.com/XTLS/Xray-core/discussions/716)，tool refs `turn114644908view2`、`turn667230520view0`、`turn991770398view0`。
- [libXray share模块说明](https://github.com/XTLS/libXray/blob/main/README.md)，tool ref `turn667230520view2`，作为标准URI/Base64容器解析的独立源码项目参考。
- [Mihomo VLESS](https://wiki.metacubex.one/config/proxies/vless/)、[Mihomo HY2](https://wiki.metacubex.one/config/proxies/hysteria2/)、[Mihomo AnyTLS](https://wiki.metacubex.one/config/proxies/anytls/)，tool refs `turn430733273view0/1/2`。这些官方参数页支持旧Mihomo字段提取及两种renderer能力差异。

## 5. 数据面与网络路径审计

### 5.1 当前协议与端口

`Capabilities` 当前只有 `tailscale/mihomo/both`，以及 `fingerprint/rtt` 两个 feature。`rtt` 实际决定原生 WG 服务是否启用，并且要求 Mihomo mode；因此功能命名将实验目的和可独立存在的 VPN 能力绑定在一起。

| 能力 | 当前代码 | 新平台处理 |
|---|---|---|
| VLESS+REALITY+Vision | Mihomo TCP8443；默认 target `www.microsoft.com` | sing-box TCP443，自有 cover 方案由新模型提供 |
| Hysteria2 | Mihomo UDP8443 | sing-box UDP443 |
| AnyTLS | Mihomo TCP9444 | sing-box TCP9443 |
| 订阅 | Caddy TCP9443 | 独立直连 TLS8443 |
| 原生 WG | `vps-ops` 接口、UDP51820、依赖 `rtt` | 独立 ingress，显式启用 |
| Tailscale | tailscaled UDP41641；exit-node advertise | 保留独立官方服务 |
| 商业上游 | 未实现，SOCKS 节点仅指向内部 TCP helper | 新出口判别类型与 capability 合同 |
| sing-box | 未实现 | 新数据面核心与 renderer |

来源：[capabilities.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/capabilities.py)、[render.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/deploy/render.py)。

### 5.2 旧 proxy/helper 路径

旧 Mihomo 通过 `IN-USER` 路由已认证设备的 TCP 到 Windows/Apple SOCKS helper；UDP 不经过这些 helper，直接走 DIRECT。helper 分别位于两个固定 netns，入口仅允许宿主 veth 地址，并有 SOCKS 用户密码。此结构可作为新 frontend→profile helper 的参考。

旧 `system/tcpfp/network.sh` 硬编码网段、接口名、MTU1500、BBR、DNS1.1.1.1，并要求存在 UFW 的 `ufw-user-forward` 链及 `mihomo_guard`。这些耦合不能复制到新跨发行版编译器。新平台按需要创建至多两个共享 profile helper；native direct 不增加 netns 或额外进程。systemd 将 helper 放进既定 `NetworkNamespacePath`，公开 sing-box 不获得 setns/CAP_SYS_ADMIN 权限。

旧 Windows netns 已用内核 `tcp_timestamps=0`，Apple 用 `tcp_timestamps=1`，并分别设置初始 TTL129/65 以经过宿主转发一跳。新 profile 必须明确“socket 所在 namespace 的合法初始值”和正常转发递减，不直接在所有转发包上刷新 TTL。

来源：[network.sh](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/system/tcpfp/network.sh)、[backend.example.yaml](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/system/tcpfp/backend.example.yaml)、[host.nft.in](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/system/tcpfp/host.nft.in)。

### 5.3 WG 与 Tailscale 三层路径

当前 WG 只有 IPv4，服务器 `10.220.0.1/15`，profile pools 分别为 `10.221.0.0/17`、`10.220.0.0/17`、`10.220.128.0/17`。每个 peer 的 server AllowedIPs 是精确 `/32`。`wireguard_rules()` 限制 peer 源地址、阻断私网和本机访问、限定 WAN，并 NAT 到公网。

`fingerprint_rules()` 随 profile 子网把 WG 流量 TTL 改为128/64；Tailscale 则根据当前 TTL 与 SYN 是否包含 timestamp 推断 profile，并送入 NFQUEUE。**这一推断和三层改写应删除。** 原生 WG 与 Linux 内核 Tailscale 路径保留来源端 TCP 状态。Mihomo 客户端的 WG outbound 则可能由该客户端用户态 TCP 栈生成目标 TCP，ACK/RTT 要按真实 TCP 起点解释，不能归为 VPS 代理端自动终止。

旧固定 MTU1400 已在最新提交落地。仓库没有路径 MTU 自动计算或 MSS clamp 实现。新 `mtu:auto`、路径封装扣减、IPv6 下限、受限 MSS clamp 都是需要新增的代码。

来源：[wireguard.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/wireguard.py)、[forwarding.py：`wireguard_rules/fingerprint_rules`](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/forwarding.py)。

## 6. NFQUEUE 与 eBPF 的逐项复用合同

### 6.1 已有 NFQUEUE 的实际行为

`mirage-syn/rewrite.go` 的 `rewrite` 只处理 IPv4、IHL5、TCP 初始 SYN、无 fragment、无 payload。它解析 MSS/WS/SACK/TS，未知/重复选项旁路，长度错误返回错误。保留 IP/TCP 基本字段、MSS/WS 原值，重新计算长度和校验和。输出重传稳定、重复改写幂等，测试已有覆盖。

需要修正的两个行为：

- Windows profile 允许输入包含 TS，却在输出布局时删除 TS；`TestWindowsDeclinesTimestampOffer` 明确把这一行为当期望。新实现应改为 TS 不匹配即旁路，TS 开关在创建 socket 前由 netns 内核决定。
- 当前实现保留 ECE/CWR 和 TCP reserved/NS 位并继续改写；新低维护成本子集对这些输入直接旁路，不维护扩展协商。

`run_linux.go` 的 `Run` 使用 AF_INET、最大复制65531、队列4096，开启 GSO，按配置开启 fail-open。完整包才进入 `rewrite`；未改写和解析错误都 NF_ACCEPT。变更包重算校验和并以 altered packet 交回内核。进程只监听队列，不创建防火墙；注册完成后发 systemd READY，再由部署层挂 capture。统计只记录计数和原因，不记录包内容。这些生命周期和最小日志原则可保留。

来源：[rewrite.go](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/system/tcpfp/mirage-syn/rewrite.go)、[run_linux.go](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/system/tcpfp/mirage-syn/run_linux.go)、[rewrite_test.go](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/system/tcpfp/mirage-syn/rewrite_test.go)。

### 6.2 新变换允许表

| 行为 | 允许范围 |
|---|---|
| 选项排序 | 仅已存在且已支持的 MSS、WS、SACK、TS；值不变 |
| NOP/EOL/padding | 合法长度与对齐；不承载隐蔽数据 |
| IP/TCP 长度、校验和 | 为实际改变的字节重新计算 |
| MSS 限制 | 由独立 PMTU/MSS 逻辑按已知路径上限收紧；不因 profile 伪造更大 MSS |
| WS、window | 不在线路上改值；由真实内核 socket 状态和缓冲区生成 |
| TS/SACK 协商 | 不无状态添加或删除；与创建 socket 的内核设置一致 |
| 未知 TCP option、TFO、MPTCP、ECE/CWR/NS、IPv6、IP options、fragment、payload SYN | 原样旁路 |
| 数据、ACK、SYNACK | 不改写 |
| NAT 后全连接 TTL 归一化 | 不实现 |

默认只选择 helper 出站连接；按 netns、veth/UID 与指定队列绑定，禁止把整个 WAN 或所有 native WG/Tailscale 入站纳入队列。队列失败可旁路外观优化，但身份认证、ACL 和上游故障关闭规则继续生效。helper 自身不可用时不改走另一出口。

### 6.3 eBPF 的处理

`fingerprint-engines.json` 当前选择 Windows→NFQUEUE、ios→tc。eBPF `parse_syn/rewrite_win/rewrite_ios` 是固定 Ethernet/IPv4 布局，IOS通过 `bpf_skb_change_tail` 增加4字节，并对 full/partial checksum 作增量处理；写入前失败可旁路，部分写入后失败丢包。

新平台只维护一种生产 rewrite engine，保留收紧后的 NFQUEUE。eBPF 源码和输入/输出布局可留在实验参考目录，不进入新安装依赖、服务、preflight 或故障切换。不要把两套实现通过新开关再次带回产品。

来源：[engines.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/system/tcpfp/engines.py)、[fingerprint-engines.json](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/system/tcpfp/fingerprint-engines.json)、[syn_rewrite.c](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/system/tcpfp/ebpf/syn_rewrite.c)。

## 7. 源码整理映射：复制、改写与移除

新文件位置应在最终计划中一次确定。以下映射给出可直接采用的目标组织；没有旧格式兼容层。

| 当前路径与符号 | 目标位置 | 操作与补充合同 |
|---|---|---|
| `files.py: save` | `src/vps_ops/files.py` | 复制；拒绝非普通文件/不受管理目标；补目录 fsync；发布前设置owner/group/mode |
| `transport.py: ssh_command, wait_ssh` | `src/vps_ops/transport.py` | 保留OpenSSH参数向量与known_hosts；作为运维执行器适配器 |
| `transport.py: UnixHTTP` | 核心API适配器私有模块 | 按sing-box实际API重写；不保留Mihomo控制路径常量 |
| `certificate_check.py: check` | `src/vps_ops/certificate_check.py` | 可复制叶证书时间/SAN检查；证书发布器另做私钥配对、完整链与真实握手验证 |
| `subscription_policy.py: configure` | `src/vps_ops/render/subscription_policy.py` | 复制纯函数；规则源改为构建期快照及允许源清单 |
| `subscription_policy.py: write_profile, apply` | 不迁入新CLI | 发布只通过统一 artifact activation，避免第二写入口 |
| `clash_profile.py: generate` | `src/vps_ops/render/mihomo.py` | 提取VLESS字段验证；拆hint/profile；只消费授权binding |
| `deploy/render.py: profile_nodes` | `src/vps_ops/render/mihomo.py` | 提取HY2/AnyTLS节点字段；取消固定9/12节点和固定端口 |
| `identity.py: validate_device` | 新identity模型验证 | 保留名称约束；删除platform必填 |
| `identity.py: principal/create/add/ensure_profiles` | `src/vps_ops/identity/` | 重写为控制端catalog/Vault操作；renderer不创建秘密 |
| `new_member.py: create` | 删除 | 统一注册和导出，不保留pending用户分支 |
| `devices.py: add/revoke/sync/reconcile` | `src/vps_ops/operations/identity.py` | 重写；设备mutation与事务activation分层 |
| `wireguard.py: key_pair` | `src/vps_ops/identity/keys.py` | 复制cryptography X25519原语；secret结果不得日志化 |
| `wireguard.py: allocate_addresses/peers/server_configuration/client_node` | `src/vps_ops/render/wireguard.py`及地址分配模块 | 重写独立peer/双栈/MTU；原生WG与Mihomo WG导出分开 |
| `forwarding.py: table_exists/replace_table/remove_table` | owned nft resources适配器 | 保留只操作命名对象的思路；部署事务统一管理，不嵌UFW |
| `forwarding.py: fingerprint_rules` | 删除 | 不按TTL/TS猜OS，不默认重写native L3 |
| `forwarding.py: write_snapshot` | WG观测适配器 | 可提取peer公钥→身份计数和boot/interface epoch；移除mihomo组名耦合 |
| `observed_usage.py: UsageRecord/ingest/validate_records` | 聚合用量模块 | 提取单调差值、去重、scope；source枚举与核心适配器重写；删除旧DB迁移分支 |
| `usage_daemon.py` | 新核心观测适配器 | 不能直接复制Mihomo API与路径；按实际可得计数定义能力 |
| `runtime.py: curl` | probe执行适配器 | 保留秘密通过stdin配置传递；替换固定URL/端口/服务默认值 |
| `runtime.py: journal` | redaction/诊断模块 | 提取结构化脱敏；由SecretRef提供秘密集合，避免扫描Mihomo配置作为全量秘密来源 |
| `tailscale.py: status/configure` | Tailscale适配器 | 提取状态解析；启动参数与批准步骤由新节点模型决定 |
| `mirage-syn/rewrite.go: rewrite/checksum` | 保留在 `system/tcpfp/mirage-syn/` | 收紧语义后复制；删除TS剥离，新增扩展协商旁路 |
| `mirage-syn/run_linux.go` | 同上 | 复制队列监听、readiness、计数；按新scope和服务权限配置 |
| `mirage-syn/config.go` | 同上 | 去除无效接口耦合，明确native/Windows/Apple与运行profile映射；未知字段拒绝 |
| `tcpfp/network.sh/engines.py/ebpf/*` | 不进入新生产部署 | 替换为新资源编译器；eBPF仅实验参考 |
| `experiments/tcp-rtt/packets.py: handshakes/acknowledgements` | 保留实验目录 | 作为短期诊断分析器；不引入ACK延迟生产特性 |

模块的固定来源：[files.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/files.py)、[transport.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/transport.py)、[certificate_check.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/certificate_check.py)、[subscription_policy.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/subscription_policy.py)、[observed_usage.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/observed_usage.py)、[runtime.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/runtime.py)、[tailscale.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/tailscale.py)、[packets.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/experiments/tcp-rtt/packets.py)。

保留现有许可证归属：项目声明 `MIT AND GPL-2.0-only AND GPL-3.0-only`；复用 mirage-syn 或 eBPF 部分时一起保留相应许可证与来源说明。删除生产eBPF不应顺带删除仍保留参考源的许可文件。

## 8. 给 Coding Agent 的必要 fixture

fixture 应围绕新合同独立断言；保留旧测试方式，不保留已被新设计取消的期望。

| Fixture | 输入 | 需要断言的结果 | 现有参考 |
|---|---|---|---|
| 两台同平台设备 | 相同显示习惯、不同UUID | token/协议凭据/peer不同；名称大小写冲突不消耗地址 | `test_devices_have_independent_profile_credentials_and_monotonic_addresses`、`test_active_device_names_are_unique_without_spending_addresses` |
| 纯renderer重复 | 冻结catalog/secret snapshot渲染两次 | 字节相同，catalog无写入，凭据无变化 | 旧订阅fixture中的二次render检查 |
| UA分发 | iPhone、CFNetwork、Macintosh、Windows、curl、Android、混合Apple/Windows UA | Apple优先；Windows大写；Unknown neutral/native | `test_caddy_delivers_private_device_variants_and_revoked_url_is_removed` |
| profile授权 | native-only设备请求Apple；已授权设备自动Apple；显式未授权Windows | 自动选无权限profile回native；显式未授权404；输出只含所选三协议 | 新断言，旧all-node断言删除 |
| 两维分离 | Apple UA请求`profile=native`、Unknown UA请求`profile=Windows` | 客户端TLS参数和服务端auth binding各自正确，不互相覆盖 | `test_target_controls_identity_and_client_tun`重写 |
| 静态路径限制 | 直接访问内部device路径、suffix变体、路径穿越、POST | 404；只有规范token路径GET/HEAD成功；响应不缓存 | 现有Caddy测试方式 |
| revoke有长连接 | 活动协议会话、WG peer、订阅token；随后撤销与旧产物回滚 | 会话终止；旧token和凭据持续失效；历史标签保留 | `test_sync_retries_all_historical_revocations_without_their_secrets`提供身份部分 |
| native WG | 一设备一peer，指定公钥，IPv4/可选IPv6 | 精确AllowedIPs；不生成Windows/Apple peer；不下发Mihomo格式作为原生配置 | `wireguard.py`生成方式需新fixture |
| SYN基础 | 已知无TS Windows样本、带TS Apple样本 | 只排序/padding，保留MSS/WS/窗口/TS值，校验和正确，输入不改写 | `TestProfiles`、`TestOptionBoundaries` |
| SYN安全旁路 | Windows输入有TS；ECN/NS；未知option；TFO/MPTCP；IPv6；fragment；payload | 原字节通过，原因计数正确 | `TestPassThrough`扩充；删除`TestWindowsDeclinesTimestampOffer`期望 |
| SYN重传 | 同一SYN重复输入、已输出SYN再次输入 | 结果稳定、幂等、完整校验和 | 现有`TestProfiles/FuzzRewrite` |
| queue退化 | 没有consumer、队列满、部分checksum、截断包 | 只按外观failure mode退化；ACL/认证仍生效 | `run_linux.go`计数与readiness逻辑 |
| MTU/MSS | WAN1500/IPv4、WAN1500/IPv6、较小路由MTU、人工上限 | 采用新PMTU合同的最小值；不增大MSS；IPv6下限显式处理 | 全新fixture，旧只有固定1400 |
| 文件发布 | 同内容重复保存、权限错误、symlink/非普通目标、发布中断 | 正确owner/mode、原子替换、拒绝不受管目标、目录持久化 | `test_atomic_snapshot_writer_sets_group_before_publication`、`test_atomic_writer_preserves_utf8_and_corrects_crlf` |
| 用量epoch | 同一采样重复、计数倒退、新boot/interface、部分数据源失败 | 不重复计数，reset/gap明示，不保存目标域名/IP | `tests/test_usage.py` |

上述名称对应当前测试源码中的实际符号。网络namespace和真实客户端用例在具备相应内核权限的验收环境执行；普通单元测试只验证纯编译与序列化。不要把“当前根用户”作为具备NET_ADMIN/namespace权限的充分条件，CI应明确探测能力并显示跳过原因。

固定来源：[test_devices.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/tests/test_devices.py)、[test_network.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/tests/test_network.py)、[test_usage.py](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/tests/test_usage.py)。

## 9. 上一版 Spec 与当前代码的差异清单

| 上一版设计或容易产生的理解 | 实际仓库事实 | 最终 Spec 应采用的处理 |
|---|---|---|
| 项目/命令将叫vpsctl | 当前成熟入口是vps-ops/src/vps_ops | 保留名称，重写内部职责 |
| 要引入Ansible | 已有目标主机本地Ansible | 重建事务与roles，不把现有能力重复规划 |
| identity可沿用并移到控制端 | 当前身份包含固定三profile、server生成WG私钥、platform必填 | 新catalog直接定义，不写旧格式升级器 |
| render只是生成文本 | 旧render生成身份、查系统group、写/etc、删除订阅 | 新render纯函数，activation独立 |
| 订阅更新还需要新HTTP服务 | 已有Caddy UA→静态文件分发 | 继续静态Caddy，每设备两格式最多18变体 |
| Unknown UA会neutral | 当前回落设备创建platform | 新回落固定neutral/native |
| Apple开关只影响出口TCP | 当前target同时影响uTLS、TUN和默认节点 | 拆ClientRenderHint与egress_tcp_profile |
| 原生WG导出已有 | 当前只有MihomoWG节点 | 新增独立.conf/二维码或公钥登记 |
| Shadowrocket已有参考实现 | 当前相关源码和测试中没有renderer | 新增独立格式，逐字段与真实App验收 |
| TCP插件仅重排 | Windows会剥离TS，且nativeL3也进队列 | 删除TS剥离；只处理本机helper；原生L3默认不重写 |
| 只有一套指纹engine | Windows NFQUEUE、ios tc | 生产只保留NFQUEUE |
| 已有通用MTU/MSS方案 | 固定WG1400；没有MSS clamp/PMTU实现 | 新增小型路径计算与受限clamp |
| 当前可覆盖Ubuntu26/Debian13 | preflight显式要求Ubuntu24.04 AMD64 | 新平台新增版本/架构能力检测与安装矩阵 |
| IPv6可自然打开 | 当前客户端、helper、WG firewall均禁IPv6；订阅AAAA被拒绝 | 各路径单独声明与验证双栈能力 |
| 现有SOCKS用于商业上游 | 当前仅内部profilehelper | 新commercial-proxy出口与认证、DNS、故障关闭合同 |
| sing-box可复用旧热更新/连接撤销调用 | 旧为Mihomo Unix API | 按冻结sing-box源码验证；需要时重启受影响实例 |

平台锁定来源：[deploy/preflight.py：`verify`](https://github.com/ArsvineZhu/vps-network-ops/blob/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf/src/vps_ops/deploy/preflight.py)。

## 10. 本轮采用的 Spec/plan 写作方式

已读取当前 Superpowers `brainstorming` 与 `writing-plans` 的写作指南。本报告采用其有用部分：明确读者、目标、非目标、模块边界、确切文件与符号、输入输出、失败行为和可独立验证的交付切片。用户已经确定重做方向并授权研究，审批流程与反复确认不进入任务。

交给 Coding Agent 的最终主稿应将本报告的“建议目标位置”归并为唯一目录表，将身份、订阅、资源、事务接口归并为唯一合同。每个实施步骤列出具体文件、实现行为和必要fixture；删除“支持各种客户端”“按需完善安全”等无法独立执行的表述。第一批实现先完成新模型与纯renderer，再接静态校验、暂存部署和事务激活；旧生产路径在对应新切片交付时从源头移除。
