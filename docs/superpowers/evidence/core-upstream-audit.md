# sing-box、上游出口与透明中转实现审计

读取日期：2026-11-19。本文供编写新项目的 Coding Agent 使用。现有仓库只作参考，不要求兼容旧格式。本轮不改运行主机、不采购代理、不改上游核心。

## 1. 固定版本与需要直接修改的设计

本轮重新查询 GitHub `releases/latest`，稳定版仍为 **sing-box v1.14.4**，发布于 2026-10-24。固定提交为 **`c005f35300ce76427dc285481ec5695f5b179cd2`**。本地官方二进制 `sing-box version` 输出的版本与 Revision 一致。下文的字段、函数和行为均对照该提交；不从在线文档混入 1.15 预发布字段。

| 原设计中的风险点                             | 本轮确定的实现                                                                                                                                                        |
| -------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 用 `independent_cache=true` 实现 DNS 隔离    | 删除该字段。1.14.4 已将它标为弃用；缓存键始终含 DNS transport tag。按出口、供应商会话、resolver 配置组成固定 cohort，每个 cohort 独立 tag、独立固定 detour。          |
| 将 Device ID、用户名、UUID、密码混为身份     | `auth_user` 精确匹配 `metadata.User`。三协议都通过各自认证用户的 `name` 设置它。Device、Principal、Variant 与秘密分别保存；同一变体的三协议使用相同非空 `auth_name`。 |
| 只删用户即可撤销长连接                       | 固定采用受影响实例的受控 `systemctl restart`。AnyTLS 与 HY2 的认证会话会承载后续 stream/datagram；旧会话必须随实例终止。                                              |
| SOCKS5 出站写 `tls.enabled`                  | 1.14.4 的 SOCKS 出站没有该字段，会被配置检查拒绝。首版加密商业链路只接已验证的 HTTPS CONNECT；完整受控中转使用内核 WireGuard。                                        |
| SOCKS `domain_resolver` 自动解决最终目标 DNS | 该 dialer 参数处理代理服务器的域名。SOCKS5 的最终域名默认交给代理。先执行明确的 `resolve` action，再检查解析 IP，然后将 IP 交给 SOCKS。                               |
| 公开协议认证后允许所有已验证商业 UDP         | 首版公开三协议到商业代理只开放内层 TCP。商业 UDP 只通过原生 WG/Tailscale → 受限 TProxy 的逐目标路径开放。见第 5 节。                                                  |
| 全局 `udp_connect=true` 当作逐包访问控制     | 该选项会忽略后续报文给出的目的地址，将报文写入已连接目标。只用于 TProxy 已按地址和端口分会话的路径。                                                                  |
| 只绑定 WG 的 IPv4 地址即可阻止直连           | 未设置的 IPv6 bind 仍会使用系统默认源地址。双栈必须两边同时绑定；IPv4-only 必须拒绝 IPv6 字面目标并抑制 AAAA。                                                        |
| public core 为 TProxy 获得宿主 NET_ADMIN     | public core 仅绑定低端口能力。私有 transit 单独持有 CAP_NET_RAW；root 部署层配置 nftables 与 ip rule。                                                                |
| 沿用 Mihomo observed_usage 得到设备用量      | 本期移除旧 collector。只交付服务、路径、nft、接口及 WG peer 计数；不做三协议逐设备累计账单。                                                                          |

版本依据：[固定发布](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4)、[固定源码](https://github.com/SagerNet/sing-box/tree/c005f35300ce76427dc285481ec5695f5b179cd2)、[go.mod](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/go.mod)。参考旧仓库固定在 [ArsvineZhu/vps-network-ops@3b1212f6bf7dfb85d6efce9999f16290f5d0aabf](https://github.com/ArsvineZhu/vps-network-ops/tree/3b1212f6bf7dfb85d6efce9999f16290f5d0aabf)。旧仓库细项由同包 `repository-audit.md` 负责。

## 2. 身份、认证、会话与撤销

### 2.1 固定字段映射

建议编译名称格式：`p_<principal_id>__v_<variant_id>`。只使用配置模型允许的 ASCII 标识符；最大长度由项目模型统一限制。协议凭据名并不从 UA、TLS 指纹、源公网地址或用户手填设备名称派生。

| 对象                     | 公共实例中生成的字段                                           | 身份来源                                                            |
| ------------------------ | -------------------------------------------------------------- | ------------------------------------------------------------------- |
| VLESS + REALITY + Vision | `users[].name=auth_name`；独立 `uuid`；`flow=xtls-rprx-vision` | `auth.UserFromContext[int]` → 配置用户索引 → `users[index].Name`    |
| HY2                      | `users[].name=auth_name`；独立随机 `password`                  | 认证密码映射到用户索引，再取 `userNameList[index]`                  |
| AnyTLS                   | `users[].name=auth_name`；独立随机 `password`                  | 服务以密码的 SHA256 为 map key，value 为 Name                       |
| 私有 SOCKS helper        | `users[].username=svc_public_<profile>`；随机内部 password     | SOCKS 字段叫 `username`，不要误写 `name`                            |
| TProxy                   | 无协议认证用户                                                 | 已通过 WG/Tailscale 认证并由接口、精确 `/32` 或 `/128` 绑定的源地址 |

`auth_user` 是字符串集合匹配：`AuthUserItem.Match` 返回 `userMap[metadata.User]`。VLESS/HY2 空 `name` 时只记日志中的数字索引，不设置 `metadata.User`；AnyTLS 空 Name 同样不会填入。模型必须拒绝空名。一个 public 实例内，认证 UUID、HY2 密码、AnyTLS 密码分别不得重复。AnyTLS 重复密码会覆盖 map 中的 Name，HY2 的密码 map 也会覆盖。多个协议可以有相同 auth_name，前提是它们指向同一个 Principal/Variant。

公网每个协议只配置一个 listener：节点双栈预检通过时 `listen=::`，IPv4-only 节点 `listen=0.0.0.0`。同一协议同端口不并列两个 wildcard listener。本轮检查脚本使用 loopback 地址以检验字段，生产 renderer 按节点家族选择监听地址；上游是否支持 IPv6 仍由对应出口策略单独决定。

REALITY `short_id` 是 TLS/REALITY 层的共享验证材料，不具有 Device 的路由身份。Device 撤销删除 VLESS UUID 与对应 auth_name，不能靠旋转一个共用 short_id 实现单设备撤销。一个变体的其他协议凭据也同步删除。

源码：[VLESS inbound](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/protocol/vless/inbound.go)、[HY2 inbound](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/protocol/hysteria2/inbound.go)、[AnyTLS inbound](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/protocol/anytls/inbound.go)、[精确 auth_user 匹配](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/route/rule/rule_item_auth_user.go)、[REALITY server](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/common/tls/reality_server.go)、[SOCKS schema](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/option/simple.go)。

### 2.2 必须区分的复用范围

AnyTLS 的一条已认证 TLS session 可以开多个 stream，但所有 stream 沿用该 session 的用户上下文。HY2 在 QUIC session 上保存 `authUser`，TCP stream 与 UDP session 都从它获得身份。同一凭据交给两台机器时，服务端看到的是同一身份；设备模型必须为每台设备生成自己的凭据。

公共实例只使用直接、SOCKS、HTTP 三类已明确的出站组合，不在不同供应商账户或 sticky session 之间共享一个出站对象。普通 SOCKS CONNECT 每次创建独立 TCP 连接；UDP ASSOCIATE 每个关联持有其 TCP 控制连接及 UDP socket。DoH 在同一个 transport 内会复用 HTTP/2/HTTP/1.1 连接，因此独立 transport tag 与独立 detour 是隔离单位。

本期允许同一策略 cohort 内的设备共享同一个 resolver 的缓存与 DoH 连接，节省连接数；需要设备级分隔时，cohort 包含 Principal ID，为它生成独立 DNS tag。缓存键没有 auth_user；不能把同 tag 内的设备级隔离写入产品承诺。相同 provider 账号、源 IP、TLS 应用层行为带来的关联也不会被多建 resolver tag 消除。

AnyTLS 固定依赖为 `github.com/anytls/sing-anytls v0.0.11`，提交 [`130d2e61b8895727bfed4942c535e91b246a9603`](https://github.com/anytls/sing-anytls/tree/130d2e61b8895727bfed4942c535e91b246a9603)：[service.go](https://github.com/anytls/sing-anytls/blob/130d2e61b8895727bfed4942c535e91b246a9603/service.go)、[client.go](https://github.com/anytls/sing-anytls/blob/130d2e61b8895727bfed4942c535e91b246a9603/client.go)。HY2 固定依赖见 [sing-quic service.go](https://github.com/SagerNet/sing-quic/blob/7e0a5869a5f49ed0a685143345dfda0448bbc708/hysteria2/service.go)。

### 2.3 撤销采用唯一操作路径

实现 `revoke_device(device_id)` 的顺序固定为：

1. 获得节点锁；将 Device、全部 Variant、订阅 token 的撤销写入权威记录并 fsync。
2. 对原生 peer 的 IPv4/IPv6 精确地址提交 deny，位置早于任何 `ct state established,related accept`；同步撤销 Tailscale grants/节点授权或删除 WG peer。
3. 根据当前撤销记录重新编译，删除全部协议 credentials；保留显式拒绝集合便于校验；运行 `sing-box check`。
4. 原子安装相关实例配置，执行 `systemctl restart sing-box-public.service`。若 Device 同时有原生商业中转流量，重启 `sing-box-transit.service`，释放已打开的透明代理连接。复用的 Windows/Apple helper 没有外部设备凭据，public restart 会终止通向 helper 的用户连接。
5. 运行拒绝旧凭据、终止旧长连接、其他有效 Device 可恢复的探针。记录本次重启影响了同实例其他设备的短暂连接。

第 3 步失败时，撤销记录与原生 deny 保留；立即停止包含旧代理凭据的受影响实例，返回具体错误。禁止继续运行已授权撤销的旧凭据。回退应用也必须根据最新撤销集合重编译，不能直接恢复旧 JSON。不要让 deploy/revoke 走两套节点锁。

不使用 Clash API 按用户关闭连接，也不依赖未封装到应用中的库 `UpdateUsers()`。sing-box CLI 的 SIGHUP 实际会关闭并重建整个 instance；本项目采用 systemd restart，行为与恢复边界更明确。源码：[cmd_run.go](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/cmd/sing-box/cmd_run.go)。

## 3. DNS 与最终目标访问控制

### 3.1 缓存键、连接池与固定出口

`dns/client.go` 的 `dnsCacheKey` 为 DNS question、`transportTag`、ECS/clientSubnet 和 environment。`newCacheKey()` 总是填入 `transport.Tag()`。`dns/router.go` 读到 `IndependentCache=true` 只报告 deprecated，构建 DNS Client 时没有此开关。

每一个 `dns_cohort` 的配置在一次部署内固定为：

```text
dns_cohort = (egress_id, provider_session_id, resolver_config_id, optional principal_id)
dns_tag = dns_<cohort_id>_<resolver_id>
outbound_tag = out_<egress_id>
```

不要把 DoH detour 设为会自动切换的 selector/urltest。更换 provider sticky session 或 resolver 出口时，更新 cohort tag 并受控重启，清理旧 HTTP 连接池与缓存。本期不启用 DNS 持久化缓存和 optimistic stale cache。

新式 DoH transport 的 dialer 独立于用户流量 `route.final`。模板必须写 `detour`。resolver 的 `server` 使用经审核的数字地址，TLS `server_name` 填对应证书域名，可消除 resolver 自己的引导循环。供应商 endpoint 也优先存数字地址。供应商只给域名时，另建只服务该基础设施域名的 bootstrap transport，由控制端采样更新 endpoint IP 集合，严禁拿业务域名走它。

源码：[缓存结构与键](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/dns/client.go)、[弃用处理](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/dns/router.go)、[DoH transport 构建](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/dns/transport/https.go)、[每 transport 连接池](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/dns/transport/https_transport.go)、[DNS dialer](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/dns/transport_dialer.go)。

### 3.2 商业 TCP 出口的准确模板

下面是公共实例中一个 IPv4-only、固定 SOCKS5 出口的 DNS/route/outbound 组合。`p_phone__v_native` 可同时出现在三协议用户配置中。例子中的供应商地址、VPS 地址是文档地址，部署时由 typed model 填充。来源白名单认证时不生成 username/password；若使用密码认证，生成器在受保护 JSON 内填值。

```json
{
  "outbounds": [
    {
      "type": "socks",
      "tag": "out_commercial_c1",
      "server": "192.0.2.10",
      "server_port": 12324,
      "version": "5",
      "network": "tcp"
    }
  ],
  "dns": {
    "servers": [
      {
        "type": "https",
        "tag": "dns_c1_cf",
        "server": "1.1.1.1",
        "server_port": 443,
        "tls": { "enabled": true, "server_name": "cloudflare-dns.com" },
        "detour": "out_commercial_c1"
      }
    ],
    "rules": [
      { "action": "route-options", "remove_client_subnet": true },
      {
        "auth_user": ["p_phone__v_native"],
        "query_type": ["AAAA"],
        "action": "predefined",
        "rcode": "NOERROR"
      },
      {
        "auth_user": ["p_phone__v_native"],
        "action": "route",
        "server": "dns_c1_cf"
      },
      { "action": "reject", "no_drop": true }
    ]
  },
  "route": {
    "rules": [
      {
        "auth_user": ["p_phone__v_native"],
        "invert": true,
        "action": "reject",
        "no_drop": true
      },
      {
        "auth_user": ["p_phone__v_native"],
        "port": [53],
        "action": "hijack-dns"
      },
      {
        "auth_user": ["p_phone__v_native"],
        "network": "udp",
        "action": "reject",
        "no_drop": true
      },
      {
        "auth_user": ["p_phone__v_native"],
        "ip_version": 6,
        "action": "reject",
        "no_drop": true
      },
      {
        "auth_user": ["p_phone__v_native"],
        "action": "resolve",
        "server": "dns_c1_cf",
        "strategy": "ipv4_only"
      },
      { "ip_is_private": true, "action": "reject", "no_drop": true },
      {
        "ip_cidr": ["192.0.2.10/32", "203.0.113.10/32"],
        "action": "reject",
        "no_drop": true
      },
      {
        "auth_user": ["p_phone__v_native"],
        "network": "tcp",
        "action": "route",
        "outbound": "out_commercial_c1"
      },
      { "action": "reject", "no_drop": true }
    ]
  }
}
```

多策略实例由 compiler 展开每个 cohort 的允许身份、DNS 和 resolve 规则；最后才写各 cohort 的终结 route。规则顺序固定为撤销/未知身份拒绝 → 授权 DNS 接管 → 网络家族/UDP 限制 → 按策略 resolve → 非公网及明确禁用目标拒绝 → 授权出口 → 最终 reject。不要把所有 DNS server 放一个 group 后轮选。

`resolve` 将解析结果写入 `DestinationAddresses`；`ip_is_private` 与 `ip_cidr` 会检查这些地址，任一禁用地址使整个请求拒绝。之后 `ConnectionManager.NewConnection` 经 `DialSerialNetwork` 使用解析出的 IP 构造拨号目标，SOCKS 端收到 IP。DNS 解析错误直接结束当前 route，不会继续寻找 direct 路由。SSL/TLS 应用层仍使用原客户端 SNI 与证书验证，代理无需修改网站 TLS 内容。

禁止目标列表额外包含：本节点全部业务/管理地址及公网自机地址、cloud metadata 地址、WireGuard/Tailscale/namespace 网段、供应商控制端点、其他本平台节点管理地址。`ip_is_private` 使用 sing 的公网地址判定；明确基础设施列表仍由模型编译，不能省略。

DNS hijack 特许的是 DNS 报文处理器，它在 private deny 之前接管 53 端口。报文不被转发到用户指定的任意私网 DNS 地址。上游失败时 DNS 返回失败，TCP 业务也失败。客户端自带 DoH/DoT 属于加密业务流量，仍沿该出口，但本机无法强制所有应用采用指定 resolver；客户端配置负责禁用未经授权的 DNS bypass。

源码：[SOCKS5 默认远端解析](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/protocol/socks/outbound.go)、[resolve action](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/route/route.go)、[TCP 实际选址](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/route/conn.go)、[serial dial 使用 IP](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/common/dialer/default_parallel_network.go)、[私网判断](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/route/rule/rule_item_ip_is_private.go)、[CIDR 判断](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/route/rule/rule_item_cidr.go)。

## 4. 商业上游的能力和安全合同

`CommercialEgress` 至少包含 `id`、`proxy_protocol`、`endpoint_ip`、`endpoint_port`、`auth_mode`、`credential_ref`、`transport_security`、`expected_exit_ip`、`provider_session_id`、`ipv6_capability`、`udp_capability`、`udp_relay_allowlist`、`resolver_id`。capability 是 `unverified/verified/rejected`，未验证即不编译该能力。

| 上游类型             | 1.14.4 配置                                                   | 允许的能力                                        |
| -------------------- | ------------------------------------------------------------- | ------------------------------------------------- |
| 普通 SOCKS5          | `type=socks`, `version=5`, 无 tls 字段，`udp_over_tcp` 不生成 | TCP；TProxy 的商业 UDP 经 endpoint 验证后单独开放 |
| 普通 HTTP CONNECT    | `type=http`，无 TLS 容器或 enabled=false                      | TCP；链路元数据与可能的认证信息明文               |
| 已验证 HTTPS CONNECT | `type=http`，`tls.enabled=true`，正确 server_name，验证证书   | TCP；VPS→代理段加密                               |
| 自控 WG              | root 管理内核 WG；public core 用 source bind                  | TCP/UDP；双栈按远端能力；原生流量可保持 L3        |

IPRoyal 的公开支持资料说明 ISP/Datacenter 支持 TCP 与 UDP；ISP proxy string 示例有 HTTP 12323、SOCKS5 12324。它没有为每个已购 endpoint 提供本任务所需的 UDP relay、QUIC/STUN、IPv6、TLS 到 proxy 的完整合同。因此这些能力仍按 endpoint 检验；不从 SOCKS5 名称或某个住宅标签推出额外能力。固定 ISP 产品适合作为稳定会话的候选类别，出口画像与目标网站结果单独记录，不驱动自动轮换。

资料：[IPRoyal 支持协议](https://help.iproyal.com/en/articles/7222799-which-internet-protocols-does-iproyal-support)、[ISP proxy strings](https://docs.iproyal.com/proxies/isp/using-proxy-strings)、[静态住宅快速指南](https://iproyal.com/quick-start-guides/static-residential-proxies/)。本轮只核对实现合同，不重复采购调研。

普通 SOCKS 链路默认选择供应商允许的 VPS 源 IP 白名单认证，避免在该路径发送 SOCKS 用户名密码。要求 VPS→proxy 保密的策略拒绝这种 transport，改用 HTTPS CONNECT 或受控 WG。网站 HTTPS 内容继续端到端加密，SOCKS/CONNECT 目标元数据仍对代理服务方可见。

SOCKS5 UDP 的代码发 `UDP ASSOCIATE`，收到 `response.Bind` 后直接向它建立 UDP socket；不会固定使用原 TCP 12324 端口，也没有把不同 BND 地址自动规范为服务器 IP 的特殊逻辑。控制 TCP 与 UDP socket 在关闭关联时一起关闭。探针必须核对实际 BND 地址/端口可达、授权与稳定性；收到不可达、零地址或越出预批准集合的 relay 则标记能力失败。禁止通过开放所有 UDP 目的端口修补探针失败。若供应商 relay 集合动态变化，需有可更新的受信清单；首版没有清单就保留 TCP-only。

验证顺序：认证与 CONNECT → 固定出口 IP → SOCKS UDP ASSOCIATE 与 relay → 自控 UDP echo → 用户需要时的 QUIC/STUN → IPv6 → 停控制连接/停代理的失败行为。第三方信誉分只保存时间、数据源与观察值；切换出口由操作者按策略变更，保持每个 cohort 的会话稳定。

源码：[SOCKS5 实际控制与 relay 拨号](https://github.com/SagerNet/sing/blob/5dc452e537bf75c5c51c54c8c4a4be1d19d85c4f/protocol/socks/client.go)、[关联关闭与报文封装](https://github.com/SagerNet/sing/blob/5dc452e537bf75c5c51c54c8c4a4be1d19d85c4f/protocol/socks/packet.go)、[HTTP/SOCKS 字段差异](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/option/simple.go)。

## 5. UDP 路径矩阵：替代前轮更宽泛的建议

这是本轮最终决定，实施计划按本表生成能力，不实现新的逐包策略核心。

| 入口与出口                               | 首版 UDP 决策                | 具体机制                                                                                                          |
| ---------------------------------------- | ---------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| 公开三协议 → VPS 直出                    | 支持客户端正常内层 UDP       | 保留协议标准多目的语义；route 做会话初始检查；宿主最终 OUTPUT 每包阻断私网、metadata、自机目标；helper 只处理 TCP |
| 公开三协议 → 自控 WG 出口                | 支持已部署家族的内层 UDP     | source bind + WG PBR；最终 OUTPUT/FORWARD 的逐包地址 ACL；远端出口执行同样必要目标保护                            |
| 公开三协议 → 商业 SOCKS/CONNECT          | **只开放内层 TCP**           | `network=udp` 的业务在 public route 中 reject；DNS 53 由对应 DoH 接管；HY2 外层 QUIC/UDP 继续承载 TCP 业务        |
| 原生 WG/Tailscale → VPS/自控 WG          | 保留原生 L3 UDP              | nft 按认证源地址逐包授权，不经过连接代理                                                                          |
| 原生 WG/Tailscale → TProxy → 商业代理    | endpoint verified 后支持 UDP | TProxy 使用地址和端口相关 NAT；route 对该 flow 使用 `udp_connect=true`；上游限制为确认过 UDP 的 SOCKS5            |
| AnyTLS UoT/其他公开协议 → 商业多目标 UDP | 本期不发布                   | 如今后需要，先解决每个报文的目标授权；不在本次实现核心扩展                                                        |

为何需要这个范围：sing-box route 在创建 UDP packet connection 时做一次匹配。HY2 服务按客户端提供的 UDP SessionID 建立 `udpConnMap`，后续报文仍可携带各自目的地址；AnyTLS 的 UoT `IsConnect=false` 也读取每个报文的目标。`udp_connect=true` 会让 `ConnectionManager` 建 connected UDP，再通过 `UnbindPacketConn` 的 `WritePacket/WriteTo` 丢弃报文携带的目标参数。它适合已按五元组分开的 TProxy flow；对一个合法多目的 association 全局使用会把报文写向首个目标。

公开协议直出与自控 WG 的 UDP 不承诺按域名分不同出口，也不提供每目的的动态路由切换。一个身份的 UDP 固定在授权 egress cohort 内，公共地址/端口限制由 nft 逐包执行。若未来引入不同设备的不同 UDP 目的 ACL，必须将策略映射到可区分的内核路由域/来源；本期不增加此功能。

对 TCP-only 客户端配置明确显示 UDP 不可用。仅屏蔽 UDP443 会促使部分浏览器尝试 HTTP/2/TCP，但游戏、通话、STUN 等业务不一定有 TCP 后备；因此能力字段与错误直接反映 TCP-only，不宣称自动修复所有应用。

源码：[HY2 SessionID 首次建流](https://github.com/SagerNet/sing-quic/blob/7e0a5869a5f49ed0a685143345dfda0448bbc708/hysteria2/service_packet.go)、[HY2 每报文目标](https://github.com/SagerNet/sing-quic/blob/7e0a5869a5f49ed0a685143345dfda0448bbc708/hysteria2/packet.go)、[AnyTLS UoT 转换保留 metadata.User](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/common/uot/router.go)、[UoT 每报文目标](https://github.com/SagerNet/sing/blob/5dc452e537bf75c5c51c54c8c4a4be1d19d85c4f/common/uot/conn.go)、[udp_connect 的执行位置](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/route/conn.go)、[忽略传入目标的 wrapper](https://github.com/SagerNet/sing/blob/5dc452e537bf75c5c51c54c8c4a4be1d19d85c4f/common/bufio/bind.go)。

## 6. 自控 WireGuard 的 source bind 与失败关闭

`common/dialer/default.go` 分别给 TCP dialer、connected UDP dialer、UDP ListenPacket 设置 `inet4_bind_address` 与 `inet6_bind_address`。设置任一 bind address 会关闭默认自动接口绑定；`network_strategy` 与显式 bind 的组合被拒绝。`bind_interface` 会用 socket control 绑定接口，public 实例不使用它，也不使用 `routing_mark`、`netns` 或 TUN 自动路由。

双栈直接出站示例：

```json
{
  "type": "direct",
  "tag": "out_wg_e1",
  "inet4_bind_address": "10.88.1.2",
  "inet6_bind_address": "fd88:1::2"
}
```

所有经过这个出口的业务 DNS transport 同样 `detour=out_wg_e1`。IPv4-only 出口只设置 v4 bind，同时编译 `ip_version=6 reject`、AAAA 空 NOERROR，以及 `resolve.strategy=ipv4_only`；不能仅靠系统禁用 IPv6 的偶然状态。

采用主机模块统一资源分配：每个 egress `route_slot=1..32`；接口 `wg-eg<slot>`；表 `10100+slot`；本地连接代理源地址规则优先级 `1100+slot`；原生 device `slot=2..254` 的规则优先级 `2000+slot`。源地址与接口地址必须唯一且互不重叠。规则在 Tailscale 常用优先级前执行，默认 local 表优先级 0 保持。

slot=1 的部署命令：

```sh
ip -4 route replace unreachable default metric 32760 table 10101
ip -6 route replace unreachable default metric 32760 table 10101
ip -4 route replace default dev wg-eg1 metric 100 table 10101
ip -6 route replace default dev wg-eg1 metric 100 table 10101
ip -4 rule add pref 1101 from 10.88.1.2/32 lookup 10101
ip -6 rule add pref 1101 from fd88:1::2/128 lookup 10101
```

幂等实现检查现存规则后替换本项目资源，不能每次无条件 `rule add`。unreachable default 在停 WG 时保留。表内已有该终结路由，WG default 消失后查表在该处失败。源地址策略没有 `lookup main` 的后备。

在宿主 OUTPUT、并在通用 established 放行之前生成：

```nft
ip saddr 10.88.1.2 oifname != "wg-eg1" counter drop
ip6 saddr fd88:1::2 oifname != "wg-eg1" counter drop
```

同时对这些连接的最终目的地址应用 private/metadata/self 集合拒绝。原生 peer 转发在 FORWARD 按源地址和 `oifname` 做同样检查。这样删除 source rule、删除 WG default、移除接口、远端停机都使该业务失败。WireGuard outer UDP 由内核从 underlay 发出，不采用 10.88.1.2 源地址；root 配置确切 endpoint 的 underlay 路由，不把 endpoint 捕获进 WG 表。

源码：[实际 IPv4/IPv6 TCP/UDP bind](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/common/dialer/default.go)、[dialer 字段](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/option/outbound.go)。

## 7. 私有 TProxy 的确切配置、权限与兜底

### 7.1 sing-box 实例边界

public、transit、Windows helper、Apple helper 是同一固定 sing-box 程序的不同 systemd 实例与不同 Unix 用户。公开实例不持有 CAP_NET_RAW/NET_ADMIN/SYS_ADMIN。transit 需要 CAP_NET_RAW 来设置 `IP_TRANSPARENT`/`IPV6_TRANSPARENT`，不负责改路由或 nft。规则安装由 root Ansible 角色完成。

transit 配置通过监听 socket 的 TProxy 模式取得原始目的。UDP 回包另建绑定原始目的地址的 transparent socket，因此 CAP_NET_RAW 在整个进程生命周期保留。高端口 15080 不需要 CAP_NET_BIND_SERVICE。systemd 配置 `CapabilityBoundingSet=CAP_NET_RAW`、`AmbientCapabilities=CAP_NET_RAW`、`NoNewPrivileges=yes`、`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`；不给 NET_ADMIN/SYS_ADMIN。系统运行验收必须确认当前发行版与内核支持 nft TPROXY、IPv4/IPv6 transparent socket。

相关源码：[TProxy listener 与回包](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/protocol/redirect/tproxy.go)、[具体 socket options](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/common/redir/tproxy_linux.go)。系统依据：[Linux TProxy](https://www.kernel.org/doc/html/latest/networking/tproxy.html)、[IP_TRANSPARENT capability](https://man7.org/linux/man-pages/man2/IP_TRANSPARENT.2const.html)；本轮浏览引用为 `turn541024872view0`、`turn541024872view1`。

### 7.2 入口与路由字段

IPv4 商业 UDP 已验证时的入口：

```json
{
  "type": "tproxy",
  "tag": "in_tproxy4",
  "listen": "0.0.0.0",
  "listen_port": 15080,
  "network": ["tcp", "udp"],
  "udp_mapping": "address_and_port_dependent",
  "udp_filtering": "address_and_port_dependent",
  "udp_timeout": "2m",
  "udp_nat_max": 4096
}
```

IPv6 使用独立 tag `in_tproxy6`、`listen=::`、`listen_port=15081`，只有该 upstream IPv6 verified 才生成。IPv4 固定 15080。sing 的 `NetworkFromNetAddr()` 仅对 `0.0.0.0` 强制 `tcp4/udp4`，`::` 使用通用网络名并可创建双栈 socket，因此不把这两个 listener 放在同一端口。INPUT 与 route 仍按地址家族、入口 tag 和精确来源限制，不能靠 listener 地址推断上游家族能力。源码：[socket 网络名选择](https://github.com/SagerNet/sing/blob/5dc452e537bf75c5c51c54c8c4a4be1d19d85c4f/common/metadata/network.go)。

`udp_mapping`、`udp_filtering`、`udp_nat_max` 位于 TProxy inbound 对象；`udp_connect` 位于 route action 对象。每个设备使用入口与精确地址同时匹配，不能只信任来自某个 RFC1918 网段。

```json
[
  {
    "inbound": ["in_tproxy4"],
    "source_ip_cidr": ["10.70.0.2/32"],
    "port": [53],
    "action": "hijack-dns"
  },
  { "ip_is_private": true, "action": "reject", "no_drop": true },
  {
    "ip_cidr": ["192.0.2.10/32", "203.0.113.10/32"],
    "action": "reject",
    "no_drop": true
  },
  {
    "inbound": ["in_tproxy4"],
    "source_ip_cidr": ["10.70.0.2/32"],
    "network": "udp",
    "action": "route",
    "outbound": "out_commercial_c1",
    "udp_connect": true
  },
  {
    "inbound": ["in_tproxy4"],
    "source_ip_cidr": ["10.70.0.2/32"],
    "network": "tcp",
    "action": "route",
    "outbound": "out_commercial_c1"
  },
  { "action": "reject", "no_drop": true }
]
```

TProxy 输入是 IP 目的，因此本路径无需通过 SNI sniff 恢复域名再改目标。DNS 规则同样用 inbound+source_ip_cidr 选定独立 DoH cohort，最后 reject。默认不 sniff TLS/QUIC，不记录用户域名。

字段依据：[TProxy schema](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/option/redir.go)、[NAT 枚举](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/option/inbound.go)、[route action schema](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/option/rule_action.go)。

### 7.3 nft、mark 与路由归属

主机模块固定 project mark 高 8 位 `0x01000000/0xff000000`，保留低 24 位，包括 Tailscale 使用的位。TProxy 表 10000、规则优先级 1000；不配置全机默认路由。

```sh
ip -4 rule add pref 1000 fwmark 0x01000000/0xff000000 lookup 10000
ip -4 route replace local 0.0.0.0/0 dev lo table 10000
ip -6 rule add pref 1000 fwmark 0x01000000/0xff000000 lookup 10000
ip -6 route replace local ::/0 dev lo table 10000
```

项目 prerouting chain 的 priority 使用 mangle `-150`。仅跳转指定的 WG/Tailscale 客户接口、且已授权商业中转的精确来源。先处理撤销与反欺骗；53 端口进入 DNS TProxy；之后阻断 private/metadata/self；最后捕获 TCP 与已授权 UDP。核心表达式：

```nft
meta nfproto ipv4 meta l4proto { tcp, udp } tproxy to :15080 meta mark set ((meta mark & 0x00ffffff) | 0x01000000) accept
meta nfproto ipv6 meta l4proto { tcp, udp } tproxy to :15081 meta mark set ((meta mark & 0x00ffffff) | 0x01000000) accept
```

上述表达式必须位于已经按接口、来源、家族筛选的 chain 内，不能直接应用到全机 prerouting。IPv4-only upstream 不生成第二条捕获规则；其 IPv6 来源明确 drop，不留另一套未捕获的转发路径。INPUT 只接受授权接口、来源且携带该 project mark 的透明流量；普通访问宿主 15080/15081 由 INPUT 拒绝。

FORWARD 对商业来源最终 drop，位置在 established accept 之前。TProxy 停止、mark 规则丢失或策略路由缺失时，原始包因此不能走 WAN；不要为方便回退给这些源配置 masquerade 直出。transit OUTPUT 仅允许供应商控制 IP:port、已验证 UDP BND relay IP:port 和回到授权客户接口/地址的响应。DoH 经对应代理连接，不另开本地 53 或直连 resolver 通道。

管理来源与业务出口来源分开建集合。宿主 OUTPUT、Tailscale control/DERP、WireGuard outer endpoint、cloudflared、更新与管理流量不经过这个入口 chain。被商业路由的设备访问 SSH/面板等需求必须在独立管理策略里明确允许，不用 broad `destination private return` 放行。

### 7.4 helper 密钥与逐包规则

Windows/Apple helper 的连接是公共实例主动连接私有 SOCKS socket，使用各 profile 独立随机凭据。秘密只存在 public 与该 helper 的受保护运行配置中；网站/订阅服务不读取它。配置源文件 root:root 0600；systemd `LoadCredential=` 向各服务提供自己的 JSON 与证书材料。不要在 argv、环境变量、日志、订阅、Git 中传播 provider/helper 密码。sing-box JSON 不依赖自造的 `${ENV}` 或 `secret://` 语法，秘密由受限渲染阶段写入实际配置。

public 用户到 cover/helper 的 OUTPUT 例外必须精确到协议、地址、端口；普通代理目标已经在 route 的 resolve+private/self deny 中封锁这些地址。helper 再执行自己的 private/self 目标拒绝，避免将一个私有 socket 变成访问宿主的通道。

helper 在预建 netns 中运行时，namespace 内 OUTPUT 的 socket UID 与宿主 FORWARD 的 veth 路径是两个过滤位置。宿主 FORWARD 不使用 `meta skuid` 识别 helper；以其专属 veth、源地址做逐包 ACL。public/transit 的本地 socket 使用各自独立 UID 的 OUTPUT 规则。自控 WG 的 source/oif guard 也在此层生效。所有 deny 均早于通用 conntrack 放行。

## 8. 编译器、渲染器和失败处理接口

建议把实现收敛在以下文件和纯函数，签名为项目合同：

```python
def compile_identity_bindings(devices: list[Device], revoked: RevocationSet) -> list[AuthBinding]: ...
def compile_egress_cohorts(policies: list[Policy], egresses: list[Egress], capabilities: list[CapabilityResult]) -> list[EgressCohort]: ...
def compile_core_route(bindings: list[AuthBinding], cohorts: list[EgressCohort], forbidden: ForbiddenTargets) -> list[dict]: ...
def compile_transit_route(peers: list[PeerBinding], cohorts: list[EgressCohort], forbidden: ForbiddenTargets) -> list[dict]: ...
def render_dns_transports(cohorts: list[EgressCohort]) -> dict: ...
def render_source_routes(egresses: list[WireGuardEgress], ledger: ResourceLedger) -> RoutePlan: ...
def render_output_guards(plan: RoutePlan, forbidden: ForbiddenTargets) -> NftFragment: ...
def render_runtime_config(plan: InstancePlan, secrets: SecretReader) -> SecretArtifact: ...
```

`AuthBinding` 至少含 `principal_id, device_id, variant_id, auth_name, ingress_tags, egress_cohort_id, credential_refs`。`PeerBinding` 含 `device_id, ingress_interface, source_v4/32, source_v6/128, egress_cohort_id`。`EgressCohort` 含 `id, outbound_tag, dns_tag, policy_id, credential_ref, provider_session_id, ipv4, ipv6, tcp, udp_public, udp_transit`；其中 `commercial.udp_public` 恒 false，`udp_transit` 仅 SOCKS5 verified 时 true。两个能力不能共用一个布尔量。

必须在编译阶段返回带具体配置路径的错误：

| 错误码                                      | 触发条件与动作                                                |
| ------------------------------------------- | ------------------------------------------------------------- |
| `AUTH_NAME_EMPTY` / `AUTH_SECRET_COLLISION` | name 空或同实例凭据重复；停止生成                             |
| `DNS_COHORT_AMBIGUOUS`                      | 同 dns tag 对应多个出口、会话或 resolver；停止生成            |
| `DNS_DETOUR_CYCLE`                          | resolver/endpoint 引导依赖成环；停止生成                      |
| `PROXY_TLS_UNSUPPORTED`                     | SOCKS 配置要求 TLS；提示支持的 HTTPS CONNECT 类型             |
| `COMMERCIAL_PUBLIC_UDP_UNSUPPORTED`         | 公开三协议的商业策略要求 UDP；不发布此能力                    |
| `COMMERCIAL_UDP_UNVERIFIED`                 | transit UDP 未验证 relay/echo 或无防火墙 relay 清单；保留 TCP |
| `IPV6_PATH_INCOMPLETE`                      | 双栈 WG 缺源地址、表、远端路由或 ACL；停止生成双栈            |
| `SOURCE_ROUTE_CONFLICT`                     | slot、地址、表、pref 与 ledger 冲突；停止部署                 |
| `PROTECTED_EGRESS_FALLBACK`                 | 受保护 cohort 含 direct/selector 自动回退；停止生成           |
| `TRANSIT_SOURCE_UNBOUND`                    | 无法将精确源地址绑定到已认证 peer；停止发布 transit           |

运行时 bad password、proxy timeout、resolver timeout、WG no route 均返回连接失败；不要转到其他出口。后台健康检查可以把 cohort 标为 degraded，停止发布新订阅或提示操作者；不按评分自动换 IP，不改已有会话身份。

## 9. 可执行检查和交付切片

本目录提供 `checks/check-core-configs.py`，输入固定 sing-box 的绝对路径，仅运行 `check`，临时生成证书与测试秘密后清理。已在本轮实际执行：

```sh
python3 evidence/checks/check-core-configs.py /absolute/path/to/sing-box
```

结果：三协议+商业 TCP、HTTPS CONNECT TLS、WG 双栈 source bind、TProxy 五元组 UDP、TProxy 两家族分端口配置均通过；SOCKS `tls` 的反例按预期失败，报 `outbounds[0].tls: json: unknown field "tls"`。结果保存为 `checks/core-config-check-results.json`。

当前研究环境 `CapEff=0`，未运行带 TProxy/nft/WG 的宿主实验。下面是实施切片内需执行的具体功能检查，不新增核心研究项目：

1. **配置与身份切片**：两个 Device、各两个 Variant、三协议同时连接；路由日志短期开 debug 核对 auth_name→egress，诊断结束后恢复生产设置 `log.disabled=true` 并清理临时诊断日志；重复密码必须在 compile 阶段报错。AnyTLS TLS 必须由模型强制 enabled；其库允许 plaintext 配置，不能依赖上游检查替项目加密。
2. **DNS/商业 TCP 切片**：自控 SOCKS 测试端记录收到的 CONNECT ATYP；域名经过 DoH 后应为 IP；同名域在两套 resolver 返回不同地址时按 cohort 隔离；混合公网/私网答案全部拒绝；坏密码/停 resolver/停 proxy 均不产生到目标的 WAN 直连 SYN。
3. **撤销切片**：保持 AnyTLS stream、HY2 QUIC session、长 TCP 下载，执行 revoke；确认旧会话终止、旧凭据不能重连、旧订阅失效；回退旧发布仍不能恢复撤销设备。
4. **WG 切片**：分别删除 default、rule、接口地址，检查 `ip route get <受控公网IP> from 10.88.1.2` 与 v6 对应命令；受保护业务失败且 WAN 无其直出，管理路径保持可用。
5. **TProxy 切片**：以具备 root 能力的干净 VM 验证 `nft -c -f`、NET_RAW-only 的两个家族 transparent socket、TCP 与两目标 UDP echo。停止 transit、删除 mark rule 后商业来源不得转发；删除 NET_RAW 后服务启动或透明回包须明确失败。
6. **UDP 切片**：公开 HY2/AnyTLS 到商业出口发送内层 UDP 必须失败而 TCP 正常；TProxy 同一客户端源端口访问两个不同目标，必须创建不同目标会话并各自收到正确 echo；私网/metadata/self 在每包层均拒绝。

每个切片只测试自身核心风险。真实供应商到位后增加该 endpoint 的能力验证，不修改代码绕过失败。逐包商业代理 adapter、公开协议多目标商业 UDP、设备计费与复杂动态流量分流全部记入搁置项，本期不实现。

## 10. 统计接口与隐私范围

稳定版 Clash `GET /connections` 的 JSON 有 upload/download、inbound type/tag、sourceIP、chains，序列化没有 auth_user 字段。通过源公网 IP 归属设备会混淆 NAT 后的多个客户端。因此旧 Mihomo observed_usage collector 不部署到新系统。

新原生 API CLI `sing-box api connection list` 已存在 user/inbound/outbound/total 列，源代码调用 `SubscribeConnections`、`GetUser()`、`GetUplinkTotal()`、`GetDownlinkTotal()`，其用途是活动连接状态。首版不为历史设备用量额外启用 daemon/API 和持久采集，不保存逐域名访问日志。

固定交付：systemd 单元状态、协议 listener/路径探针、命名 nft 计数器、网络接口字节、WG peer transfer 与 latest-handshake、Tailscale 状态。三协议每 Device 的历史总流量从本期功能表删除。管理界面展示这些真实能取得的数据，不把进程总量标签成设备用量。

源码：[Clash connections 序列化](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/experimental/clashapi/connections.go)、[原生 API connection list](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/cmd/sing-box/cmd_api_connection_list.go)。

## 11. 原生 DNS 生命周期与 Tailscale exit-node DNS

### 11.1 本期选择

**只要配置了原生 WG/Tailscale DNS 来源，就启用 private/transit 实例与 53 接管，即使没有商业出口。** DNS 捕获集合包含全部已登记原生 DNS 来源；商业 TCP/UDP 业务捕获集合仅包含商业中转来源。DNS 请求在实例中以入口 tag 加精确源 `/32`、`/128` 选择 DNS cohort，终结 action 为 `hijack-dns`。

Tailscale 默认 exit-node DNS 通过出口节点的 PeerAPI DNS 代理处理，可能在出口节点重新发起宿主查询。为了让本平台在 `tailscale0` 收到可按设备源地址归属的 DNS，首版采用 **显式 Tailnet nameserver**：在 Tailnet DNS 中指定该 VPS 的 Tailscale IP，开启该 nameserver 的 **Use with exit node**，并开启全局 **Override DNS servers**。客户端接受 Tailscale DNS，并选择同一 VPS 为 exit node。客户端本地的 Tailscale DNS 转发可能重建源端口，但到 VPS 的源地址仍是该客户端的 Tailnet IP。

这条方案使用现有 Tailscale 设置，不修改 tailscaled。官方 DNS 文档更新于 2026-11-09，明确提供 exit-node nameserver override；Pi-hole 官方部署指南同时要求 DNS 服务器自身关闭 `accept-dns`，避免使用自己的 Tailnet DNS。依据：[DNS settings](https://tailscale.com/docs/reference/dns-in-tailscale)、[自托管 Tailnet DNS](https://tailscale.com/docs/solutions/block-ads-all-devices-anywhere-using-raspberry-pi)。本轮浏览引用为 `turn735934118view0`、`turn735934118view1`。

### 11.2 固定配置步骤

1. 在本节点保留独立可用的宿主 resolver，用于 Tailscale 控制面、系统更新和管理引导。它不指向 `100.100.100.100`、本机 Tailnet 地址或 private/transit 的业务 DNS 入口。VPS 执行：

   ```sh
   sudo tailscale set --accept-dns=false --advertise-exit-node=true
   ```

2. 在 Tailnet 管理页 DNS → Nameservers → Add nameserver → Custom，输入本 VPS 的 Tailnet IPv4（例：`100.64.0.10`）。将它设为 global nameserver，不填域名范围；开启它的 **Use with exit node**。开启 **Override DNS servers**。本期仅配置这一个业务 DNS 入口，不添加公共 resolver 作为后备；第二个 DNS 入口只有在实现同样的源身份、出口策略时才能加入。

3. 保持 MagicDNS 可用。Tailnet 内部名称可由客户端本地 MagicDNS 回答；公网业务域名走上述 nameserver。客户端执行：

   ```sh
   tailscale set --accept-dns=true --exit-node=100.64.0.10 --exit-node-allow-lan-access=false
   ```

   Windows/iPhone 对应设置为启用 Tailscale DNS、选中该 exit node、关闭 LAN access。不把客户端的 `accept-dns` 也设为 false。

4. 在现有 Tailnet grants 中，追加已登记 DNS 客户端到本节点的 **TCP53 与 UDP53** 权限。例如：

   ```json
   {
     "src": ["group:exit-users"],
     "dst": ["tag:vps-gateway"],
     "ip": ["tcp:53", "udp:53"]
   }
   ```

   使用 exit node 的 `autogroup:internet` grant 继续单独管理。允许互联网出口不会替代这条 DNS 服务授权。宿主 nft 在已认证源的 53 接管后才执行 private/self deny；INPUT 接受带 project mark 的受管 DNS 流量，不对公网开放 53。

5. `private/transit` 的 systemd 依赖只依据 `native_dns_peers` 或商业透明中转使用情况判断。停用最后一个商业出口时，只删除商业业务捕获与供应商出站；只要原生 DNS 来源还在，保留 DNS listener、DNS 规则、source→cohort 映射及所需 DoH 出站。普通 native direct/WG 业务继续由内核转发，不被 DNS-only 实例捕获。

### 11.3 实现证据与范围

本轮窄核对使用当前稳定 Tailscale **v1.104.7**，固定提交 **`cbc74fe48ef1b1649f69a4d9a602319427e25102`**：

- `dnsConfigForNetmap()` 在配置 exit node 时先筛选 `UseWithExitNode` 的全局 resolver；集合非空时使用它们，集合为空才填 exit-node PeerAPI DoH URL。[node_backend.go](https://github.com/tailscale/tailscale/blob/cbc74fe48ef1b1649f69a4d9a602319427e25102/ipn/ipnlocal/node_backend.go)
- 数字地址由 `Resolver.IPPort()` 转成 53 端口；`UseWithExitNode` 是明确的控制面字段。[dnstype.go](https://github.com/tailscale/tailscale/blob/cbc74fe48ef1b1649f69a4d9a602319427e25102/types/dnstype/dnstype.go)
- DNS forwarder 对数字 nameserver 使用普通 UDP/TCP 路径，对 `http://` resolver 才使用 PeerAPI HTTP client。[forwarder.go](https://github.com/tailscale/tailscale/blob/cbc74fe48ef1b1649f69a4d9a602319427e25102/net/dns/resolver/forwarder.go)

**首版限定同一个受管 Tailnet 业务 DNS 入口与 exit gateway。** 全局 nameserver 不会随着客户端选择另一台 exit node 自动更换；允许自由切换多台 exit 会造成 DNS 与业务出口策略错配，因此该组合不发布。全局 DNS 还影响未使用 exit node 的 Tailnet 客户端：这些客户端必须登记 DNS 策略并获得 53 权限；不纳入本平台 DNS 管理的客户端明确关闭自己的 `accept-dns`。不能在既有 Tailnet 中盲目打开全局 override 而忽略这些设备。

### 11.4 发布验收

在 Windows/iPhone 的目标客户端版本上分别进行一次冷缓存系统解析和 UDP/TCP53 查询。在 VPS 上观察 `tailscale0`，应看到客户端自身 `100.x` 或 Tailnet IPv6 来源到本 VPS 的 53 端口，再由 private/transit 归入该设备的 DNS cohort。测试域名使用受控唯一名称，避免缓存掩盖路径。

- 两个客户端分配不同 cohort，解析同一受控域名返回各自预期答案；核对其后业务连接走对应出口。
- 让受控 DNS 服务返回 `TC=1` 的截断响应，验证客户端采用 TCP53 后备；另外执行显式 TCP53 查询，确认该通路可用。再同时阻断 UDP53 与 TCP53，确认业务 DNS 失败，且没有出口节点 PeerAPI、宿主 resolver 或公共后备旁路。单纯 UDP 超时后的客户端行为不作为必须自动转 TCP 的验收条件。
- 停 private/transit，已登记原生客户端的 DNS 失败；VPS 自身控制面与宿主 DNS 继续可用。
- 在没有任何 commercial egress 的 native-direct-only 清单中执行同样检查，确认 DNS 实例仍运行。

当前只完成文档与固定源码核对，未在真实 Tailnet 上运行。若某个实际客户端版本不能通过上述源地址及失败路径检查，该客户端的 Tailscale→受保护出口组合不发布，改用已验证的原生 WireGuard；不以 tailscaled 宿主直连解析作为隐式补救。
