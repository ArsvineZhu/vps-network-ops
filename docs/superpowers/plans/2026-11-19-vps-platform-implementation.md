# VPS Network Ops 实施计划

依据：同包 `vps-platform-spec.md`。目标仓库：`ArsvineZhu/vps-network-ops`，参考提交 `3b1212f6bf7dfb85d6efce9999f16290f5d0aabf`。在现有仓库的新工作分支重写当前产品，保留 `vps-network-ops` / `vps_ops` / `vps-ops`，不创建新远端仓库，不部署到现有生产机器。

本计划分八个阶段、十八个实质任务。任务包含路径、输入输出和完成行为；命令用于实现后验证相关风险。无需逐行TDD、逐任务提交或额外审批流程。平台和协议决定已经写入Spec，实现者完成剩余工程工作，不重新选择数据库、Web服务、部署框架或旧格式兼容方案。

## 依赖与交付节奏

阶段1建立唯一模型/身份与纯编译；阶段2交付可管理Host；阶段3接通三协议/cover；阶段4形成可日用订阅和原生VPN；阶段5商业TCP；阶段6完整中转；阶段7可选TCP与MTU；阶段8运维和迁机。阶段7不阻塞基础日用。

以下命令从仓库根运行。`W`是操作者实际工作区，`NODE`是其逻辑节点，真实值由命令参数传入，不写入公开fixture。网络验收使用新建测试VM；单元fixture全部是假凭据和文档网段。

## 阶段一：源头整理、类型与纯编译

### 任务1：保留产品身份，建立新代码和依赖入口

**文件**：修改pyproject.toml、uv.lock、Makefile、README.md、INDEX.md；新建artifacts.lock.yaml、ansible/ansible.cfg、examples/和Spec定义的模块目录。保留AGENTS、许可证和通用工具配置。

**输入**：固定SHA仓库、Spec第2/14节；**输出**：可安装的vps-ops入口、锁定控制端依赖、两架构第三方制品表和测试布局。

控制端Python3.14；ansible-core2.22.0、Pydantic2.14.3、PyYAML6.0.3、cryptography50.0.2固定，uv.lock记录传递依赖。目标node模块独立Python3.12 stdlib打包，不引入Ansible/Pydantic。sing-box1.14.4、Caddy2.11.9、acme.sh3.1.6锁官方制品URL/SHA256；Tailscale/cloudflared/restic锁当时官方稳定制品，缺锁拒绝apply。先移除旧命令注册，避免新旧入口同时暴露；后续任务按职责提取旧纯函数。

**验收**：`uv sync --locked --python 3.14`成功；`uv run vps-ops --help`只列Spec命令；`uv run python -m compileall src/vps_ops`成功。在Python3.12执行node模块的导入/参数测试，不把控制端依赖安装到该环境。

### 任务2：工作区、Vault与唯一身份写入口

**文件**：models.py、workspace.py、identity.py、files.py、cli.py；tests/test_models.py、test_identity.py；examples/secrets.example.yaml。

**输入**：Fleet、SecretsCatalog、AddDeviceRequest、现有catalog；**输出**：WorkspaceSnapshot、IdentityMutation、新密文Vault和待发送RevocationEvent。接口采用Spec第12.1节。

实现extra=forbid、slug/UUID/地址/端口验证、引用完整性。一个Vault保存Principal/Device及秘密，flock后用专用私有serializer提取SecretStr真实值，加密临时文件fsync→replace→目录fsync；CLI采用公开投影，VLESS UUID同密码/token都不输出。Device.slot按节点2..254单调分配不复用，创建无OS；凭据变体按授权生成，同变体三协议name一致。kind=relay只生成WG材料，公共入口关闭时不要求REALITY/DNS token。renderer不造秘密。删除旧server writer和pending旁路。WG/TS绑定只首次或同值幂等，改binding须新Device。RevocationEvent区分device和subscription_token；rotate-token同Vault事务写新token、旧token事件及epoch。

**验收**：

```sh
uv run pytest tests/test_models.py tests/test_identity.py
```

必须包含`test_device_add_requires_no_os_and_assigns_unique_binding`、`test_duplicate_name_does_not_consume_slot`、`test_token_rotation_preserves_protocol_credentials`、`test_vault_atomic_write_survives_interrupted_replace`、`test_revocation_union_never_reactivates_device`、`test_vault_round_trip_preserves_real_secrets_and_public_views_hide_them`、`test_native_binding_is_first_registration_or_idempotent`。断言独立身份、失败不消耗地址、原始UUID/密码/token加解密一致且普通输出不泄漏，不复制依赖内部测试。

### 任务3：路径、能力与资源编译

**文件**：compile.py、models.py、render/network.py；examples/{host-only,direct-egress,wg-relay,commercial-relay}.yaml；tests/test_compile.py。

**输入**：WorkspaceSnapshot、node_id、NodeFacts、CapabilityResult元组；**输出**：CompiledNode，包含ResolvedPath、ExposureSpec、服务依赖、路由计划和Device index。

固定direct/wireguard/commercial判别类型，计算TCP起点、UDP/IPv6、DNS cohort和链路加密。资源按Spec分配，拒绝端口、网段、mark、table、pref冲突。commercial未验证UDP/IPv6关闭；公开三协议commercial内层UDP固定reject；SOCKS TLS配置直接报错。解析规则顺序和fail-closed出口集中生成，renderer不重做授权判断。

**验收**：`uv run pytest tests/test_compile.py`。测试`test_compile_is_deterministic_and_does_not_mutate_catalog`、`test_commercial_has_no_direct_fallback`、`test_profiles_only_authorized_for_direct`、`test_source_route_slots_do_not_overlap_tailscale`、`test_invalid_capability_and_listener_conflicts_are_rejected`。四个示例都产生可读plan，已授权参数组合保持一致。

## 阶段二：主机底座与可恢复应用

本阶段先完成任务4和5的代码与纯检查。任务4任何真实SSH/nft变更都必须经过任务5已armed的本机事务；随后再执行本阶段VM验收，不能按编号先裸改测试VM网络。

### 任务4：跨发行版Host、SSH、nft和同机服务

**文件**：ansible/roles/{base,access,packages,network}/tasks/main.yaml及templates；render/network.py、render/systemd.py、transport.py、node/kernel.py；tests/integration/test_host.py。

**输入**：NodeSpec、NodeFacts、ExposureSpec、NetworkPlan；**输出**：管理员、系统包、项目自有表/规则、受管服务账号、主机状态收据。

检测三OS和架构、cloud-init、主网卡/MTU、CPU/cgroup/kernel能力；不改云网络来源。SSH使用工作区known_hosts，创建vps-admin并验证新连接/sudo后再禁root和密码。INPUT默认drop；FORWARD policy=accept，只约束项目源/出口；OUTPUT对service UID与绑定源约束。保留必要ICMP/IPv6。删除UFW依赖和直接插ufw-user-forward逻辑。Tailscale表不动。Docker选用时实现Spec的单jump/自有DOCKER-USER子链和daemon参数；默认rootless/loopback。

**验收**：

```sh
uv run pytest tests/integration/test_host.py --inventory tests/vm/inventory.yaml
```

测试`test_clean_host_bootstrap_preserves_management`、`test_input_policy_and_service_exposure`、`test_docker_restart_preserves_tunnel_forwarding`、`test_other_tables_are_preserved`。新VM外部扫描只见声明端口；网站用户不能读订阅和proxy秘密；重复apply没有无谓服务重启。

### 任务5：ReleaseDeviceIndex、节点事务与300秒回滚

**文件**：node/transaction.py、node/kernel.py、files.py、operations.py；ansible/roles/services/templates/vps-recover.{service,timer}.j2；tests/test_transactions.py、tests/integration/test_revoke.py。

**输入**：ReleaseBundle、RevocationLedger、pending状态；**输出**：经过过滤的发布、OperationResult和持久收据。实现sanitize_release(bundle,ledger)纯函数，按Spec索引处理users、auth_user规则、Caddy@id、WG模型和源映射。

节点helper使用固定子命令和受管路径；不会执行manifest中的任意命令。prepare锁外，activate/confirm/revoke/rollback/证书安装同节点flock。stage epoch必须等于ledger，pending期间只允许撤销/确认/回滚，第二apply busy。提交前300秒timer已armed，开机recovery处理pending。首次回退恢复原管理配置；普通回退先过滤最新撤销。坏index/坏旧release停止受保护核心并恢复管理。

**验收**：

```sh
uv run pytest tests/test_transactions.py
uv run pytest tests/integration/test_revoke.py -k 'rollback or concurrent or offline' --inventory tests/vm/inventory.yaml
```

必须包含`test_pending_apply_revoke_then_rollback_never_restores_device`、`test_token_rotation_rollback_keeps_old_url_dead_and_protocol_valid`、`test_stale_security_epoch_rejects_activation`、`test_unknown_release_index_fails_closed`、`test_offline_revoke_returns_persisted_pending`。VM故意不confirm，300秒后新SSH session恢复；不以Ansible rescue代替失联用例。

## 阶段三：核心协议、证书与cover

任务6先验证纯生成与config check；真实三协议请求等任务7的证书、cover和监听闭环后一起执行，不把缺少origin的失败当作协议不可用。

### 任务6：同一sing-box核心与DNS/ACL生成

**文件**：render/singbox.py、artifacts.py、ansible/roles/services/；tests/test_render.py、tests/integration/test_protocols.py。

**输入**：CompiledNode及其秘密子集；**输出**：public/transit/helper各自JSON、systemd单元和校验结果。

public仅NET_BIND_SERVICE、log.disabled=true。三协议users.name必须非空并由binding映射到唯一policy；未知身份最终reject。双栈每协议只一个::监听，IPv4-only用0.0.0.0。DNS每cohort独立tag与固定detour，删除independent_cache；显式resolve后检查私网/metadata/自机/管理和上游地址，IPv4-only抑制AAAA。生产使用Spec的UDP矩阵。

**验收**：

```sh
uv run pytest tests/test_render.py
python3 docs/superpowers/evidence/checks/check-core-configs.py build/tools/sing-box
uv run pytest tests/integration/test_protocols.py --inventory tests/vm/inventory.yaml
```

5个配置正例return0、SOCKS TLS负例return非零。网络测试用有效/错误认证和字面私网、域名解析私网、多个DNS出口、IPv6旁路；真实请求从期望出口完成，代理配置无公共管理API。

### 任务7：ACME、三个Caddy实例与网站

**文件**：render/web.py、node/certificates.py、ansible/roles/certificates/、roles/services/；system/cover/index.html；tests/integration/test_protocols.py与test_host.py。

**输入**：域名、certificate ID、Cloudflare zone token、Caddy站点模型；**输出**：两个独立证书目录、cover/sub/web单元、可选cloudflared。

acme.sh3.1.6 DNS-01命令与目录采用Spec；vps-acme私有account.conf持token，续期hook受节点锁保护。cover H1/H2真实TLS1.3和HTTP origin同内容，关闭自动H3/80/内部Alt-Svc；HY2独占UDP443。Caddy管理端点为三个独立Unix socket，reload使用对应address；权限组不能互读秘密。网站Tunnel只连8080。

**验收**：测试`test_cover_tls13_h2_and_hy2_h3_are_consistent`、`test_caddy_instances_have_private_distinct_admin_sockets`、`test_certificate_renewal_preserves_old_cert_on_failure`、`test_web_user_cannot_read_subscription_or_proxy_secrets`。检查ss监听无意外80/2019/UDP10443；真实客户端分别通过REALITY和HY2请求。

## 阶段四：身份订阅与原生VPN

### 任务8：静态Caddy分发、Mihomo和Shadowrocket输出

**文件**：render/{web,mihomo,uri,subscription_policy}.py、identity.py、cli.py；tests/test_subscription_dispatch.py、tests/fixtures/{ua,uri}/；rules/。

**输入**：Device、授权binding、ResolvedPath、ClientRenderHint；**输出**：最多18份静态文件和精确token Caddy route，无运行时Web应用。

实现format和profile白名单、UA优先级、unknown neutral/native、显式未授权404、GET/HEAD、no-store、无URI日志。外部path token只进route和Vault，磁盘按device ID。Mihomo完整YAML，TUN只按显式规则配置；Shadowrocket标准Base64三URI，编码/字段按Spec，不能把节点URI当完整规则配置。构建规则源快照，取消任意HTTP规则反代。默认输出同一profile三协议节点。

**验收**：`uv run pytest tests/test_subscription_dispatch.py`启动真实Caddy；测试`test_explicit_profile_and_ua_are_independent`、`test_unknown_ua_uses_neutral_native`、`test_subscription_never_exposes_unauthorized_binding`、`test_uri_round_trip_ipv6_unicode_and_auth_punctuation`、`test_revoked_route_and_internal_paths_are_not_served`。iPhone实装Shadowrocket和Windows Mihomo各导入一次并连通三协议；不以YAML/URI可解析代替导入。

### 任务9：原生WireGuard与Tailscale身份接入

**文件**：render/network.py、identity.py、probes.py、node/kernel.py；ansible/roles/network/；tests/integration/test_clients.py。

**输入**：Device.slot、peer公钥/可选私钥、隧道池、Tailscale登记源和grants；**输出**：内核wg-clients、精确peer、单独conf/QR、tailscaled参数和pending_external状态。

原生WG只有native，不为Windows/Apple发三套peer；导出DNS为接口.1/::1。首次登记可代生成或导入公钥，后续仅同值幂等。存在原生WG/TS授权源即启已有transit的DNS-only入口，15080/15081、mark/table10000只捕获其53；source选cohort后先hijack，普通私网deny在后，FORWARD禁止原生53旁路。Tailscale kernel mode、accept-routes=false、宿主accept-dns=false；首版一个受管exit/DNS gateway。Tailnet唯一global nameserver为其数字Tailnet IP，Use with exit node/Override DNS开启；client accept-dns=true，53 grants到位，其他tailnet客户端登记或退出全局DNS。外部步骤未完pending_external。宿主resolver独立，迁机不复制tailscaled.state。

**验收**：`uv run pytest tests/integration/test_clients.py --inventory tests/vm/inventory.yaml`。测试`test_native_wg_imported_public_key_has_no_server_private_key_copy`、`test_peer_source_spoofing_and_lateral_access_are_blocked`、`test_tailscale_pending_approval_is_not_ready`、`test_native_dns_uses_source_egress_without_host_capture`。真实Windows/iPhone看到正确Tailnet源；用受控TC=1响应和显式TCP查询验证TCP53；UDP/TCP53均阻断时无PeerAPI/宿主/公共DNS旁路。

## 阶段五：商业TCP与能力探针

### 任务10：固定商业出口、DNS同路、endpoint能力

**文件**：compile.py、render/singbox.py、probes.py、examples/commercial-relay.yaml；tests/integration/test_routes.py。

**输入**：CommercialEgress、secret_ref、CapabilityResult、policy；**输出**：SOCKS5/HTTP/HTTPS CONNECT出站、独立DNS cohort、精确失败状态和能力记录。

普通SOCKS无TLS字段；HTTPS CONNECT校验证书。source-IP认证不生成username/password；要求加密的policy拒绝普通SOCKS/HTTP。固定/sticky session不自动换IP，session改变更新DNS tag。公共三协议commercial内层UDP reject；用户TCP按出口解析、解析后IP ACL再向上游发送IP。probe先用自有受控代理，真实供应商仅在已有凭据后验证，不采购。

**验收**：`uv run pytest tests/integration/test_routes.py -k commercial --inventory tests/vm/inventory.yaml`。断言固定出口、错误密码关闭、DNS停机关闭、AAAA/IPv6字面拒绝、无VPS裸直出、元数据域名拒绝、公开HY2承载TCP可用但内层UDP拒绝。capability绑定endpoint digest，未测能力不编译开放。

## 阶段六：受控WG与透明商业中转

### 任务11：内核WG上游和source PBR

**文件**：render/network.py、render/singbox.py、node/kernel.py、examples/wg-relay.yaml；tests/integration/test_routes.py。

**输入**：WGEgress的peer_node_id/peer_device_id、关联远端Node及relay Device、secret_ref、route_slot和两端Facts；**输出**：入口wg-egN与PBR/源SNAT、远端wg-clients的精确peer及WAN forward/NAT。

完整两节点wg-relay.yaml和对应Vault为本任务输入。endpoint/server公钥/link地址从远端Node/peer派生，验证入口私钥对应远端peer公钥；relay Device无订阅/协议凭据。入口仅在wg-egN上将授权原生源SNAT成link地址；远端只接收该/32、/128并NAT到WAN，TCP端点保留。先部署确认远端，再启入口。PBR表metric100工作default、32760永久unreachable；OUTPUT/FORWARD约束先于ct established。proxy双栈都bind，外层endpoint走underlay。

**验收**：`uv run pytest tests/integration/test_routes.py -k wireguard --inventory tests/vm/inventory.yaml`。`test_wg_route_failures_do_not_use_main`逐一删rule/route/address/interface；另测远端停机、缺peer、缺NAT。业务失败、WAN无旁路、管理/网站正常；原生抓包确认TCP端点/选项保留，出口为远端。纯WG远端无CF或REALITY材料也能部署。

### 任务12：受限TProxy与商业UDP

**文件**：render/singbox.py、render/network.py、node/kernel.py、probes.py；tests/integration/test_routes.py。

**输入**：已登记WG/TS源、commercial能力、私有入口配置；**输出**：vps-transit、IPv4 15080/IPv6 15081、0x01000000 mark/table10000及受限FORWARD。

在任务9已有transit DNS路径上，仅为commercial源增加业务捕获；不捕获host OUTPUT、管理、Tailscale控制、endpoint和网站。NET_RAW仅私有进程。UDP使用address_and_port_dependent mapping/filtering和终结route udp_connect=true，仅verified SOCKS5 relay开放。删除最后一个commercial仍保留原生DNS。未验证就TCP-only，不扩大UDP放行。

**验收**：`uv run pytest tests/integration/test_routes.py -k tproxy --inventory tests/vm/inventory.yaml`。测试`test_tproxy_stops_without_wan_bypass`、`test_udp_destinations_have_separate_associations`、`test_unapproved_udp_relay_is_rejected`、`test_host_management_is_not_captured`。两目的UDP echo分别正确返回，私网目标被拒；停止transit/删mark/local route仍关闭业务。

### 任务13：把撤销、核心更新和失败恢复接到真实路径

**文件**：operations.py、node/transaction.py、identity.py；tests/integration/test_revoke.py。

**输入**：当前活动release、更新目标binary、撤销事件和pending事务；**输出**：受控restart后的OperationResult及无旧授权的恢复release。

device revoke停止并重启受影响public/transit，移除WGpeer、conntrack和tokenroute。零活动设备时不留匿名代理listener。stage过旧epoch拒绝；rollback从旧index结构化删除当前已撤销身份。公开核心无可用精确用户断连API假设。更新只切锁定版本，不从网络自动发现latest。

**验收**：`uv run pytest tests/integration/test_revoke.py --inventory tests/vm/inventory.yaml`。长连接在撤销完成时已断；其他设备重新连接可用；revoke期间升级失败/回退都不复活旧凭据；离线exit4，节点恢复后sync/apply为exit0。此任务复用任务5的纯状态验证，不重复发明第二事务层。

## 阶段七：有限TCP外观与MTU

### 任务14：收紧现有NFQUEUE并加入两个共享helper

**文件**：system/tcpfp/mirage-syn/{rewrite,run_linux,config}.go及有效测试；render/network.py、render/singbox.py、ansible/roles/network/。

**输入**：已授权direct profile、内核生成的初始SYN；**输出**：符合限制的选项排序/padding或原样旁路，聚合原因计数。

保留parser/checksum/readiness；删除Windows剥离TS，复杂输入旁路，WS/window/TS值不伪造。Windows/Apple policy固定IPv4-only，native可双栈。两个vps-syn-<profile> consumer用同binary，分别进入对应netns，Type=notify、NET_ADMIN、queue4949；vps-capture-<profile>固定oneshot正常等READY后挂queue bypass，再启动无cap SOCKS helper。运行期consumer崩溃走bypass/fail-open并标degraded，不以BindsTo杀helper；helper失败阻断profile。删除生产eBPF，不改原生L3。

**验收**：

```sh
cd system/tcpfp/mirage-syn
go test ./...
```

保留并修正TestProfiles/TestOptionBoundaries/FuzzRewrite，新增TestWindowsTimestampPassThrough、TestExtendedSynPassThrough。VM检查native/Windows/Apple真实目标请求、队列失败、checksum、重传与p95/CPU。可选功能收益不足时缩小profile支持范围，成熟数据面继续交付。

### 任务15：WG MTU计算、MSS收紧与路径诊断

**文件**：compile.py、render/network.py、probes.py；tests/test_mtu.py、tests/integration/test_routes.py。

**输入**：endpoint外层route MTU、地址族、显式cap、IPv6策略；**输出**：确定接口MTU/MSS上限、诊断结果。

auto按Spec减60/80再取1400上限，不把1420当未测默认；低于IPv6 1280时报错并要求显式IPv4-only，不静默生成非法接口。MSS只减不增，保留更小客户端值，TS MTU不改。诊断同时报告UDP路径、丢包、CPU与keepalive，不输出单一“RTT优化成功”。

**验收**：`uv run pytest tests/test_mtu.py`及`test_wg_pmtu_under_loss_and_small_underlay`。给WAN1500/v4→1400、WAN1500/v6→1400、WAN1280/v6→1200+IPv6配置拒绝、显式cap更小、已有MSS更小的独立用例；真实VM传输大对象无黑洞。

## 阶段八：运维、备份、迁机与交付

### 任务16：健康、隐私日志与受控更新

**文件**：probes.py、operations.py、output.py、ansible/roles/maintenance/；tests/test_operations.py。

**输入**：部署收据、systemd/nft/WG/interface信息、路径探针；**输出**：status JSON/中文输出、维护动作、限时诊断目录。

生产log.disabled=true；订阅不记URI。系统安全更新自动，默认不自动重启；启用窗口后只有无pending且可恢复时重启。diagnose显式10分钟，最大60分钟，到期关闭核心日志并删除节点临时材料。只保留当前承诺计数，不迁入Mihomo逐设备collector/SQLite。信誉观测附source/time/scope/params，不自动换出口。

**验收**：`uv run pytest tests/test_operations.py`；`test_diagnostic_expiry_restores_private_logging`、`test_health_does_not_log_credentials_or_destinations`、`test_reboot_waits_for_pending_transaction`。VM受控更新失败可退回已过滤旧release；status如实区分应用/外部批准/离线。

### 任务17：加密备份与异机重建

**文件**：operations.py、ansible/roles/backup/、docs/OPERATIONS.md；tests/integration/test_host.py。

**输入**：工作区、Restic配置、网站声明数据和迁机target；**输出**：可恢复snapshot、prepare/cutover/retire收据、DNS/allowlist变更结果。

备份Vault、ledger、ACME私密账户与必要数据，7日/4周/6月保留。restore到新目录并合并撤销。move保留逻辑node_id和必要协议密钥，新SSHhostkey、新TS identity，先加新上游IP和新TS53 grants，部署验证后输出精确FQDN记录供操作者切换并verify；本期不自动调用业务DNS/供应商后台。受管TS gateway还需更新global nameserver并确认客户端DNS到新节点，随后WG重连并撤旧。外部动作未完成pending_external，不伪报已修改。

**验收**：在第二台新VM执行一次`backup restore`和完整move，验证网站数据、三协议、原生WG、固定上游和订阅。`test_restore_unions_revocations`、`test_migration_uses_new_host_and_tailscale_identity`、`test_cutover_failure_preserves_old_endpoint`。不复制旧网卡、machine-id、旧tailscaled.state。

### 任务18：删除被替代结构，完成真实平台验收和使用文档

**文件**：Spec第14.3节的旧路径；README、INDEX、docs/{ARCHITECTURE,DEPLOYMENT,OPERATIONS,DEVELOPMENT}.md；tests/vm/inventory.example.yaml、tests/integration/。

**输入**：全部已交付模块和受支持客户端版本；**输出**：一个产品、一个身份入口、可从新机执行的文档和实际验收结果。

删除旧Mihomo服务、UFW耦合、旧member/pending、server registry writer、rtt布尔、按OS成员和专属测试。保留复制代码的许可证。Ubuntu24/Ubuntu26/Debian13各一台干净VM完成bootstrap、repeat apply、重启、断网回滚；amd64/arm64各至少一条完整数据路径，客户端Windows/iPhone与原生WG真实导入。记录安装的客户端精确版本、已通过格式和UDP范围；未通过功能保持禁用，不能只更新README为支持。

**相关命令**：

```sh
uv run ruff check src tests
uv run basedpyright
uv run pytest tests/test_models.py tests/test_identity.py tests/test_compile.py tests/test_render.py tests/test_subscription_dispatch.py tests/test_transactions.py tests/test_mtu.py tests/test_operations.py
uv run pytest tests/integration --inventory tests/vm/inventory.yaml
```

整体运行一次用于最终集成；之后只为具体失败重跑相关用例。网络测试没有权限时明确skip，不能把skip算通过。用户工作区、Vault、证书、token和真实endpoint不提交仓库。

## 验收环境与fixture合同

`tests/vm/inventory.yaml`由操作者提供Linux测试VM SSH地址、hostkey和测试专用密钥，文件被gitignore。实现pytest `--inventory`参数，所有网络测试仅操作inventory中显式标记`purpose: integration-test`的节点；缺inventory时skip并给原因，不能扫描默认网络发现主机。

fixtures必须包含：native-only与三profile两设备、完整Vault假数据、已撤销Device、pending旧epoch、被撤销token的旧release、IPv4/双栈WG、TCP-only商业出口、已验证固定relay的SOCKS测试端点、UA及URI特殊字符、SYN安全旁路、多个MTU场景。reference中提供可以复制的基础数据；产生临时CA/测试私钥的代码只在临时目录运行并结束清理。

各测试断言用户行为和独立失败：不越权、不泄漏出口、离线状态准确、管理可恢复、真实客户端能用。最终交付不要求新常驻协调器、动态订阅后端、额外数据库或生产实验平台。
