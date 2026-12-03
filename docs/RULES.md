# 订阅规则与分组

VPS-OPS 为 Mihomo 和小火箭共享服务域名、登录、支付及校园策略。Mihomo 使用 MRS、YAML 或文本，小火箭使用原生文本列表。规则资产由 VPS 发布，在仓库锁文件固定上游提交及 SHA-256。

## 出口选择

| 分组                           | 匹配范围与默认出口                                                                        |
| ------------------------------ | ----------------------------------------------------------------------------------------- |
| `Account-Exit`                 | OpenAI、Claude、Gemini、AI、Google、Verification 和 Payments 的共同默认出口，初始为 Proxy |
| `Verification`                 | Google、Microsoft、Apple 登录以及 Cloudflare Challenge、Arkose、WorkOS 等共享验证主机     |
| `Payments`                     | Stripe 和 PayPal 等支付流程，默认跟随 Account-Exit                                        |
| `Video`                        | YouTube 页面、API、图片、视频 CDN，以及 Netflix、Disney、哔哩哔哩，先于 Google 匹配       |
| `Domestic-Apps`                | 微信、抖音、小红书、百度、网易云音乐、京东、阿里系、美团、腾讯视频的维护列表              |
| `Domestic`                     | 其余大陆域名及地理地址底表                                                                |
| `Social`、`Shopping`、`Crypto` | 社交、购物与加密资产服务，各自可选出口                                                    |
| `Campus`                       | 系统联网探针及登记的校园域名，默认 DIRECT，可手选 Proxy                                   |
| `Proxy`、`Realtime-UDP`        | 未归类流量及未提前分类的 UDP/443，走 VPS 业务入口                                         |

登录、验证和支付主机先于通用站点规则。普通规则模式的未知流量走 Proxy。手动把高价值组切到其他出口以后，未知域名仍由 Proxy 处理。需要让整个浏览器会话连同未知依赖都固定到一个出口时，用客户端全局模式选定该出口，完成后回到配置分流。Mihomo 使用「全局」模式，小火箭使用「全局路由 → 代理」。同一会话中保持出口固定，账号验证结果仍由服务方决定。

## 应用规则

- `Education` 涵盖 WE Learn、学习通、企业微信、趣智校园、步道乐跑、中青校园、知到和 PU 口袋校园。学校自己的登录和门户归 Campus。
- `Domestic-Life` 涵盖支付宝、农行、中行、中国移动、铁路 12306、交管 12123 和 QQ 邮箱。PayPal 仍在 Payments。
- `Domestic-Games` 涵盖鹰角通行证、明日方舟、云·终末地、森空岛、米哈游、云·绝区零和小黑盒。Steam 继续走 Games。
- `Remote` 接收 RustDesk 公共服务和网易 UU 远程域名。自建中继及对端 P2P IP 由实际配置决定。
- `Pixiv` 合并账号、API 与图片域名。JMComic 的已审定网页、API、图床与引导主机匹配 `JMComic`，默认允许直连。共享云厂商只匹配已核对的应用主机。
- `Travel` 覆盖高德、携程、滴滴和顺丰。`Domestic-Office` 覆盖 WPS、飞书、钉钉和文叔叔。
- `Domestic-AI` 覆盖 DeepSeek、Kimi、豆包、通义、元宝等产品和 API。`Domestic-Video` 覆盖爱奇艺、优酷、斗鱼和虎牙。
- `Storage` 处理 Google Drive、Dropbox 和 OneDrive，优先于整组 Google 和 Microsoft。
- Video 包含 Prime Video、Apple TV、Twitch、Hulu、DAZN、Niconico、ABEMA 和巴哈姆特。Communication 包含 LINE 和 Signal，Social 包含 Reddit 和 Bluesky。

Mihomo 对没有域名的连接从 HTTP、TLS 或 QUIC 提取主机名并用于分组，同时保留原始目的地址。解析不到主机名时继续使用 IP 与后续规则。小火箭使用客户端的 DNS 和连接记录核对实际命中的主机。

动态 API 或图床换到新域名时，可在仓库外的私有清单补录。已知同一服务的新增子域由后缀规则覆盖。补录的精确主机优先于补录的后缀，均先于共享服务规则。

```yaml
domain_overrides:
  JMComic:
    exact: [cdn.example.net]
  Education:
    suffix: [learning.example.edu]
```

## 私有 ISP 出口

可在仓库外的私有 `fleet.yaml` 配置 `isp_exit`，字段为 `server`、`port`、`username` 和 `password`。这会在 Mihomo 私有订阅生成 TCP SOCKS5 节点 `UK-ISP`，通过 `Proxy` 拨号。小火箭配置会引用同名节点，需在小火箭添加该节点并在「通过代理」中选择 Lisahost 业务节点。节点和登录凭据按私有配置交付。

`UK-ISP` 仅列入高价值组及 Account-Exit 的手动选项。账户出口不会自动切换公网身份。该供应商节点按 TCP-only 配置。语音、QUIC、WebRTC 或其他需要 UDP 的会话应选具备 UDP 的 VPS 入口。服务端中转的验收要从 Lisahost 分别核对 SOCKS5 认证、CONNECT、目标 TLS 和出口，而后再启用 ISP。

## 校园网络

在私有 `fleet.yaml` 配置已知校园域名。Campus 默认使用 DIRECT 完成门户认证。校园域名使用真实 IP。门户记录仅由校园网 DNS 提供时，启用 `campus_use_system_dns`，让登记域名及其子域由系统 DNS 解析。

## Alice 订阅

Alice 的 Mihomo 和 Shadowrocket 完整订阅使用同一套分组。`DIRECT` 是设备本地网络，`Alice-Direct` 是 Alice VPS 出口，`ISP` 内手动选择一个固定 Decodo 出口。OpenAI、Claude、Google 搜索与登录、Gemini、Cursor、Perplexity 和 OpenRouter 默认使用 `ISP`，各组可单独选择。Google 搜索、登录和 Gemini 共享 `Google` 组。使用外部账号登录时，登录域名按身份提供方的规则处理。

`Google-Apps`、`YouTube`、金融、娱乐、票务、电信等类别使用 VPS 或本地直连。`HuggingFace` 将 Hub、Xet 和 LFS 归入同一组，默认使用 VPS。校园联网探针、`edu.cn`、`.lan` 与 `.local` 默认直连并使用系统 DNS。普通公共 DNS 默认通过 Alice。选定的 ISP 出口失去 UDP 能力时，该组的 UDP 流量被拒绝。

```yaml
campus_domains: [portal.example.edu]
campus_use_system_dns: false
```

## 规则来源与更新

OpenAI 采用网络支持文档、ma-wenqian、VPSDance 与 MetaCubeX 的交叉证据。Claude 采用 Claude Code 文档、v2fly、ma-wenqian 和 VPSDance。Gemini、AI Studio、NotebookLM、Antigravity 与 Vertex AI 使用 VPSDance 的产品端点和 Google Cloud 确认的区域端点。维护列表用于补足服务主域之外的资源。共享的云存储、通用 CDN 和登录服务仍按自己的规则分类。公开页面抓到的挑战、登录和文档依赖也纳入精确匹配。登录后的按账户、地区与版本变化的网络请求以真机实际会话为准。

Perfect-Rules 的 AI 和媒体先于广域规则、校园与国内应用分开处理的思路用于两端编排。视频、购物、社交和大陆应用的文件由已锁定的 MetaCubeX、Loyalsoldier 和 blackmatrix7 提供。配置保留校园认证、海外范围和本地网络的可控分组。

| 上游                                                                                                               | 实际接入的规则                                               |
| ------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------ |
| [QuixoticHeart](https://github.com/QuixoticHeart/rule-set/tree/031ca4654879bd90c1f428bbe7f3a8bf6b4353cd)           | 双端原生流媒体、Git 托管、OneDrive、国内社交与国服游戏规则   |
| [VPSDance](https://github.com/VPSDance/ai-proxy-rules/tree/59e95af98dbc74feb3a582011bf01b73b08e5270)               | 双端大陆 AI、海外生成式媒体、Perplexity                      |
| [v2fly](https://github.com/v2fly/domain-list-community/tree/f813b2be01ed574b8ab05a964f5fbb8ac6985a4b/data)         | 高德、携程、WPS、飞书、文叔叔、Signal、Bluesky、Notion       |
| [blackmatrix7](https://github.com/blackmatrix7/ios_rule_script/tree/0b6897dc17e0c513d25449c935a9694818e32f0c/rule) | 大陆银行、电商、快递、视频和办公，以及 Dropbox、LINE、Reddit |

v2fly 原始文件只缓存和下载一次。编译后同时发布两端使用的主机规则，保留精确域名和后缀语义，跳过标为广告或遥测的条目。遇到新的不支持语法时构建报错，更新锁文件时一并审查。通用云存储和共享 CDN 的域名按已有广域策略处理，已核实的 Google Drive 专用域名优先命中 Storage。

```sh
uv run vps-ops rules refresh --output "$W/rules-snapshot"
uv run vps-ops --workspace "$W" --vault-password-file "$P" build \
  --rules "$W/rules-snapshot" --output "$W/release-with-refreshed-rules"
```

更新上游时，用 `--mihomo-lock` 和 `--shadowrocket-lock` 提交新的版本和摘要。小火箭用节点订阅导入节点，另导入同一设备的 `shadowrocket.conf`，在「全局路由 → 配置」使用分流。Mihomo 直接刷新完整 YAML 订阅。
