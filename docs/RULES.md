# 订阅规则与分组

## Alice 订阅

Alice 的 Mihomo 和 Shadowrocket 完整订阅使用同一套分组。`DIRECT` 是设备本地网络，`Alice-Direct` 是 Alice VPS 出口，`ISP` 内手动选择一个固定 Decodo 出口。OpenAI、Claude、Google 搜索与登录、Gemini、Cursor、Perplexity 和 OpenRouter 默认使用 `ISP`，各组可单独选择。Google 搜索、登录和 Gemini 共享 `Google` 组。使用外部账号登录时，登录域名按身份提供方的规则处理。

Windows 的每个 ISP 出口提供 `AUTO` 选项：优先使用直连 Alice 的 HY2，连接不可用时依次回退到经所选中转的 AnyTLS 和直连 Alice 的 VLESS，三个入口使用同一固定出口 IP。手机订阅保留现有中转选择。

`Google-Apps`、`YouTube`、金融、娱乐、票务、电信等类别使用 VPS 或本地直连。`HuggingFace` 将 Hub、Xet 和 LFS 归入同一组，默认使用 VPS。校园联网探针、`edu.cn`、常见局域网域名与私有 IPv4 地址默认直连；校园和局域网域名使用系统 DNS。Mihomo 的其他直连域名以及代理节点域名解析均通过本地加密 DNS（`223.5.5.5`）解析以贴合近端入口 GeoDNS，代理流量的公共 DNS 默认通过 Alice。STUN 主机和常见隐私检测站点固定经 `Proxy` 出口。选定的 ISP 出口失去 UDP 能力时，该组的 UDP 流量被拒绝。

## 应用规则

- `Education` 涵盖 WE Learn、学习通、趣智校园、步道乐跑、中青校园、知到和 PU 口袋校园。学校自己的登录和门户归 Campus。
- `Domestic-Apps` 覆盖 QQ、微信、企业微信、美团外卖和美团单车；企业微信文档和会议使用的专属资源也纳入该组。QQ、微信及企业微信的电脑快捷登录保留本机回环地址。
- `Domestic-Life` 涵盖支付宝、农行、中行、中国移动、铁路 12306、交管 12123 和 QQ 邮箱。PayPal 仍在 Payments。
- `Domestic-Games` 涵盖鹰角通行证、明日方舟、终末地、森空岛、米哈游、绝区零和小黑盒，包括 `hycdn.cn` 与 `juequling.com` 资源域名。Steam 继续走 Games。Mihomo 的游戏域名通过该分组选定的线路访问阿里公共 DNS，以获取与出口位置匹配的 CDN 节点。
- `Remote` 接收 RustDesk 公共服务和网易 UU 远程域名。自建中继及对端 P2P IP 由实际配置决定。
- `Pixiv` 合并账号、API 与图片域名。JMComic 的已审定网页、API、图床与引导主机匹配 `JMComic`，默认允许直连。共享云厂商只匹配已核对的应用主机。
- `Travel` 覆盖高德、携程、滴滴和顺丰。`Domestic-Office` 覆盖 WPS、飞书、钉钉和文叔叔。
- `Domestic-AI` 覆盖 DeepSeek、Kimi、豆包、通义、元宝、有道 QAnything 等产品和 API。`Domestic-Video` 覆盖 B 站及其视频边缘节点、爱奇艺、优酷、斗鱼和虎牙。
- `Storage` 处理 Google Drive、Dropbox 和 OneDrive，优先于整组 Google 和 Microsoft。
- Video 包含 Prime Video、Apple TV、Twitch、Hulu、DAZN、Niconico、ABEMA 和巴哈姆特。Communication 包含 LINE 和 Signal，Social 包含 Reddit 和 Bluesky。

Mihomo 对没有域名的连接从 HTTP、TLS 或 QUIC 提取主机名并用于分组，同时保留原始目的地址。解析不到主机名时继续使用 IP 与后续规则。小火箭使用客户端的 DNS 和连接记录核对实际命中的主机。

Mihomo 的应用规则集和 `loyal-proxy` 只用现有目标 IP 或域名匹配，避免在已知代理域名上提前阻塞远程 DNS；未命中前述规则时，国内 GeoIP 仍可解析目标再决定线路。

## 规则来源与更新

OpenAI 采用网络支持文档、ma-wenqian、VPSDance 与 MetaCubeX 的交叉证据。Claude 采用 Claude Code 文档、v2fly、ma-wenqian 和 VPSDance。Gemini、AI Studio、NotebookLM、Antigravity 与 Vertex AI 使用 VPSDance 的产品端点和 Google Cloud 确认的区域端点。维护列表用于补足服务主域之外的资源。共享的云存储、通用 CDN 和登录服务仍按自己的规则分类。公开页面抓到的挑战、登录和文档依赖也纳入精确匹配。登录后的按账户、地区与版本变化的网络请求以真机实际会话为准。

Grok 的账号和用户内容域名跟随 `X`，SearchGPT 跟随 `OpenAI`。Datadog 的共享日志接收端按 `Proxy` 处理，避免其他应用受到 Claude 组选择的影响。

Perfect-Rules 的 AI 和媒体先于广域规则、校园与国内应用分开处理的思路用于两端编排。视频、购物、社交和大陆应用的文件由已锁定的 MetaCubeX、Loyalsoldier 和 blackmatrix7 提供。配置保留校园认证、海外范围和本地网络的可控分组。

| 上游                                                                                                               | 实际接入的规则                                               |
| ------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------ |
| [QuixoticHeart](https://github.com/QuixoticHeart/rule-set/tree/031ca4654879bd90c1f428bbe7f3a8bf6b4353cd)           | 双端原生流媒体、Git 托管、OneDrive、国内社交与国服游戏规则   |
| [VPSDance](https://github.com/VPSDance/ai-proxy-rules/tree/59e95af98dbc74feb3a582011bf01b73b08e5270)               | 双端大陆 AI、海外生成式媒体、Perplexity                      |
| [v2fly](https://github.com/v2fly/domain-list-community/tree/f813b2be01ed574b8ab05a964f5fbb8ac6985a4b/data)         | 高德、携程、WPS、飞书、文叔叔、Signal、Bluesky、Notion       |
| [blackmatrix7](https://github.com/blackmatrix7/ios_rule_script/tree/0b6897dc17e0c513d25449c935a9694818e32f0c/rule) | 大陆银行、电商、快递、视频和办公，以及 Dropbox、LINE、Reddit |

v2fly 原始文件只缓存和下载一次。编译后同时发布两端使用的主机规则，保留精确域名和后缀语义，跳过标为广告或遥测的条目。遇到新的不支持语法时构建报错，更新锁文件时一并审查。通用云存储和共享 CDN 的域名按已有广域策略处理，已核实的 Google Drive 专用域名优先命中 Storage。

```sh
uv run vps-ops refresh-rules --output "$W/rules-snapshot"
uv run vps-ops build --dir "$HOP_DIR" \
  --rules "$W/rules-snapshot" --output "$W/release-with-refreshed-rules"
```

更新上游时，用 `--mihomo-lock` 和 `--shadowrocket-lock` 提交新的版本和摘要。小火箭用节点订阅导入节点，另导入同一设备的 `shadowrocket.conf`，在「全局路由 → 配置」使用分流。Mihomo 直接刷新完整 YAML 订阅。
