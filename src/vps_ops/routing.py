"""Domain policies shared by the Mihomo and Shadowrocket profiles."""

from collections.abc import Iterator

COMMUNITY_PROVIDERS = {
    "Video": (
        "q-abema",
        "q-bahamut",
        "q-apple-tv",
        "q-dazn",
        "q-hulu",
        "q-niconico",
        "q-primevideo",
        "q-twitch",
    ),
    "Domestic-Apps": ("q-socialmedia-cn", "bm-pdd", "bm-xianyu"),
    "Development": ("q-gits", "dlc-notion"),
    "Storage": ("q-onedrive", "bm-dropbox"),
    "Domestic-Games": ("q-games-cn",),
    "Domestic-AI": ("v-cn",),
    "AI": ("v-global-media", "v-perplexity"),
    "Domestic-Office": ("bm-dingtalk", "dlc-wps", "dlc-feishu", "dlc-wenshushu"),
    "Travel": ("bm-didi", "bm-sf-express", "dlc-amap", "dlc-ctrip"),
    "Domestic-Life": ("bm-unionpay", "bm-cmb", "bm-icbc", "bm-ccb"),
    "Domestic-Video": ("bm-iqiyi", "bm-youku", "bm-douyu", "bm-huya"),
    "Communication": ("bm-line", "dlc-signal"),
    "Social": ("bm-reddit", "dlc-bluesky"),
}
LOCAL_APP_GROUPS = (
    "Education",
    "Domestic-Life",
    "Domestic-Games",
    "Remote",
    "Travel",
    "Domestic-Office",
    "Domestic-Video",
    "Domestic-AI",
)
CAMPUS_PROBES = (
    "captive.apple.com",
    "www.msftconnecttest.com",
    "www.msftncsi.com",
    "connectivitycheck.gstatic.com",
)
LOCAL_LOGIN_HOSTS = (
    "localhost.ptlogin2.qq.com",
    "localhost.weixin.qq.com",
    "localhost.work.weixin.qq.com",
)
LOCAL_LOGIN_NAMES = (*LOCAL_LOGIN_HOSTS, "localhost.sec.qq.com")
STUN_HOSTS = (
    "stun.l.google.com",
    "stun1.l.google.com",
    "stun2.l.google.com",
    "stun3.l.google.com",
    "stun4.l.google.com",
)
PROXY_DIAGNOSTIC_DOMAINS = (
    "cleanip.io",
    "browserleaks.com",
    "ipleak.net",
    "dnsleaktest.com",
    "ipqualityscore.com",
    "scamalytics.com",
    "whoer.net",
    "ipinfo.io",
    "tls.peet.ws",
    "ip.sb",
    "ping0.cc",
)

# Tenant endpoints stay with their application. Shared login and billing hosts have
# their own policy because DNS rules cannot identify which application opened them.
VERIFICATION = (
    "accounts.google.com",
    "login.microsoftonline.com",
    "login.live.com",
    "appleid.apple.com",
    "idmsa.apple.com",
    "challenges.cloudflare.com",
    "cdn.auth0.com",
    "client-api.arkoselabs.com",
    "cdn.workos.com",
    "forwarder.workos.com",
    "frontend-apps-multi-region.workos.com",
    "images.workoscdn.com",
    "setup.workos.com",
    "workos.imgix.net",
    "humb.apple.com",
    "register.appattest.apple.com",
    "www.recaptcha.net",
    "www.gstatic.com",
    "ssl.gstatic.com",
    "js.hcaptcha.com",
    "newassets.hcaptcha.com",
)
PAYMENTS = ("stripe.com", "stripe.network", "paypal.com", "paypalobjects.com")

AI_DOMAINS = {
    "OpenAI": (
        "openai.com",
        "chatgpt.com",
        "searchgpt.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "oaistatsig.com",
        "sora.com",
        "chat.com",
        "chatgpt.livekit.cloud",
        "openai.com.cdn.cloudflare.net",
    ),
    "Claude": (
        "anthropic.com",
        "anthropic.team",
        "claude.ai",
        "claude.com",
        "claude.dev",
        "claudeusercontent.com",
        "claudemcpcontent.com",
        "claudemcpclient.com",
        "claudepages.dev",
        "antspace.dev",
        "clau.de",
        "claude.app",
    ),
    "Gemini": (
        "gemini.google.com",
        "gemini.google",
        "aistudio.google.com",
        "ai.google.dev",
        "ai.studio",
        "bard.google.com",
        "deepmind.google",
        "deepmind.com",
        "generativeai.google",
        "generativelanguage.googleapis.com",
        "aiplatform.googleapis.com",
        "notebooklm.google.com",
        "notebooklm.google",
        "antigravity.google",
        "antigravity.google.com",
        "jules.google",
        "jules.google.com",
        "labs.google",
        "labs.google.com",
        "flow.google",
        "flow.google.com",
        "opal.google",
        "opal.google.com",
        "gemma.ai",
        "notebook.google",
        "notebook.google.com",
        "antigravity-unleash.goog",
    ),
    "AI": (
        "perplexity.ai",
        "pplx.ai",
        "poe.com",
        "x.ai",
        "grok.com",
        "grokusercontent.com",
        "spacexsi.com",
        "cursor.com",
        "cursor.sh",
        "cursorapi.com",
        "windsurf.com",
        "codeium.com",
        "openrouter.ai",
        "mistral.ai",
        "huggingface.co",
        "hf.co",
        "groq.com",
        "copilot.microsoft.com",
        "githubcopilot.com",
        "api.together.xyz",
        "replicate.com",
    ),
}

AI_HOSTS = {
    "OpenAI": (
        "openai-api.arkoselabs.com",
        "openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net",
        "openaicomproductionae4b.blob.core.windows.net",
        "openaiassets.blob.core.windows.net",
        "production-openaicom-storage.azureedge.net",
        "openaiapi-site.azureedge.net",
        "openaicom.imgix.net",
        "cdn.openaimerge.com",
        "o207216.ingest.sentry.io",
        "o33249.ingest.sentry.io",
    ),
    "Claude": (
        "anthropic.auth0.com",
        "anthropic-com.ghost.io",
        "anthropic.com.cdn.cloudflare.net",
        "servd-anthropic-website.b-cdn.net",
        "o1158394.ingest.us.sentry.io",
        "d3gk2c5xim1je2.cloudfront.net",
    ),
    "Gemini": (
        "alkalicore-pa.clients6.google.com",
        "alkalimakersuite-pa.clients6.google.com",
        "antigravity-pa.googleapis.com",
        "antigravity.googleapis.com",
        "appsgenaiserver-pa.clients.google.com",
        "appsgenaiserver-pa.clients6.google.com",
        "appsgenaiserver-pa.googleapis.com",
        "cloudaicompanion.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "geminiweb-pa.clients.google.com",
        "geminiweb-pa.clients6.google.com",
        "notebooklm-pa.googleapis.com",
        "notebooklm.googleapis.com",
        "webchannel-alkalimakersuite-pa.clients6.google.com",
        "aicode.googleapis.com",
        "aida.googleapis.com",
        "aisandbox-pa.googleapis.com",
        "geller-pa.googleapis.com",
        "gemini.gstatic.com",
        "labstailwind.pa.googleapis.com",
        "makersuite.google.com",
        "proactivebackend-pa.googleapis.com",
        "robinfrontend-pa.googleapis.com",
        "stitch.withgoogle.com",
        "waa-pa.clients6.google.com",
    ),
}

APP_DOMAINS = {
    "Domestic-AI": ("qanything.ai",),
    "Education": (
        "sflep.com",
        "chaoxing.com",
        "xueyinonline.com",
        "zhihuishu.com",
        "pocketuni.cn",
        "pocketuni.net",
        "lptiyu.com",
        "china-qzxy.cn",
        "app.cycnet.com.cn",
    ),
    "Domestic-Apps": (
        "work.weixin.qq.com",
        "wxwork.qq.com",
        "wework.ftn.qq.com",
        "wecom.tencent.com",
        "wxworklive.com",
        "rtxapp.com",
        "tencentsuite.com",
        "rescdn.qqmail.com",
        "meeting.tencent.com",
        "wemeet.tencent.com",
        "tencentmeeting.cn",
        "meeting.qq.com",
        "wemeet.qq.com",
        "exmail.qmail.com",
        "mobike.com",
        "dpfile.com",
    ),
    "Domestic-Life": (
        "alipay.com",
        "alipayobjects.com",
        "abchina.com.cn",
        "abchina.com",
        "95599.cn",
        "boc.cn",
        "bank-of-china.com",
        "bankofchina.com",
        "10086.cn",
        "chinamobile.com",
        "12306.cn",
        "122.gov.cn",
        "mail.qq.com",
        "exmail.qq.com",
        "imap.qq.com",
        "smtp.qq.com",
        "pop.qq.com",
    ),
    "Domestic-Games": (
        "hypergryph.com",
        "hypergryph.net",
        "hycdn.cn",
        "skland.com",
        "mihoyo.com",
        "miyoushe.com",
        "juequling.com",
        "xiaoheihe.cn",
    ),
    "Domestic-Video": ("edge.mountaintoys.cn",),
    "Remote": (
        "rustdesk.com",
        "uuyc.163.com",
        "uuyc163.cc",
    ),
    "Pixiv": (
        "pixiv.net",
        "pximg.net",
    ),
    # Web aliases supplied by the user and API/CDN endpoints maintained upstream.
    "JMComic": (
        "18comic.vip",
        "18comic.org",
        "jmcomic-zzz.one",
        "jmcomic-zzz.org",
        "comic18j-fufi.com",
        "comic18j-bubu.com",
        "comic18j-kiki.com",
        "jm-uu.cc",
        "jm365.work",
        "jmcomic.ltd",
        "jmcomicgo.org",
        "jmapiproxy1.cc",
        "jmapiproxy2.cc",
        "jmapinodeudzn.net",
        "cdnhjk.net",
        "cdngwc.cc",
        "cdngwc.net",
        "cdngwc.club",
    ),
}

# These are application-specific hosts on shared CDN and object-storage domains.
APP_HOSTS = {
    "Domestic-Apps": (
        "alloyreport.cdn-go.cn",
        "alloyteam-cdn.cdn-go.cn",
        "tencent-doc.cdn-go.cn",
        "docs-import-export-1251316161.cos.ap-guangzhou.myqcloud.com",
        "wedoc-import-export-1258344707.cos.ap-guangzhou.myqcloud.com",
        "wemeet-data-center-1258344699.cos.ap-guangzhou.myqcloud.com",
        "wemeet-idea-prod-1258344699.file.myqcloud.com",
        "wemeet-minutes-prod-1258344699.cos.ap-guangzhou.myqcloud.com",
        "wemeet-record-1258344699.file.myqcloud.com",
        "ww-txmeet-airecord-1258476243.cos.ap-guangzhou.myqcloud.com",
        "yunluzhi-az-1258344699.file.myqcloud.com",
        "wx.api.wemeet.tencent.com",
    ),
}

# Put these broad Tencent domains after the more specific application providers.
DOMESTIC_APP_FALLBACK = (
    "qq.com",
    "qq.com.cn",
    "imqq.com",
    "idqqimg.com",
    "gtimg.com",
    "gtimg.cn",
    "gtimg.com.cn",
    "qqmail.com",
)


def domestic_game_dns_policy() -> dict[str, str]:
    """Resolve game domains through the same route selected for domestic games."""
    server = "https://223.5.5.5/dns-query#Domestic-Games"
    return {f"+.{domain}": server for domain in APP_DOMAINS["Domestic-Games"]}


# Vertex AI regional and multi-region endpoints from Google Cloud.
VERTEX_REGIONS = (
    "africa-south1",
    "asia-east1",
    "asia-east2",
    "asia-northeast1",
    "asia-northeast2",
    "asia-northeast3",
    "asia-south1",
    "asia-south2",
    "asia-southeast1",
    "asia-southeast2",
    "australia-southeast1",
    "australia-southeast2",
    "eu",
    "europe-central2",
    "europe-north1",
    "europe-north2",
    "europe-southwest1",
    "europe-west1",
    "europe-west10",
    "europe-west12",
    "europe-west2",
    "europe-west3",
    "europe-west4",
    "europe-west6",
    "europe-west8",
    "europe-west9",
    "me-central1",
    "me-central2",
    "me-west1",
    "northamerica-northeast1",
    "northamerica-northeast2",
    "southamerica-east1",
    "southamerica-west1",
    "us",
    "us-central1",
    "us-east1",
    "us-east4",
    "us-east5",
    "us-south1",
    "us-west1",
    "us-west2",
    "us-west3",
    "us-west4",
    "us-west8",
)


def service_rules() -> Iterator[str]:
    yield from (f"DOMAIN,{domain},Verification" for domain in VERIFICATION)
    yield from (f"DOMAIN-SUFFIX,{domain},Payments" for domain in PAYMENTS)
    yield "DOMAIN,http-intake.logs.us5.datadoghq.com,Proxy"
    for group, domains in AI_HOSTS.items():
        yield from (f"DOMAIN,{domain},{group}" for domain in domains)
    for group, domains in AI_DOMAINS.items():
        yield from (f"DOMAIN-SUFFIX,{domain},{group}" for domain in domains)
    for group, domains in APP_DOMAINS.items():
        yield from (f"DOMAIN-SUFFIX,{domain},{group}" for domain in domains)
    for group, domains in APP_HOSTS.items():
        yield from (f"DOMAIN,{domain},{group}" for domain in domains)
    yield from (
        "DOMAIN,rup4a04-c01.tos-ap-southeast-1.bytepluses.com,JMComic",
        "DOMAIN,rup4a04-c02.tos-cn-hongkong.bytepluses.com,JMComic",
        "DOMAIN,rup4a04-c03.tos-cn-beijing.bytepluses.com.cn,JMComic",
    )
    yield from (
        "DOMAIN,apple-relay.cloudflare.com,Apple",
        "DOMAIN-SUFFIX,zoom.us,Meetings",
        "DOMAIN-SUFFIX,zoom.com,Meetings",
        "DOMAIN-SUFFIX,zoomgov.com,Meetings",
        "DOMAIN-SUFFIX,youtube.com,Video",
        "DOMAIN-SUFFIX,youtu.be,Video",
        "DOMAIN-SUFFIX,googlevideo.com,Video",
        "DOMAIN-SUFFIX,ytimg.com,Video",
        "DOMAIN-SUFFIX,youtube-nocookie.com,Video",
        "DOMAIN,youtubei.googleapis.com,Video",
        "DOMAIN,youtube.googleapis.com,Video",
        "DOMAIN-SUFFIX,drive.google.com,Storage",
        "DOMAIN-SUFFIX,docs.google.com,Storage",
        "DOMAIN-SUFFIX,googledrive.com,Storage",
        "DOMAIN,drive.usercontent.google.com,Storage",
    )
    yield "DOMAIN,content-aiplatform.googleapis.com,Gemini"
    for region in VERTEX_REGIONS:
        yield f"DOMAIN,{region}-aiplatform.googleapis.com,Gemini"
        yield f"DOMAIN,content-{region}-aiplatform.googleapis.com,Gemini"
    yield "IP-CIDR,160.79.104.0/21,Claude,no-resolve"
    yield "IP-CIDR,153.61.224.0/22,Claude,no-resolve"
