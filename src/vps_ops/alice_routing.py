"""Shared routing policy for the Alice Mihomo and Shadowrocket subscriptions."""

from collections.abc import Iterator, Mapping, Sequence

from .routing import CAMPUS_PROBES, LOCAL_APP_GROUPS, service_rules

VPS = "Alice-Direct"
ISP = "ISP"
CAMPUS_SUFFIXES = ("edu.cn", "lan", "local")

# A provider covering an account, its product, or its CDN inherits the same selector.
PROVIDER_FAMILY = {
    "Google": ("google", "google-ai"),
    "YouTube": ("youtube",),
    "Microsoft": ("copilot", "microsoft", "microsoft-cn", "q-onedrive"),
    "Apple": ("apple", "apple-cn", "applemusic", "q-apple-tv"),
    "Meta": ("facebook", "instagram", "whatsapp"),
    "X": ("twitter", "x-ai"),
    "Amazon": ("amazon", "q-primevideo"),
    "Cursor": ("cursor",),
    "Perplexity": ("v-perplexity",),
    "AI-Media": ("v-global-media",),
    "Video": ("tiktok",),
    "Domestic-Games": ("steam-cn",),
    "Domestic-Video": ("bilibili", "cn-tencent-video", "tencentvideo"),
    "Domestic-Apps": ("cn-netease-music", "neteasemusic"),
}

FAMILY_DOMAINS = {
    "YouTube": (
        "youtube.com",
        "youtu.be",
        "googlevideo.com",
        "ytimg.com",
        "youtube-nocookie.com",
        "youtubei.googleapis.com",
        "youtube.googleapis.com",
        "youtubeembeddedplayer.googleapis.com",
        "youtubekids.com",
        "youtubemusic.com",
        "yt3.ggpht.com",
    ),
    "Google-Apps": (
        "gmail.com",
        "googlemail.com",
        "mail.google.com",
        "gmail.googleapis.com",
        "inbox.google.com",
        "imap.gmail.com",
        "smtp.gmail.com",
        "pop.gmail.com",
        "gvoice.com",
        "play.google.com",
        "android.clients.google.com",
        "play.googleapis.com",
        "androidpublisher.googleapis.com",
        "gvt1.com",
        "gvt2.com",
        "gstaticadssl.l.google.com",
        "pay.google.com",
        "payments.google.com",
        "payments-pa.googleapis.com",
        "wallet.google.com",
        "walletobjects.googleapis.com",
        "drive.google.com",
        "docs.google.com",
        "googledrive.com",
        "drive.usercontent.google.com",
        "drive.googleusercontent.com",
        "docs.googleusercontent.com",
        "drive.googleapis.com",
        "docs.googleapis.com",
        "sheets.googleapis.com",
        "slides.googleapis.com",
        "calendar.google.com",
        "calendar.googleapis.com",
        "meet.google.com",
        "meet.googleapis.com",
        "workspace.google.com",
        "chat.google.com",
        "chat.googleapis.com",
        "voice.google.com",
        "voice.telephony.goog",
    ),
    "HuggingFace": ("huggingface.co", "hf.co", "hf.space", "huggingface.com"),
    "Perplexity": (
        "perplexity.ai",
        "perplexity.com",
        "pplx.ai",
        "pplx-res.cloudinary.com",
        "ppl-ai-file-upload.s3.amazonaws.com",
    ),
    "Cursor": ("cursor.com", "cursor.sh", "cursorapi.com", "cursorvm.com", "cursor-cdn.com"),
    "OpenRouter": ("openrouter.ai",),
    "Downloads": (
        "pypi.org",
        "pythonhosted.org",
        "crates.io",
        "static.rust-lang.org",
        "registry.npmjs.org",
    ),
    "Domestic-Life": ("gov.cn", "189.cn", "10010.com", "chinaunicom.com.cn", "chinatelecom.com.cn"),
    "Domestic-Games": ("steamchina.com",),
    "Government": ("gov", "gov.uk", "gov.au", "gc.ca", "go.jp"),
    "Ticketing": (
        "ticketmaster.com",
        "livenation.com",
        "axs.com",
        "eventbrite.com",
        "stubhub.com",
        "viagogo.com",
    ),
    "Telecom": ("att.com", "verizon.com", "t-mobile.com", "xfinity.com"),
    "Video": ("tiktok.com", "tiktokcdn.com", "tiktokv.com"),
    "Google": (
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "google.com.hk",
        "google.co.jp",
        "g.co",
        "goo.gl",
        "googleweblight.com",
    ),
    "Microsoft": (
        "copilot.microsoft.com",
        "githubcopilot.com",
        "copilot-proxy.githubusercontent.com",
        "login.microsoftonline.com",
        "login.live.com",
        "microsoftonline.com",
        "msauth.net",
        "msftauth.net",
        "windows.net",
        "office.com",
        "office365.com",
        "outlook.com",
        "outlook.live.com",
        "sharepoint.com",
        "onedrive.com",
        "1drv.com",
        "live.com",
    ),
    "Apple": (
        "appleid.apple.com",
        "idmsa.apple.com",
        "apple.com",
        "icloud.com",
        "icloud-content.com",
    ),
    "Meta": (
        "cdninstagram.com",
        "fbcdn.net",
        "facebook.com",
        "instagram.com",
        "whatsapp.net",
        "whatsapp.com",
    ),
    "X": ("twitter.com", "x.com", "twimg.com", "t.co", "x.ai", "grok.com"),
}

LOCAL_DEFAULTS = frozenset(
    (*LOCAL_APP_GROUPS, "Campus", "LAN", "Domestic", "Domestic-Apps", "JMComic")
)
ISP_DEFAULTS = frozenset(
    ("OpenAI", "Claude", "Google", "AI", "Cursor", "OpenRouter", "Perplexity", "X", "Verification")
)
# Dedicated ISP restrictions cover categories. Shared selectors containing a
# restricted product (e.g. Outlook or the App Store) stay on a usable route.
WITHOUT_ISP = LOCAL_DEFAULTS | frozenset(
    (
        "Amazon",
        "Apple",
        "Crypto",
        "Downloads",
        "Games",
        "Government",
        "Google-Apps",
        "HuggingFace",
        "Microsoft",
        "Music",
        "Payments",
        "Shopping",
        "Telecom",
        "Ticketing",
        "Video",
        "YouTube",
    )
)


def provider_order(groups: Mapping[str, Sequence[str]]) -> dict[str, str]:
    families = {name: group for group, names in PROVIDER_FAMILY.items() for name in names}
    assignments = {
        name: families.get(name.casefold(), group)
        for group, names in groups.items()
        for name in names
    }
    priority = {
        "LAN": 0,
        "YouTube": 1,
        "OpenAI": 2,
        "Claude": 2,
        "Google": 2,
        "Microsoft": 2,
        "Apple": 2,
        "Meta": 2,
        "X": 2,
        "Amazon": 2,
        "Domestic": 4,
        "Proxy": 5,
    }
    return dict(
        sorted(
            assignments.items(),
            key=lambda item: (
                1 if item[0].casefold() in {"github", "steam-cn"} else priority.get(item[1], 3)
            ),
        )
    )


def domain_rules() -> Iterator[str]:
    yield "DOMAIN,localhost,Campus"
    yield from (f"DOMAIN,{host},Campus" for host in CAMPUS_PROBES)
    yield from (f"DOMAIN-SUFFIX,{domain},Campus" for domain in CAMPUS_SUFFIXES)
    remapped = {domain: group for group, domains in FAMILY_DOMAINS.items() for domain in domains}
    seen: set[tuple[str, str]] = set()
    for rule in service_rules():
        kind, domain, group, *options = rule.split(",")
        if domain in remapped:
            group = remapped[domain]
        elif group == "Gemini" or domain.endswith(
            (".google.com", ".googleapis.com", ".gstatic.com")
        ):
            group = "Google"
        yield ",".join((kind, domain, group, *options))
        seen.add((kind, domain))
    for group, domains in FAMILY_DOMAINS.items():
        for domain in domains:
            if ("DOMAIN-SUFFIX", domain) not in seen:
                yield f"DOMAIN-SUFFIX,{domain},{group}"


def selectors(names: Sequence[str], exits: Sequence[str]) -> dict[str, list[str]]:
    groups = {
        "Proxy": [VPS, "DIRECT", ISP, "REJECT"],
        ISP: [*exits, "REJECT"],
        "DNS": [VPS, ISP, "REJECT"],
        "Updates": [VPS, "REJECT"],
    }
    for name in names:
        if name in groups:
            continue
        available = [] if name in WITHOUT_ISP else [ISP]
        if name in LOCAL_DEFAULTS:
            groups[name] = ["DIRECT", VPS, *available, "REJECT"]
        elif name in ISP_DEFAULTS:
            groups[name] = [ISP, VPS, "DIRECT", "REJECT"]
        elif name == "Ads":
            groups[name] = ["REJECT", "DIRECT", VPS, ISP]
        else:
            groups[name] = [VPS, "DIRECT", *available, "REJECT"]
    return groups
