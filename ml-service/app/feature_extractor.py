import ipaddress
import math
import re
from urllib.parse import urlsplit, parse_qs

FEATURE_VERSION = "v2"

SUSPICIOUS_KEYWORDS = [
    "verify", "secure", "account", "update", "confirm", "login", "signin",
    "logon", "banking", "wallet", "password", "webscr", "suspend", "unlock",
    "invoice", "billing", "recover", "support", "ebayisapi", "authenticate",
    "validate", "unusual", "restore", "limited", "auth", "session", "token",
]

KNOWN_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "cutt.ly", "rebrand.ly", "shorte.st", "tiny.cc", "bl.ink",
    "lnkd.in", "rb.gy", "t.ly", "shorturl.at", "s.id", "v.gd", "qrco.de",
}

HIGH_ABUSE_TLDS = {
    "zip", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click",
    "link", "review", "country", "kim", "party", "gdn", "loan", "men", "date",
    "online", "store", "site", "shop", "live", "icu", "buzz", "cyou", "rest",
    "monster", "sbs", "cfd", "bond", "quest", "support", "help", "vip", "win",
    "bid", "stream", "racing", "cam", "mom", "lol", "fun", "pw",
}

FREE_HOSTING_SUFFIXES = (
    "pages.dev", "workers.dev", "github.io", "gitlab.io", "netlify.app", "vercel.app",
    "web.app", "firebaseapp.com", "appspot.com", "herokuapp.com", "glitch.me",
    "repl.co", "replit.app", "000webhostapp.com", "weebly.com", "wixsite.com",
    "blogspot.com", "square.site", "godaddysites.com", "webflow.io", "framer.app",
    "amazonaws.com", "storage.googleapis.com", "sites.google.com", "ngrok.io",
    "ngrok-free.app", "duckdns.org", "trycloudflare.com", "surge.sh", "onrender.com",
    "fly.dev", "azurewebsites.net", "web.core.windows.net", "webwave.dev",
    "ipfs.io", "dweb.link", "myshopify.com", "wordpress.com", "jimdosite.com",
    "yolasite.com", "mystrikingly.com", "carrd.co", "notion.site", "typedream.app",
)

BRAND_DOMAINS = {
    "paypal": ("paypal.com",),
    "apple": ("apple.com", "icloud.com"),
    "icloud": ("icloud.com", "apple.com"),
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "office.com"),
    "office365": ("office.com", "microsoft.com"),
    "outlook": ("outlook.com", "live.com", "office.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"),
    "netflix": ("netflix.com",),
    "google": ("google.com", "googleapis.com", "googleusercontent.com"),
    "facebook": ("facebook.com",),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "linkedin": ("linkedin.com",),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "adobe": ("adobe.com",),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "bankofamerica": ("bankofamerica.com",),
    "citibank": ("citibank.com", "citi.com"),
    "hsbc": ("hsbc.com", "hsbc.co.uk"),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "metamask": ("metamask.io",),
    "fedex": ("fedex.com",),
    "usps": ("usps.com",),
    "ebay": ("ebay.com",),
    "yahoo": ("yahoo.com",),
    "roblox": ("roblox.com",),
    "telegram": ("telegram.org",),
    "dhl": ("dhl.com",),
}

SECOND_LEVEL_LABELS = {"co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go", "gob", "nic"}

SPECIAL_CHARS = set('!"#$%&\'()*+,;<=>?[]^`{|}~')
SCRIPT_EXTENSIONS = (".php", ".asp", ".aspx", ".jsp", ".cgi")
TOKEN_SPLIT = re.compile(r"[./\-_?=&:%+~]+")
BRAND_PATTERNS = {brand: re.compile(rf"(^|[^a-z]){brand}") for brand in BRAND_DOMAINS}

FEATURE_NAMES = [
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "num_dots_url",
    "num_dots_domain",
    "num_hyphens_url",
    "num_hyphens_domain",
    "num_underscores_url",
    "num_slashes_url",
    "num_special_chars",
    "num_digits_url",
    "num_digits_domain",
    "digit_ratio_url",
    "digit_ratio_domain",
    "num_subdomains",
    "num_query_params",
    "url_depth",
    "tld_length",
    "longest_domain_token",
    "longest_path_token",
    "has_ip_host",
    "has_at_symbol",
    "has_double_slash_redirect",
    "has_port",
    "is_punycode",
    "is_shortener",
    "is_high_abuse_tld",
    "is_free_hosting",
    "brand_not_in_registered_domain",
    "has_script_extension",
    "suspicious_keyword_count",
    "has_suspicious_keyword",
    "domain_entropy",
    "hyphen_ratio_domain",
]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _is_ip_host(hostname: str) -> bool:
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _host_matches(hostname: str, domain: str) -> bool:
    return hostname == domain or hostname.endswith("." + domain)


def registered_domain(hostname: str) -> str:
    """Approximate eTLD+1 (e.g. "a.b.example.co.uk" -> "example.co.uk") without a PSL download."""
    if not hostname or _is_ip_host(hostname):
        return hostname
    labels = hostname.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL_LABELS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def free_hosting_suffix(hostname: str):
    for suffix in FREE_HOSTING_SUFFIXES:
        if _host_matches(hostname, suffix):
            return suffix
    return None


def normalize_url(url: str):
    """Scheme-, `www.`- and trailing-slash-invariant view of a URL.

    Training data mixes sources that do / don't include a scheme or `www.`,
    while the live API always receives a full URL. Computing every lexical
    feature on this normalized form keeps training and inference identical.
    """
    raw = url.strip()
    target = raw if "://" in raw else "//" + raw.lstrip("/")
    parts = urlsplit(target)
    hostname = (parts.hostname or "").lower().rstrip(".")
    if hostname.startswith("www."):
        hostname = hostname[4:]
    try:
        port = parts.port
    except ValueError:
        port = None
    path = parts.path or ""
    if path == "/":
        path = ""
    query = parts.query or ""
    userinfo = ""
    if "@" in (parts.netloc or ""):
        userinfo = parts.netloc.rsplit("@", 1)[0] + "@"
    core = userinfo + hostname + (f":{port}" if port else "") + path + (f"?{query}" if query else "")
    return {"core": core, "hostname": hostname, "path": path, "query": query, "port": port}


def extract_features(url: str) -> dict:
    if not isinstance(url, str) or not url.strip():
        return {name: 0 for name in FEATURE_NAMES}

    try:
        return _extract_features_unsafe(url)
    except Exception:
        return {name: 0 for name in FEATURE_NAMES}


def _extract_features_unsafe(url: str) -> dict:
    norm = normalize_url(url)
    core, hostname, path, query, port = norm["core"], norm["hostname"], norm["path"], norm["query"], norm["port"]
    lower_core = core.lower()

    is_ip_host = _is_ip_host(hostname)
    labels = [label for label in hostname.split(".") if label] if hostname and not is_ip_host else []
    tld = labels[-1] if len(labels) > 1 else ""
    reg_domain = registered_domain(hostname) if not is_ip_host else hostname
    num_subdomains = max(0, len(labels) - len(reg_domain.split("."))) if labels else 0

    domain_digit_count = sum(ch.isdigit() for ch in hostname)
    domain_hyphen_count = hostname.count("-")
    url_digit_count = sum(ch.isdigit() for ch in core)

    try:
        query_param_count = len(parse_qs(query))
    except Exception:
        query_param_count = query.count("=")

    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_core]

    brand_mismatch = 0
    for brand, domains in BRAND_DOMAINS.items():
        if BRAND_PATTERNS[brand].search(lower_core) and not any(_host_matches(hostname, d) for d in domains):
            brand_mismatch = 1
            break

    domain_tokens = [t for t in re.split(r"[.\-]", hostname) if t]
    path_tokens = [t for t in TOKEN_SPLIT.split(path + "?" + query) if t]

    return {
        "url_length": len(core),
        "domain_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots_url": core.count("."),
        "num_dots_domain": hostname.count("."),
        "num_hyphens_url": core.count("-"),
        "num_hyphens_domain": domain_hyphen_count,
        "num_underscores_url": core.count("_"),
        "num_slashes_url": core.count("/"),
        "num_special_chars": sum(1 for ch in core if ch in SPECIAL_CHARS),
        "num_digits_url": url_digit_count,
        "num_digits_domain": domain_digit_count,
        "digit_ratio_url": round(url_digit_count / len(core), 4) if core else 0.0,
        "digit_ratio_domain": round(domain_digit_count / len(hostname), 4) if hostname else 0.0,
        "num_subdomains": num_subdomains,
        "num_query_params": query_param_count,
        "url_depth": len([seg for seg in path.split("/") if seg]),
        "tld_length": len(tld),
        "longest_domain_token": max((len(t) for t in domain_tokens), default=0),
        "longest_path_token": max((len(t) for t in path_tokens), default=0),
        "has_ip_host": int(is_ip_host),
        "has_at_symbol": int("@" in core),
        "has_double_slash_redirect": int("//" in path),
        "has_port": int(port is not None and port not in (80, 443)),
        "is_punycode": int(any(label.startswith("xn--") for label in labels)),
        "is_shortener": int(hostname in KNOWN_SHORTENERS),
        "is_high_abuse_tld": int(tld in HIGH_ABUSE_TLDS),
        "is_free_hosting": int(free_hosting_suffix(hostname) is not None),
        "brand_not_in_registered_domain": brand_mismatch,
        "has_script_extension": int(path.lower().endswith(SCRIPT_EXTENSIONS)),
        "suspicious_keyword_count": len(matched_keywords),
        "has_suspicious_keyword": int(len(matched_keywords) > 0),
        "domain_entropy": round(_shannon_entropy(hostname), 4),
        "hyphen_ratio_domain": round(domain_hyphen_count / len(hostname), 4) if hostname else 0.0,
    }


def features_to_vector(features: dict, feature_names=None) -> list:
    names = feature_names or FEATURE_NAMES
    missing = [name for name in names if name not in features]
    if missing:
        raise KeyError(f"Feature extractor does not produce: {missing}")
    return [features[name] for name in names]


def extract_feature_vector(url: str, feature_names=None) -> list:
    return features_to_vector(extract_features(url), feature_names)
