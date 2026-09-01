import ipaddress
import math
from urllib.parse import urlsplit, parse_qs

SUSPICIOUS_KEYWORDS = [
    "verify", "secure", "account", "update", "confirm", "login", "signin",
    "banking", "wallet", "password", "webscr", "suspend", "unlock", "invoice",
    "billing", "recover", "support", "ebayisapi", "paypal",
]

KNOWN_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "cutt.ly", "rebrand.ly", "shorte.st", "tiny.cc", "bl.ink",
    "lnkd.in", "rb.gy",
}

HIGH_ABUSE_TLDS = {
    "zip", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click",
    "link", "review", "country", "kim", "party", "gdn", "loan", "men", "date",
}

SPECIAL_CHARS = set('!"#$%&\'()*+,;<=>?[]^`{|}~')

FEATURE_NAMES = [
    "url_length",
    "domain_length",
    "path_length",
    "num_dots_url",
    "num_dots_domain",
    "num_hyphens_url",
    "num_hyphens_domain",
    "num_underscores_url",
    "num_slashes_url",
    "num_special_chars",
    "num_digits_url",
    "num_digits_domain",
    "digit_ratio_domain",
    "num_subdomains",
    "num_query_params",
    "url_depth",
    "has_ip_host",
    "has_at_symbol",
    "has_double_slash_redirect",
    "has_https",
    "has_port",
    "is_punycode",
    "is_shortener",
    "is_high_abuse_tld",
    "suspicious_keyword_count",
    "has_suspicious_keyword",
    "domain_entropy",
    "hyphen_ratio_domain",
]


def _safe_split(url: str):
    raw = url.strip()
    try:
        parts = urlsplit(raw) if "://" in raw else urlsplit("//" + raw.lstrip("/"))
        hostname = (parts.hostname or "").lower()
    except ValueError:
        parts = urlsplit("")
        hostname = ""
    return parts, hostname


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


def extract_features(url: str) -> dict:
    if not isinstance(url, str) or not url.strip():
        return {name: 0 for name in FEATURE_NAMES}

    try:
        return _extract_features_unsafe(url)
    except Exception:
        return {name: 0 for name in FEATURE_NAMES}


def _extract_features_unsafe(url: str) -> dict:
    raw = url.strip()
    parts, hostname = _safe_split(raw)
    scheme = (parts.scheme or "").lower()
    path = parts.path or ""
    query = parts.query or ""
    has_scheme = "://" in raw

    is_ip_host = _is_ip_host(hostname)
    labels = [label for label in hostname.split(".") if label] if hostname and not is_ip_host else []
    tld = labels[-1] if len(labels) > 1 else ""
    num_subdomains = max(0, len(labels) - 2) if labels else 0

    domain_digit_count = sum(ch.isdigit() for ch in hostname)
    domain_hyphen_count = hostname.count("-")

    try:
        query_param_count = len(parse_qs(query))
    except Exception:
        query_param_count = query.count("=")

    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in raw.lower()]

    expected_double_slashes = 1 if has_scheme else 0
    has_double_slash_redirect = raw.count("//") > expected_double_slashes

    port = None
    try:
        port = parts.port
    except ValueError:
        port = None

    features = {
        "url_length": len(raw),
        "domain_length": len(hostname),
        "path_length": len(path),
        "num_dots_url": raw.count("."),
        "num_dots_domain": hostname.count("."),
        "num_hyphens_url": raw.count("-"),
        "num_hyphens_domain": domain_hyphen_count,
        "num_underscores_url": raw.count("_"),
        "num_slashes_url": raw.count("/"),
        "num_special_chars": sum(1 for ch in raw if ch in SPECIAL_CHARS),
        "num_digits_url": sum(ch.isdigit() for ch in raw),
        "num_digits_domain": domain_digit_count,
        "digit_ratio_domain": round(domain_digit_count / len(hostname), 4) if hostname else 0.0,
        "num_subdomains": num_subdomains,
        "num_query_params": query_param_count,
        "url_depth": len([seg for seg in path.split("/") if seg]),
        "has_ip_host": int(is_ip_host),
        "has_at_symbol": int("@" in raw),
        "has_double_slash_redirect": int(has_double_slash_redirect),
        "has_https": int(scheme == "https"),
        "has_port": int(port is not None and port not in (80, 443)),
        "is_punycode": int(any(label.startswith("xn--") for label in labels)),
        "is_shortener": int(hostname in KNOWN_SHORTENERS),
        "is_high_abuse_tld": int(tld in HIGH_ABUSE_TLDS),
        "suspicious_keyword_count": len(matched_keywords),
        "has_suspicious_keyword": int(len(matched_keywords) > 0),
        "domain_entropy": round(_shannon_entropy(hostname), 4),
        "hyphen_ratio_domain": round(domain_hyphen_count / len(hostname), 4) if hostname else 0.0,
    }

    return features


def features_to_vector(features: dict) -> list:
    return [features.get(name, 0) for name in FEATURE_NAMES]


def extract_feature_vector(url: str) -> list:
    return features_to_vector(extract_features(url))
