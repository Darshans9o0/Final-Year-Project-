"""
Lexical/URL-based feature extraction for phishing URL detection.

This module is the single source of truth for turning a raw URL string into
a fixed-length numeric feature vector. It is imported by BOTH
`training/train.py` (to build the training matrix) and `app/predictor.py`
(to score a live request), so the two paths can never drift apart — that
consistency is the whole point of keeping this in its own module.

No network calls, no state, no side effects: pure string -> features.
"""

import ipaddress
import math
from urllib.parse import urlsplit, parse_qs

# --- reference lists (kept intentionally simple/manual, mirroring the
# equivalent heuristics on the Node.js side, rather than pulling in a full
# public-suffix-list dependency) -------------------------------------------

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

# Fixed, ordered feature names. train.py and predictor.py both rely on this
# exact order — never reorder or remove an entry without retraining.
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
    """
    Splits a URL into its parts without silently inventing a scheme. Most
    lexical URL datasets contain bare domains ("example.com/path") with no
    "http://" prefix; urlsplit() would otherwise dump the whole thing into
    `.path` and leave `.hostname` empty. Prefixing "//" (not a fabricated
    scheme) makes urlsplit treat it as network-location-first, which
    correctly recovers the hostname whether or not a scheme was present.
    """
    raw = url.strip()
    try:
        parts = urlsplit(raw) if "://" in raw else urlsplit("//" + raw.lstrip("/"))
        hostname = (parts.hostname or "").lower()
    except ValueError:
        # Malformed input urlsplit refuses to parse (e.g. stray "[" / "]"
        # that looks like an invalid bracketed IPv6 host). Fall back to an
        # empty parse rather than propagating — a garbled URL should just
        # score as "no recognizable structure", never crash the pipeline.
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
    """
    Extracts a fixed set of lexical/structural features from a raw URL
    string. Returns a dict keyed by FEATURE_NAMES. Never raises on
    malformed input — worst case, most features come back as 0/False.
    """
    if not isinstance(url, str) or not url.strip():
        return {name: 0 for name in FEATURE_NAMES}

    try:
        return _extract_features_unsafe(url)
    except Exception:
        # Defense in depth on top of _safe_split's own handling — a truly
        # pathological input (this runs against both a training CSV of
        # hundreds of thousands of scraped URLs and live user input) should
        # degrade to "no recognizable structure", never take the pipeline down.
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

    # A legitimate scheme contributes exactly one "//" (right after the
    # colon). Any extra "//" beyond that is a classic disguised-destination
    # / open-redirect pattern, e.g. "trusted.com//evil.com".
    expected_double_slashes = 1 if has_scheme else 0
    has_double_slash_redirect = raw.count("//") > expected_double_slashes

    port = None
    try:
        port = parts.port
    except ValueError:
        port = None  # non-numeric/invalid port in a malformed URL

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
    """Orders a feature dict into a list matching FEATURE_NAMES exactly."""
    return [features.get(name, 0) for name in FEATURE_NAMES]


def extract_feature_vector(url: str) -> list:
    """Convenience wrapper: raw URL string straight to an ordered numeric vector."""
    return features_to_vector(extract_features(url))
