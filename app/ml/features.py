"""URL parsing, normalization, and engineered lexical/structural feature extraction."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urlparse

import tldextract

# Avoid live network calls inside tldextract during feature extraction
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

SUSPICIOUS_TOKENS = (
    "login",
    "signin",
    "verify",
    "verification",
    "update",
    "secure",
    "security",
    "account",
    "banking",
    "confirm",
    "password",
    "credential",
    "wallet",
    "suspend",
    "unlock",
    "webscr",
    "invoice",
    "auth",
    "recover",
    "support",
)

OFFICIAL_BRAND_DOMAINS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com", "azure.com"},
    "google": {"google.com", "gmail.com", "youtube.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "citibank": {"citibank.com", "citi.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com"},
    "github": {"github.com"},
    "stripe": {"stripe.com"},
}

PROTECTED_BRANDS = tuple(OFFICIAL_BRAND_DOMAINS.keys())

RISKY_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "online", "site",
    "icu", "vip", "work", "click", "link", "live", "rest", "zip", "mov",
    "cfd", "sbs", "shop", "buzz", "info", "cyou", "monster",
}

FREE_HOSTING_SUFFIXES = (
    "workers.dev",
    "pages.dev",
    "github.io",
    "gitlab.io",
    "netlify.app",
    "vercel.app",
    "herokuapp.com",
    "weebly.com",
    "wixsite.com",
    "blogspot.com",
    "firebaseapp.com",
    "web.app",
    "glitch.me",
    "replit.app",
    "duckdns.org",
    "ngrok.io",
    "ngrok-free.app",
    "sites.google.com",
    "storage.googleapis.com",
    "s3.amazonaws.com",
)

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "tr.ee",
    "rb.gy",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "ow.ly",
    "buff.ly",
    "rebrand.ly",
}


@dataclass(frozen=True)
class ParsedUrl:
    """Normalized URL components."""

    raw_url: str
    normalized_url: str
    scheme: str
    hostname: str
    domain: str
    subdomain: str
    tld: str
    path: str
    query: str


@dataclass(frozen=True)
class UrlFeatureResult:
    """Extracted numeric features plus human-readable signal context for explanations."""

    parts: ParsedUrl
    features: dict[str, float]
    matched_tokens: tuple[str, ...]
    lookalike_brand: str
    lookalike_distance: int
    embedded_brand: str
    free_hosting_suffix: str


def normalize_url(raw_url: str) -> str:
    """Normalize scheme/host casing and strip surrounding whitespace."""
    candidate = raw_url.strip()
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "http").lower()
    netloc = parsed.netloc.lower()
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def parse_url_parts(raw_url: str) -> ParsedUrl:
    """Parse a URL into canonical components without making network calls."""
    norm = normalize_url(raw_url)
    parsed = urlparse(norm)
    hostname = (parsed.hostname or "").lower()
    ext = _EXTRACTOR(hostname)
    registered_domain = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else hostname
    return ParsedUrl(
        raw_url=raw_url,
        normalized_url=norm,
        scheme=parsed.scheme.lower(),
        hostname=hostname,
        domain=registered_domain,
        subdomain=ext.subdomain.lower(),
        tld=ext.suffix.lower(),
        path=parsed.path or "",
        query=parsed.query or "",
    )


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_ip_address(hostname: str) -> bool:
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def detect_brand_signals(parts: ParsedUrl) -> tuple[int, str, str]:
    """Detect typosquatting lookalike distance and brand name embedded on an unofficial domain."""
    reg_domain = parts.domain
    sld = reg_domain.split(".")[0] if "." in reg_domain else reg_domain
    host_labels = [lbl for lbl in re.split(r"[.\-_]", parts.hostname) if len(lbl) >= 4]
    sub_and_path = f"{parts.subdomain} {parts.path}".lower()

    best_dist = 10
    best_brand = ""
    embedded_brand = ""

    is_free_host = any(
        parts.hostname == sfx or parts.hostname.endswith(f".{sfx}")
        for sfx in FREE_HOSTING_SUFFIXES
    )

    for brand in PROTECTED_BRANDS:
        official_set = OFFICIAL_BRAND_DOMAINS[brand]
        if not is_free_host and reg_domain in official_set:
            # Official brand domain is safe; do not treat it as a lookalike.
            return 10, "", ""

        if brand in sub_and_path and not embedded_brand:
            embedded_brand = brand

        for lbl in host_labels:
            if brand in lbl:
                best_dist = min(best_dist, 1)
                if not best_brand:
                    best_brand = brand
                continue
            dist = _levenshtein(lbl, brand)
            if dist < best_dist:
                best_dist = dist
                best_brand = brand

    return best_dist, best_brand, embedded_brand


FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "subdomain_length",
    "path_length",
    "query_length",
    "path_depth",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "digit_ratio",
    "subdomain_digit_ratio",
    "num_special_chars",
    "subdomain_depth",
    "max_label_length",
    "is_https",
    "has_ip_host",
    "has_at_symbol",
    "has_punycode",
    "has_double_slash_path",
    "is_shortener_domain",
    "is_free_hosting",
    "is_risky_tld",
    "hostname_entropy",
    "subdomain_entropy",
    "path_entropy",
    "suspicious_token_count",
    "brand_lookalike_flag",
    "brand_embedded_flag",
    "min_brand_distance",
]


def extract_url_feature_details(raw_url: str) -> UrlFeatureResult:
    """Extract numeric features plus context metadata for plain-English explanations."""
    parts = parse_url_parts(raw_url)
    url = parts.normalized_url
    host = parts.hostname
    lower_url = url.lower()

    url_len = len(url)
    digits = sum(ch.isdigit() for ch in url)
    sub_digits = sum(ch.isdigit() for ch in parts.subdomain)
    special_chars = sum(url.count(ch) for ch in ("?", "=", "&", "%", "_", "~", ";"))
    sub_parts = [s for s in parts.subdomain.split(".") if s] if parts.subdomain else []
    host_labels = [lbl for lbl in host.split(".") if lbl]
    max_label_len = max((len(lbl) for lbl in host_labels), default=0)
    path_segments = [seg for seg in parts.path.split("/") if seg]

    matched_tokens = tuple(tok for tok in SUSPICIOUS_TOKENS if tok in lower_url)
    brand_dist, lookalike_brand, embedded_brand = detect_brand_signals(parts)
    is_lookalike = 1.0 if (1 <= brand_dist <= 2 and lookalike_brand) else 0.0

    free_suffix = next(
        (sfx for sfx in FREE_HOSTING_SUFFIXES if host == sfx or host.endswith(f".{sfx}")),
        "",
    )
    is_shortener = 1.0 if parts.domain in SHORTENER_DOMAINS else 0.0

    features = {
        "url_length": float(url_len),
        "hostname_length": float(len(host)),
        "subdomain_length": float(len(parts.subdomain)),
        "path_length": float(len(parts.path)),
        "query_length": float(len(parts.query)),
        "path_depth": float(len(path_segments)),
        "num_dots": float(host.count(".")),
        "num_hyphens": float(host.count("-")),
        "num_digits": float(digits),
        "digit_ratio": round(float(digits / max(url_len, 1)), 4),
        "subdomain_digit_ratio": round(float(sub_digits / max(len(parts.subdomain), 1)), 4) if parts.subdomain else 0.0,
        "num_special_chars": float(special_chars),
        "subdomain_depth": float(len(sub_parts)),
        "max_label_length": float(max_label_len),
        "is_https": 1.0 if parts.scheme == "https" else 0.0,
        "has_ip_host": 1.0 if _is_ip_address(host) else 0.0,
        "has_at_symbol": 1.0 if "@" in url else 0.0,
        "has_punycode": 1.0 if "xn--" in host else 0.0,
        "has_double_slash_path": 1.0 if "//" in parts.path else 0.0,
        "is_shortener_domain": is_shortener,
        "is_free_hosting": 1.0 if free_suffix else 0.0,
        "is_risky_tld": 1.0 if parts.tld in RISKY_TLDS else 0.0,
        "hostname_entropy": round(shannon_entropy(host), 4),
        "subdomain_entropy": round(shannon_entropy(parts.subdomain), 4),
        "path_entropy": round(shannon_entropy(parts.path), 4),
        "suspicious_token_count": float(len(matched_tokens)),
        "brand_lookalike_flag": is_lookalike,
        "brand_embedded_flag": 1.0 if embedded_brand else 0.0,
        "min_brand_distance": float(min(brand_dist, 10)),
    }

    return UrlFeatureResult(
        parts=parts,
        features=features,
        matched_tokens=matched_tokens,
        lookalike_brand=lookalike_brand if is_lookalike >= 1.0 else "",
        lookalike_distance=brand_dist if is_lookalike >= 1.0 else 10,
        embedded_brand=embedded_brand,
        free_hosting_suffix=free_suffix,
    )


def extract_url_features(raw_url: str) -> dict[str, float]:
    """Extract numeric lexical/structural features from a URL string."""
    return extract_url_feature_details(raw_url).features


def features_to_vector(features: dict[str, float]) -> list[float]:
    """Convert feature dict to ordered list matching FEATURE_NAMES."""
    return [float(features[name]) for name in FEATURE_NAMES]
