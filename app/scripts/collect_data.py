"""Collect phishing URLs (OpenPhish, PhishTank) and benign URLs (Tranco / top sites).

NOTE: This script ONLY downloads public feed lists (plain text / CSV / zip).
It NEVER connects to or fetches any live phishing page.
"""

from __future__ import annotations

import argparse
import csv
import io
import logging
import random
import zipfile
from pathlib import Path
from urllib.parse import urlparse

import httpx
import pandas as pd

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("collect_data")

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
RAW_DIR = ROOT_DIR / "data" / "raw"
PROCESSED_DIR = ROOT_DIR / "data" / "processed"

OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHTANK_CSV_URL = "https://data.phishtank.com/data/online-valid.csv"
URLHAUS_TEXT_URL = "https://urlhaus.abuse.ch/downloads/text_online/"
TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
UMBRELLA_ZIP_URL = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"

USER_AGENT = "PhishGuard-DataCollector/0.3 (AI-Engineering-Project; non-interactive-feed-sync)"

# Realistic subdomain mix: bare domains, www, and common functional/auth subdomains
BENIGN_SUBDOMAINS = (
    [""] * 8
    + ["www"] * 5
    + [
        "docs", "app", "support", "blog", "portal", "help", "status", "shop",
        "api", "en", "news", "community", "login", "accounts", "auth", "sso",
        "mail", "dashboard", "developer",
    ]
)

PATH_SEGMENTS = [
    "docs", "guide", "tutorial", "reference", "library", "api", "v1", "v2", "v3",
    "blog", "news", "articles", "posts", "releases", "changelog", "security",
    "products", "pricing", "features", "solutions", "enterprise", "overview",
    "about", "team", "careers", "contact", "support", "help", "faq",
    "login", "signin", "account", "settings", "profile", "dashboard",
    "en", "en-us", "en-gb", "wiki", "questions", "tagged", "projects",
]

QUERY_PAIRS = [
    "q=documentation",
    "page=2&sort=recent",
    "tab=overview",
    "lang=en",
    "utm_source=homepage",
    "ref=nav",
    "category=security",
    "view=summary",
]


def _synthesize_realistic_benign_path(rng: random.Random) -> str:
    """Create a varied benign path/query so the model cannot memorize fixed path lengths."""
    roll = rng.random()
    if roll < 0.25:
        return "/"
    depth = rng.randint(1, 4)
    chosen = [rng.choice(PATH_SEGMENTS) for _ in range(depth)]
    if rng.random() < 0.25:
        chosen.append(str(rng.randint(100, 99999)))
    path = "/" + "/".join(chosen)
    if rng.random() < 0.2:
        path += ".html"
    elif rng.random() < 0.25:
        path += "/"
    if rng.random() < 0.22:
        path += "?" + rng.choice(QUERY_PAIRS)
    return path


def is_valid_http_url(url: str) -> bool:
    """Return True if the URL has http/https scheme and a valid network host."""
    try:
        parsed = urlparse(url.strip())
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc) and "." in parsed.netloc
    except Exception:
        return False


def fetch_openphish(client: httpx.Client, limit: int) -> list[dict[str, str]]:
    """Fetch phishing URLs from OpenPhish community feed."""
    records: list[dict[str, str]] = []
    try:
        logger.info("Fetching OpenPhish feed from %s", OPENPHISH_URL)
        resp = client.get(OPENPHISH_URL, timeout=30.0, follow_redirects=True)
        resp.raise_for_status()
        (RAW_DIR / "openphish_feed.txt").write_text(resp.text, encoding="utf-8")
        for line in resp.text.splitlines():
            url = line.strip()
            if url and is_valid_http_url(url):
                records.append({"url": url, "label": "1", "source": "openphish"})
            if len(records) >= limit:
                break
        logger.info("Collected %d URLs from OpenPhish", len(records))
    except Exception as exc:
        logger.warning("OpenPhish fetch failed: %s", exc)
    return records


def fetch_phishtank(client: httpx.Client, limit: int) -> list[dict[str, str]]:
    """Fetch verified online phishing URLs from PhishTank CSV feed."""
    records: list[dict[str, str]] = []
    try:
        logger.info("Fetching PhishTank feed from %s", PHISHTANK_CSV_URL)
        resp = client.get(PHISHTANK_CSV_URL, timeout=45.0, follow_redirects=True)
        resp.raise_for_status()
        (RAW_DIR / "phishtank_online_valid.csv").write_bytes(resp.content)
        reader = csv.DictReader(io.StringIO(resp.text))
        for row in reader:
            url = (row.get("url") or "").strip()
            if url and is_valid_http_url(url):
                records.append({"url": url, "label": "1", "source": "phishtank"})
            if len(records) >= limit:
                break
        logger.info("Collected %d URLs from PhishTank", len(records))
    except Exception as exc:
        logger.warning("PhishTank fetch failed (often rate-limited without API key): %s", exc)
    return records


def fetch_urlhaus_supplement(client: httpx.Client, limit: int) -> list[dict[str, str]]:
    """Optional supplemental malicious URL feed from abuse.ch URLhaus if PhishTank is unavailable."""
    records: list[dict[str, str]] = []
    try:
        logger.info("Fetching supplemental URLhaus online feed from %s", URLHAUS_TEXT_URL)
        resp = client.get(URLHAUS_TEXT_URL, timeout=30.0, follow_redirects=True)
        resp.raise_for_status()
        (RAW_DIR / "urlhaus_online.txt").write_text(resp.text, encoding="utf-8")
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if is_valid_http_url(line):
                records.append({"url": line, "label": "1", "source": "urlhaus"})
            if len(records) >= limit:
                break
        logger.info("Collected %d URLs from URLhaus", len(records))
    except Exception as exc:
        logger.warning("URLhaus fetch failed: %s", exc)
    return records


def _extract_domains_from_top_zip(content: bytes, limit: int) -> list[str]:
    """Read top-sites CSV inside a zip archive and return domain strings."""
    domains: list[str] = []
    with zipfile.ZipFile(io.BytesIO(content)) as zf:
        csv_names = [n for n in zf.namelist() if n.endswith(".csv")]
        if not csv_names:
            return domains
        with zf.open(csv_names[0]) as f:
            text_stream = io.TextIOWrapper(f, encoding="utf-8", errors="ignore")
            reader = csv.reader(text_stream)
            for row in reader:
                if len(row) >= 2:
                    domain = row[1].strip().lower()
                    if domain and "." in domain:
                        domains.append(domain)
                if len(domains) >= limit:
                    break
    return domains


def fetch_top_sites_benign(client: httpx.Client, target_count: int, seed: int = 42) -> list[dict[str, str]]:
    """Fetch benign domains from Tranco (fallback: Cisco Umbrella) with diverse subdomains and paths."""
    rng = random.Random(seed)
    domains: list[str] = []
    source_name = "tranco"

    cached_tranco = RAW_DIR / "tranco_top1m.csv.zip"
    if cached_tranco.exists() and cached_tranco.stat().st_size > 0:
        logger.info("Using cached Tranco archive at %s", cached_tranco)
        domains = _extract_domains_from_top_zip(cached_tranco.read_bytes(), limit=30000)

    if not domains:
        for name, url in [("tranco", TRANCO_ZIP_URL), ("umbrella", UMBRELLA_ZIP_URL)]:
            try:
                logger.info("Fetching %s top-sites list from %s", name, url)
                resp = client.get(url, timeout=45.0, follow_redirects=True)
                resp.raise_for_status()
                (RAW_DIR / f"{name}_top1m.csv.zip").write_bytes(resp.content)
                domains = _extract_domains_from_top_zip(resp.content, limit=30000)
                if domains:
                    source_name = name
                    break
            except Exception as exc:
                logger.warning("Failed fetching %s top-sites list: %s", name, exc)

    if not domains:
        return []

    rng.shuffle(domains)
    selected = domains[:target_count]
    records: list[dict[str, str]] = []
    for dom in selected:
        sub = rng.choice(BENIGN_SUBDOMAINS)
        host = f"{sub}.{dom}" if sub else dom
        path = _synthesize_realistic_benign_path(rng)
        scheme = "https" if rng.random() < 0.92 else "http"
        url = f"{scheme}://{host}{path}"
        records.append({"url": url, "label": "0", "source": source_name})

    logger.info("Prepared %d benign URLs from %s", len(records), source_name)
    return records


def collect_dataset(max_per_class: int = 2000, seed: int = 42, use_cached_raw: bool = False) -> Path:
    """Download feeds, deduplicate, balance, and write processed dataset CSV + sample CSV."""
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    headers = {"User-Agent": USER_AGENT}
    with httpx.Client(headers=headers) as client:
        phish_records: list[dict[str, str]] = []
        if use_cached_raw and (RAW_DIR / "openphish_feed.txt").exists() and (RAW_DIR / "phishtank_online_valid.csv").exists():
            for line in (RAW_DIR / "openphish_feed.txt").read_text(encoding="utf-8").splitlines():
                u = line.strip()
                if u and is_valid_http_url(u):
                    phish_records.append({"url": u, "label": "1", "source": "openphish"})
            with (RAW_DIR / "phishtank_online_valid.csv").open("r", encoding="utf-8", errors="ignore") as f:
                for row in csv.DictReader(f):
                    u = (row.get("url") or "").strip()
                    if u and is_valid_http_url(u):
                        phish_records.append({"url": u, "label": "1", "source": "phishtank"})
                    if len(phish_records) >= max_per_class:
                        break
        else:
            phish_records = fetch_openphish(client, limit=max_per_class)
            remaining = max_per_class - len(phish_records)
            if remaining > 0:
                phish_records.extend(fetch_phishtank(client, limit=remaining))
            if len(phish_records) < max_per_class // 2:
                phish_records.extend(fetch_urlhaus_supplement(client, limit=max_per_class - len(phish_records)))

        benign_target = max(len(phish_records), min(max_per_class, 2000))
        benign_records = fetch_top_sites_benign(client, target_count=benign_target, seed=seed)

    all_records = phish_records + benign_records
    if not all_records:
        raise RuntimeError("No URLs could be collected from any feed.")

    df = pd.DataFrame(all_records)
    df["label"] = df["label"].astype(int)
    df["url"] = df["url"].str.strip()
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)

    out_path = PROCESSED_DIR / "urls_dataset.csv"
    df.to_csv(out_path, index=False)

    phish_sample = df[df["label"] == 1].sample(n=min(100, int((df["label"] == 1).sum())), random_state=seed)
    benign_sample = df[df["label"] == 0].sample(n=min(100, int((df["label"] == 0).sum())), random_state=seed)
    sample_df = pd.concat([phish_sample, benign_sample], ignore_index=True)
    sample_df = sample_df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    sample_df.to_csv(PROCESSED_DIR / "sample_urls.csv", index=False)

    logger.info(
        "Saved %d total URLs (%d phishing, %d benign) to %s",
        len(df),
        int((df["label"] == 1).sum()),
        int((df["label"] == 0).sum()),
        out_path,
    )
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Collect phishing and benign URL datasets.")
    parser.add_argument("--max-per-class", type=int, default=2000, help="Maximum URLs per class.")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for sampling.")
    parser.add_argument("--use-cached-raw", action="store_true", help="Rebuild dataset from cached raw feeds.")
    args = parser.parse_args()
    collect_dataset(max_per_class=args.max_per_class, seed=args.seed, use_cached_raw=args.use_cached_raw)


if __name__ == "__main__":
    main()
