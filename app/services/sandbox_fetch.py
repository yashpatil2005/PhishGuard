"""Optional sandboxed headless browser inspection with SSRF guards and strict timeouts."""

from __future__ import annotations

import ipaddress
import re
import shutil
import socket
import subprocess
import tempfile
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

import httpx

from app.config import get_settings
from app.ml.features import OFFICIAL_BRAND_DOMAINS, PROTECTED_BRANDS, parse_url_parts


@dataclass
class SandboxFetchResult:
    """Signals extracted safely from a sandboxed headless browser fetch."""

    attempted: bool = False
    status: str = "skipped"  # skipped | ok | blocked_ssrf | timeout | unavailable | error
    page_title: str = ""
    has_password_input: bool = False
    has_external_form_action: bool = False
    brand_mismatch_in_title: str = ""
    risk_boost: float = 0.0
    reasons: list[str] = field(default_factory=list)
    error: str | None = None


class _DomSignalParser(HTMLParser):
    """Minimal HTML parser extracting title, password inputs, and form actions."""

    def __init__(self) -> None:
        super().__init__()
        self._in_title = False
        self.title_chunks: list[str] = []
        self.has_password_input = False
        self.form_actions: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag_l == "title":
            self._in_title = True
        elif tag_l == "input" and attr_map.get("type", "").lower() == "password":
            self.has_password_input = True
        elif tag_l == "form" and attr_map.get("action"):
            self.form_actions.append(attr_map["action"])

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_chunks.append(data)


def validate_public_fetch_target(raw_url: str) -> str:
    """Reject non-HTTP(S) URLs and private/loopback/link-local hosts to prevent SSRF."""
    parsed = urlparse(raw_url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Sandboxed fetch only permits http:// and https:// URLs.")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Missing hostname for sandboxed fetch.")

    if hostname.lower() in {"localhost", "localhost.localdomain"}:
        raise ValueError("SSRF guard blocked loopback hostname.")

    # Direct IP literal check
    try:
        ip_obj = ipaddress.ip_address(hostname.strip("[]"))
        if _is_disallowed_ip(ip_obj):
            raise ValueError(f"SSRF guard blocked non-public IP address ({ip_obj}).")
        return raw_url
    except ValueError as exc:
        if "SSRF guard" in str(exc):
            raise

    # DNS resolution check
    try:
        infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{hostname}': {exc}") from exc

    for info in infos:
        addr = info[4][0]
        ip_obj = ipaddress.ip_address(addr)
        if _is_disallowed_ip(ip_obj):
            raise ValueError(f"SSRF guard blocked non-public resolved IP ({ip_obj}).")

    return raw_url


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def analyze_dom_signals(url: str, html: str) -> SandboxFetchResult:
    """Extract phishing-relevant page signals from sandbox-fetched HTML without executing scripts."""
    parser = _DomSignalParser()
    try:
        parser.feed(html[:250_000])
    except Exception:
        pass

    parts = parse_url_parts(url)
    title = re.sub(r"\s+", " ", "".join(parser.title_chunks)).strip()[:160]
    title_l = title.lower()

    external_form = False
    for action in parser.form_actions:
        if action.startswith(("http://", "https://")):
            action_domain = parse_url_parts(action).domain
            if action_domain and action_domain != parts.domain:
                external_form = True
                break

    brand_mismatch = ""
    for brand in PROTECTED_BRANDS:
        if brand in title_l and parts.domain not in OFFICIAL_BRAND_DOMAINS[brand]:
            brand_mismatch = brand
            break

    reasons: list[str] = []
    boost = 0.0
    if brand_mismatch and parser.has_password_input:
        boost += 0.35
        reasons.append(
            f"Sandboxed page inspection found a password login form whose title mentions '{brand_mismatch}' on an unrelated domain ('{parts.domain}')."
        )
    elif brand_mismatch:
        boost += 0.20
        reasons.append(
            f"Sandboxed page inspection found the page title referencing '{brand_mismatch}' while hosted on '{parts.domain}'."
        )
    elif parser.has_password_input and external_form:
        boost += 0.30
        reasons.append(
            "Sandboxed page inspection detected a password form submitting credentials to an external domain."
        )

    return SandboxFetchResult(
        attempted=True,
        status="ok",
        page_title=title,
        has_password_input=parser.has_password_input,
        has_external_form_action=external_form,
        brand_mismatch_in_title=brand_mismatch,
        risk_boost=round(boost, 4),
        reasons=reasons,
    )


def find_chromium_binary() -> str | None:
    """Locate a Chromium/Chrome/Edge binary for local sandboxed headless inspection."""
    settings = get_settings()
    if settings.chromium_binary and Path(settings.chromium_binary).exists():
        return settings.chromium_binary

    for cmd in ("chromium", "chromium-browser", "google-chrome", "chrome", "msedge"):
        found = shutil.which(cmd)
        if found:
            return found

    win_candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    for candidate in win_candidates:
        if Path(candidate).exists():
            return candidate
    return None


def _run_local_headless_fetch(url: str, timeout_seconds: float) -> str:
    binary = find_chromium_binary()
    if not binary:
        raise FileNotFoundError("No headless Chromium/Chrome/Edge binary found for local sandbox fetch.")

    with tempfile.TemporaryDirectory(prefix="phishguard_sandbox_") as tmpdir:
        cmd = [
            binary,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--incognito",
            "--no-first-run",
            "--disable-extensions",
            "--disable-sync",
            "--disable-background-networking",
            "--mute-audio",
            f"--user-data-dir={tmpdir}",
            "--virtual-time-budget=2500",
            "--dump-dom",
            url,
        ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=timeout_seconds,
            check=False,
        )
        return proc.stdout or ""


def inspect_page_in_sandbox(raw_url: str, timeout_seconds: float | None = None) -> SandboxFetchResult:
    """Safely inspect a URL in a sandboxed headless browser with SSRF checks and timeout."""
    settings = get_settings()
    if not settings.enable_sandbox_fetch:
        return SandboxFetchResult(attempted=False, status="skipped", error="Sandbox fetch disabled.")

    timeout = timeout_seconds or settings.sandbox_timeout_seconds
    try:
        safe_url = validate_public_fetch_target(raw_url)
    except ValueError as exc:
        return SandboxFetchResult(attempted=True, status="blocked_ssrf", error=str(exc))

    # Prefer isolated Docker sandbox service when configured
    if settings.sandbox_browser_url:
        try:
            resp = httpx.post(
                f"{settings.sandbox_browser_url.rstrip('/')}/inspect",
                json={"url": safe_url, "timeout_seconds": timeout},
                timeout=timeout + 2.0,
            )
            resp.raise_for_status()
            payload = resp.json()
            if payload.get("status") != "ok":
                return SandboxFetchResult(
                    attempted=True,
                    status=payload.get("status", "error"),
                    error=payload.get("error"),
                )
            return analyze_dom_signals(safe_url, payload.get("html", ""))
        except httpx.TimeoutException:
            return SandboxFetchResult(attempted=True, status="timeout", error=f"Sandbox fetch timed out after {timeout}s.")
        except Exception as exc:
            return SandboxFetchResult(attempted=True, status="error", error=str(exc))

    # Local isolated headless browser subprocess fallback
    try:
        html = _run_local_headless_fetch(safe_url, timeout_seconds=timeout)
        return analyze_dom_signals(safe_url, html)
    except subprocess.TimeoutExpired:
        return SandboxFetchResult(attempted=True, status="timeout", error=f"Sandbox fetch timed out after {timeout}s.")
    except FileNotFoundError as exc:
        return SandboxFetchResult(attempted=True, status="unavailable", error=str(exc))
    except Exception as exc:
        return SandboxFetchResult(attempted=True, status="error", error=str(exc))
