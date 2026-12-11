"""Per-feature model attribution and plain-English explanation generator."""

from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np

from app.ml.features import FEATURE_NAMES, UrlFeatureResult, features_to_vector


@dataclass(frozen=True)
class FeatureContribution:
    """Single feature contribution toward phishing risk (positive = riskier, negative = safer)."""

    feature: str
    value: float
    contribution: float


def _logit(prob: float) -> float:
    p = min(max(float(prob), 1e-5), 1.0 - 1e-5)
    return math.log(p / (1.0 - p))


def compute_feature_contributions(
    model,
    features: dict[str, float],
    benign_baseline: list[float],
    feature_names: list[str] | None = None,
) -> list[FeatureContribution]:
    """Compute symmetric baseline-referenced log-odds attributions for each feature.

    Uses a single vectorized batch prediction across 2*N perturbations so explanations
    reflect actual model sensitivity in < 2ms per URL.
    """
    names = feature_names or FEATURE_NAMES
    x_vec = np.asarray(features_to_vector(features), dtype=np.float32)
    b_vec = np.asarray(benign_baseline, dtype=np.float32)
    n_features = len(names)

    # Batch: [x, b, x_{-0}+b_0, ..., x_{-(n-1)}+b_{n-1}, b_{-0}+x_0, ..., b_{-(n-1)}+x_{n-1}]
    batch = np.empty((2 + 2 * n_features, n_features), dtype=np.float32)
    batch[0] = x_vec
    batch[1] = b_vec
    for idx in range(n_features):
        x_masked = x_vec.copy()
        x_masked[idx] = b_vec[idx]
        batch[2 + idx] = x_masked

        b_swapped = b_vec.copy()
        b_swapped[idx] = x_vec[idx]
        batch[2 + n_features + idx] = b_swapped

    probs = model.predict_proba(batch)[:, 1]
    logit_x = _logit(probs[0])
    logit_b = _logit(probs[1])

    contributions: list[FeatureContribution] = []
    for idx, name in enumerate(names):
        logit_x_without_i = _logit(probs[2 + idx])
        logit_b_with_i = _logit(probs[2 + n_features + idx])
        phi = 0.5 * ((logit_x - logit_x_without_i) + (logit_b_with_i - logit_b))
        contributions.append(
            FeatureContribution(
                feature=name,
                value=float(x_vec[idx]),
                contribution=round(float(phi), 4),
            )
        )

    contributions.sort(key=lambda item: abs(item.contribution), reverse=True)
    return contributions


def _sentence_for_risk_feature(contrib: FeatureContribution, details: UrlFeatureResult) -> str | None:
    """Translate a risk-increasing feature contribution into a plain-English sentence."""
    f = contrib.feature
    v = contrib.value
    parts = details.parts

    if f == "has_ip_host" and v >= 1.0:
        return f"The link points directly to a raw IP address ({parts.hostname}) instead of a registered company domain."
    if f == "brand_lookalike_flag" and v >= 1.0 and details.lookalike_brand:
        return (
            f"The web address closely mimics '{details.lookalike_brand}' "
            f"(lookalike spelling on '{parts.domain}'), which is a common phishing tactic."
        )
    if f == "brand_embedded_flag" and v >= 1.0 and details.embedded_brand:
        return (
            f"The link mentions '{details.embedded_brand}' in the subdomain or path, "
            f"even though the actual domain is '{parts.domain}'."
        )
    if f == "min_brand_distance" and v <= 2.0 and details.lookalike_brand:
        return f"The domain name is only {int(v)} character(s) away from the brand '{details.lookalike_brand}'."
    if f == "has_punycode" and v >= 1.0:
        return "The domain uses punycode encoding ('xn--'), which can disguise lookalike international characters."
    if f == "is_free_hosting" and v >= 1.0 and details.free_hosting_suffix:
        return (
            f"The site is hosted on a free hosting platform ('{details.free_hosting_suffix}'), "
            "which attackers frequently use for temporary phishing pages."
        )
    if f == "is_shortener_domain" and v >= 1.0:
        return f"The link uses a URL shortener ('{parts.domain}') that hides the final destination."
    if f == "is_risky_tld" and v >= 1.0:
        return f"The address uses a '.{parts.tld}' domain ending frequently seen in phishing campaigns."
    if f == "suspicious_token_count" and v >= 1.0 and details.matched_tokens:
        sample_tokens = ", ".join(f"'{t}'" for t in details.matched_tokens[:3])
        return f"The URL contains account or login keywords ({sample_tokens}) often used to trick staff into signing in."
    if f == "is_https" and v < 1.0:
        return "The link uses unencrypted HTTP instead of HTTPS."
    if f == "has_at_symbol" and v >= 1.0:
        return "The URL contains an '@' symbol, which can obscure the real destination server."
    if f == "has_double_slash_path" and v >= 1.0:
        return "The URL path contains an extra '//' sequence that can mask redirection behavior."
    if f in {"subdomain_entropy", "hostname_entropy", "max_label_length", "subdomain_length"} and v > 0:
        if details.features["subdomain_entropy"] >= 3.4 or details.features["max_label_length"] >= 20:
            return (
                f"The subdomain or host name ('{parts.hostname}') looks unusually long or randomly generated."
            )
    if f in {"subdomain_digit_ratio", "num_digits", "digit_ratio"} and v > 0:
        if details.features["subdomain_digit_ratio"] >= 0.15 or details.features["num_digits"] >= 6:
            return "The web address contains an unusual cluster of numbers typical of auto-generated phishing links."
    if f in {"url_length", "path_length", "query_length", "num_special_chars"} and v > 0:
        if details.features["url_length"] >= 75 or details.features["num_special_chars"] >= 4:
            return f"The URL is unusually long ({int(details.features['url_length'])} characters) with complex parameters."
    if f == "num_hyphens" and v >= 2.0:
        return f"The domain uses multiple hyphens ({int(v)}), a common pattern in deceptive lookalike domains."
    if f == "subdomain_depth" and v >= 3.0:
        return f"The address chains {int(v)} subdomain levels to appear more official."
    return None


def _sentence_for_safe_feature(contrib: FeatureContribution, details: UrlFeatureResult) -> str | None:
    """Translate a risk-decreasing feature contribution into a reassuring plain-English sentence."""
    f = contrib.feature
    v = contrib.value
    parts = details.parts

    if f == "is_https" and v >= 1.0:
        return "The link uses encrypted HTTPS."
    if f == "brand_lookalike_flag" and v < 1.0:
        return f"The domain '{parts.domain}' does not imitate a protected brand name."
    if f == "is_free_hosting" and v < 1.0:
        return "The domain is not hosted on an anonymous free-hosting platform."
    if f == "is_risky_tld" and v < 1.0 and parts.tld:
        return f"The site uses a standard '.{parts.tld}' domain ending."
    if f in {"subdomain_entropy", "hostname_entropy", "max_label_length"}:
        return f"The host name ('{parts.hostname}') has a clean, predictable structure."
    if f == "suspicious_token_count" and v == 0.0:
        return "No urgent login, verification, or credential-harvesting keywords were found in the link."
    return None


def generate_plain_english_reasons(
    verdict: str,
    details: UrlFeatureResult,
    contributions: list[FeatureContribution],
    max_reasons: int = 4,
) -> list[str]:
    """Produce non-expert plain-English reasons ranked by model feature contribution."""
    reasons: list[str] = []
    seen: set[str] = set()

    def _add(sentence: str | None) -> None:
        if sentence and sentence not in seen and len(reasons) < max_reasons:
            seen.add(sentence)
            reasons.append(sentence)

    if verdict in {"phishing", "suspicious"}:
        # 1. Prioritize features with positive (risk-increasing) model contributions
        risk_contribs = sorted(
            [c for c in contributions if c.contribution > 0.02],
            key=lambda c: c.contribution,
            reverse=True,
        )
        for c in risk_contribs:
            _add(_sentence_for_risk_feature(c, details))

        # 2. Ensure at least 2 clear reasons for flagged URLs using other positive contributors
        if len(reasons) < 2:
            for c in sorted([c for c in contributions if c.contribution > 0], key=lambda c: c.contribution, reverse=True):
                _add(_sentence_for_risk_feature(c, details))
                if len(reasons) >= 2:
                    break

        if len(reasons) < 2:
            _add(
                "The overall pattern of characters, length, and domain structure closely matches known phishing links."
            )
        if len(reasons) < 2:
            _add(
                f"The destination domain ('{details.parts.domain}') scored above the organization's risk threshold."
            )
    else:
        safe_contribs = sorted(
            [c for c in contributions if c.contribution < -0.02],
            key=lambda c: c.contribution,
        )
        for c in safe_contribs:
            _add(_sentence_for_safe_feature(c, details))
            if len(reasons) >= 3:
                break
        if not reasons:
            _add(f"No phishing indicators or lookalike patterns were detected for '{details.parts.domain}'.")

    return reasons
