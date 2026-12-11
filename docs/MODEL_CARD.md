# PhishGuard Model Card — `v1.0.0`

Generated: 2026-12-11 12:22 UTC

## Model Overview
- **Version Tag**: `v1.0.0`
- **Algorithm**: `HistGradientBoostingClassifier` (scikit-learn)
- **Input Representation**: 29 URL-only lexical, structural, entropy, TLD, hosting, and brand-lookalike features (`app/ml/features.py`).
- **Explainability**: Symmetric baseline-referenced log-odds feature contributions (`app/ml/explain.py`), translated into non-expert plain-English reasons.
- **Thresholds**: `phishing >= 0.60`, `suspicious >= 0.40`, `safe < 0.40` (tuned on Day 5 to reduce false positives while maintaining F1 >= 0.92; overridden by admin allow/block lists).

## Dataset Sources & Split
- **Total URLs**: 3994 (1994 phishing, 2000 benign)
- **Split Strategy**: `StratifiedGroupKFold(n_splits=5, group=registered_domain)` (Train: 3196, Held-out Test: 798)
- **Sources**:
- `tranco`: 2000 URLs
- `phishtank`: 1694 URLs
- `openphish`: 300 URLs

> **Collection Safety Note**: Phishing URLs are collected from public threat feeds (`OpenPhish`, `PhishTank`) strictly as text feeds. Benign URLs are sampled from the `Tranco` top-1M list augmented with realistic benign subdomains/paths plus curated official brand/documentation URLs. Live phishing pages are never fetched outside a sandbox.

## Held-Out Test Set Metrics
| Metric | Score |
| :--- | :--- |
| **F1 Score** | **0.9512** |
| **Precision** | 0.9737 |
| **Recall** | 0.9296 |
| **ROC-AUC** | 0.9875 |

### Confusion Matrix (Held-Out Test Set, n=798)
| | Predicted Safe (0) | Predicted Phishing (1) |
| :--- | :---: | :---: |
| **Actual Safe (0)** | 390 (TN) | 10 (FP) |
| **Actual Phishing (1)** | 28 (FN) | 370 (TP) |

## Top Contributing Features (Permutation Importance on Held-Out Set)
| Feature | Mean Importance |
| :--- | :---: |
| `subdomain_length` | 0.1267 |
| `subdomain_entropy` | 0.0856 |
| `suspicious_token_count` | 0.0319 |
| `path_depth` | 0.0222 |
| `is_risky_tld` | 0.0174 |
| `num_digits` | 0.0161 |
| `max_label_length` | 0.0116 |
| `num_hyphens` | 0.0115 |
| `digit_ratio` | 0.0094 |
| `hostname_entropy` | 0.0088 |

## Known Weaknesses & Limitations
1. **URL-only lexical visibility**: Without page-content inspection, compromised legitimate websites (e.g., an attacker uploading a phishing kit to a normal WordPress site with a clean domain) may resemble benign URLs unless caught by blocklists or optional sandboxed page checks.
2. **Free-hosting & URL shortener trade-off**: Attackers heavily abuse platforms like `workers.dev`, `github.io`, and link shorteners; benign developer or marketing links on the same platforms can trigger higher suspicion scores and should be allow-listed by the IT admin if used internally.
3. **Synthetic benign path augmentation**: Tranco provides root domains rather than full URLs, so benign path/subdomain diversity is partially simulated and supplemented by curated references.
4. **Concept drift**: Phishing infrastructure evolves rapidly; periodic retraining from updated public feeds and staff false-positive reports via the retraining command is required.
