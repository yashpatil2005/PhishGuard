"""Train the PhishGuard URL classifier, evaluate on a held-out test set, and generate a Model Card."""

from __future__ import annotations

import argparse
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

from app.config import get_settings
from app.db.models import ModelVersion
from app.db.session import SessionLocal, init_db
from app.ml.features import FEATURE_NAMES, extract_url_features, features_to_vector, parse_url_parts

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("train_model")

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
DEFAULT_DATASET = ROOT_DIR / "data" / "processed" / "urls_dataset.csv"
DEFAULT_MODEL_OUT = ROOT_DIR / "models" / "phishguard_model.joblib"
DEFAULT_MODEL_CARD = ROOT_DIR / "docs" / "MODEL_CARD.md"


def build_feature_matrix(urls: list[str]) -> tuple[np.ndarray, list[str]]:
    """Extract feature matrix and registered domains for domain-grouped splitting."""
    vectors: list[list[float]] = []
    domains: list[str] = []
    for url in urls:
        feats = extract_url_features(url)
        vectors.append(features_to_vector(feats))
        domains.append(parse_url_parts(url).domain or url)
    return np.asarray(vectors, dtype=np.float32), domains


def write_model_card(
    card_path: Path,
    version_tag: str,
    algorithm: str,
    dataset_summary: dict,
    metrics: dict,
    top_features: list[dict],
) -> None:
    """Write or refresh docs/MODEL_CARD.md with dataset provenance, metrics, and weaknesses."""
    cm = metrics["confusion_matrix"]
    tn, fp = cm[0]
    fn, tp = cm[1]
    sources_md = "\n".join(
        f"- `{src}`: {cnt} URLs" for src, cnt in dataset_summary.get("sources", {}).items()
    )
    feat_rows = "\n".join(
        f"| `{item['feature']}` | {item['importance']:.4f} |" for item in top_features[:10]
    )

    content = f"""# PhishGuard Model Card — `{version_tag}`

Generated: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}

## Model Overview
- **Version Tag**: `{version_tag}`
- **Algorithm**: `{algorithm}` (scikit-learn)
- **Input Representation**: {len(FEATURE_NAMES)} URL-only lexical, structural, entropy, TLD, hosting, and brand-lookalike features (`app/ml/features.py`).
- **Explainability**: Symmetric baseline-referenced log-odds feature contributions (`app/ml/explain.py`), translated into non-expert plain-English reasons.
- **Thresholds**: `phishing >= 0.60`, `suspicious >= 0.40`, `safe < 0.40` (tuned on Day 5 to reduce false positives while maintaining F1 >= 0.92; overridden by admin allow/block lists).

## Dataset Sources & Split
- **Total URLs**: {dataset_summary['total_urls']} ({dataset_summary['phishing_urls']} phishing, {dataset_summary['benign_urls']} benign)
- **Split Strategy**: `{dataset_summary['split_strategy']}` (Train: {metrics['train_size']}, Held-out Test: {metrics['test_size']})
- **Sources**:
{sources_md}

> **Collection Safety Note**: Phishing URLs are collected from public threat feeds (`OpenPhish`, `PhishTank`) strictly as text feeds. Benign URLs are sampled from the `Tranco` top-1M list augmented with realistic benign subdomains/paths plus curated official brand/documentation URLs. Live phishing pages are never fetched outside a sandbox.

## Held-Out Test Set Metrics
| Metric | Score |
| :--- | :--- |
| **F1 Score** | **{metrics['f1']:.4f}** |
| **Precision** | {metrics['precision']:.4f} |
| **Recall** | {metrics['recall']:.4f} |
| **ROC-AUC** | {metrics['roc_auc']:.4f} |

### Confusion Matrix (Held-Out Test Set, n={metrics['test_size']})
| | Predicted Safe (0) | Predicted Phishing (1) |
| :--- | :---: | :---: |
| **Actual Safe (0)** | {tn} (TN) | {fp} (FP) |
| **Actual Phishing (1)** | {fn} (FN) | {tp} (TP) |

## Top Contributing Features (Permutation Importance on Held-Out Set)
| Feature | Mean Importance |
| :--- | :---: |
{feat_rows}

## Known Weaknesses & Limitations
1. **URL-only lexical visibility**: Without page-content inspection, compromised legitimate websites (e.g., an attacker uploading a phishing kit to a normal WordPress site with a clean domain) may resemble benign URLs unless caught by blocklists or optional sandboxed page checks.
2. **Free-hosting & URL shortener trade-off**: Attackers heavily abuse platforms like `workers.dev`, `github.io`, and link shorteners; benign developer or marketing links on the same platforms can trigger higher suspicion scores and should be allow-listed by the IT admin if used internally.
3. **Synthetic benign path augmentation**: Tranco provides root domains rather than full URLs, so benign path/subdomain diversity is partially simulated and supplemented by curated references.
4. **Concept drift**: Phishing infrastructure evolves rapidly; periodic retraining from updated public feeds and staff false-positive reports via the retraining command is required.
"""
    card_path.parent.mkdir(parents=True, exist_ok=True)
    card_path.write_text(content, encoding="utf-8")
    logger.info("Updated Model Card at %s", card_path)


def train_model(
    dataset_path: Path = DEFAULT_DATASET,
    model_out: Path = DEFAULT_MODEL_OUT,
    version_tag: str = "v1.0.0",
    notes: str = "Release model with tuned 0.60 phishing / 0.40 suspicious thresholds",
    activate: bool = True,
    card_path: Path | None = DEFAULT_MODEL_CARD,
    threshold_phishing: float = 0.60,
    threshold_suspicious: float = 0.40,
) -> dict:
    """Train HistGradientBoostingClassifier with domain-grouped held-out split."""
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset not found at {dataset_path}. Run collect_data.py first.")

    df = pd.read_csv(dataset_path)
    df = df.dropna(subset=["url", "label"]).drop_duplicates(subset=["url"]).reset_index(drop=True)
    urls = df["url"].astype(str).tolist()
    y = df["label"].astype(int).to_numpy()

    logger.info("Extracting %d features for %d URLs...", len(FEATURE_NAMES), len(urls))
    X, domains = build_feature_matrix(urls)

    splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    train_idx, test_idx = next(splitter.split(X, y, groups=domains))

    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    clf = HistGradientBoostingClassifier(
        max_iter=200,
        learning_rate=0.07,
        max_depth=6,
        min_samples_leaf=20,
        l2_regularization=1.0,
        random_state=42,
    )
    clf.fit(X_train, y_train)

    y_prob = clf.predict_proba(X_test)[:, 1]
    y_pred = (y_prob >= threshold_phishing).astype(int)

    metrics = {
        "f1": round(float(f1_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "test_size": int(len(y_test)),
        "train_size": int(len(y_train)),
    }

    # Benign baseline reference vector from training split only (for local feature attributions)
    benign_mask = y_train == 0
    benign_baseline = np.median(X_train[benign_mask], axis=0).astype(float).tolist()

    # Permutation importance on held-out test set for observability
    perm = permutation_importance(clf, X_test, y_test, n_repeats=5, random_state=42, scoring="f1")
    top_features = sorted(
        [
            {"feature": name, "importance": round(float(imp), 4)}
            for name, imp in zip(FEATURE_NAMES, perm.importances_mean)
        ],
        key=lambda item: item["importance"],
        reverse=True,
    )
    metrics["top_features"] = top_features[:10]

    source_counts = df["source"].value_counts().to_dict() if "source" in df.columns else {}
    dataset_summary = {
        "dataset_path": str(dataset_path.relative_to(ROOT_DIR)) if dataset_path.is_relative_to(ROOT_DIR) else str(dataset_path),
        "total_urls": int(len(df)),
        "phishing_urls": int((y == 1).sum()),
        "benign_urls": int((y == 0).sum()),
        "sources": {str(k): int(v) for k, v in source_counts.items()},
        "split_strategy": "StratifiedGroupKFold(n_splits=5, group=registered_domain)",
    }

    model_out.parent.mkdir(parents=True, exist_ok=True)
    artifact = {
        "version_tag": version_tag,
        "algorithm": "HistGradientBoostingClassifier",
        "feature_names": FEATURE_NAMES,
        "benign_baseline": benign_baseline,
        "threshold_phishing": threshold_phishing,
        "threshold_suspicious": threshold_suspicious,
        "metrics": metrics,
        "dataset_summary": dataset_summary,
        "model": clf,
    }
    joblib.dump(artifact, model_out)
    logger.info("Saved model artifact to %s", model_out)
    logger.info("Held-out test metrics: %s", json.dumps(metrics))

    if card_path is not None:
        write_model_card(
            card_path=card_path,
            version_tag=version_tag,
            algorithm=artifact["algorithm"],
            dataset_summary=dataset_summary,
            metrics=metrics,
            top_features=top_features,
        )

    # Register model version in database
    init_db()
    settings = get_settings()
    with SessionLocal() as db:
        if activate:
            db.query(ModelVersion).update({ModelVersion.is_active: False})
        existing = db.query(ModelVersion).filter(ModelVersion.version_tag == version_tag).first()
        rel_artifact = str(model_out.relative_to(ROOT_DIR)) if model_out.is_relative_to(ROOT_DIR) else str(model_out)
        if existing:
            existing.algorithm = artifact["algorithm"]
            existing.dataset_summary_json = json.dumps(dataset_summary)
            existing.metrics_json = json.dumps(metrics)
            existing.feature_names_json = json.dumps(FEATURE_NAMES)
            existing.artifact_path = rel_artifact
            existing.is_active = activate
            existing.notes = notes
        else:
            db.add(
                ModelVersion(
                    version_tag=version_tag,
                    algorithm=artifact["algorithm"],
                    dataset_summary_json=json.dumps(dataset_summary),
                    metrics_json=json.dumps(metrics),
                    feature_names_json=json.dumps(FEATURE_NAMES),
                    artifact_path=rel_artifact,
                    is_active=activate,
                    notes=notes,
                )
            )
        db.commit()
    logger.info("Registered %s in database (%s, active=%s)", version_tag, settings.database_url, activate)
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Train PhishGuard URL classifier.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--model-out", type=Path, default=DEFAULT_MODEL_OUT)
    parser.add_argument("--version-tag", type=str, default="v1.0.0")
    parser.add_argument("--notes", type=str, default="Release model with tuned 0.60 phishing / 0.40 suspicious thresholds")
    parser.add_argument("--no-activate", action="store_true", help="Register without setting is_active=True.")
    args = parser.parse_args()
    train_model(
        dataset_path=args.dataset,
        model_out=args.model_out,
        version_tag=args.version_tag,
        notes=args.notes,
        activate=not args.no_activate,
    )


if __name__ == "__main__":
    main()
