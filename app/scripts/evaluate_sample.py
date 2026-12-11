"""Evaluate PhishGuard end-to-end on included sample data or a reviewer-provided CSV."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import httpx
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from app.config import ROOT_DIR, get_settings
from app.ml.features import extract_url_features, features_to_vector

DEFAULT_SAMPLE_CSV = ROOT_DIR / "data" / "processed" / "sample_urls.csv"


def evaluate_via_api(df: pd.DataFrame, api_url: str, api_key: str) -> dict:
    """Send URLs through the live /api/v1/check endpoint and summarize metrics."""
    y_true: list[int] = []
    y_pred: list[int] = []
    errors = 0

    with httpx.Client(timeout=15.0) as client:
        for row in df.itertuples(index=False):
            resp = client.post(
                f"{api_url.rstrip('/')}/api/v1/check",
                headers={"X-API-Key": api_key},
                json={"url": str(row.url), "requested_by": "sample-evaluator"},
            )
            if resp.status_code != 200:
                errors += 1
                continue
            body = resp.json()
            pred = 1 if body["verdict"] in {"phishing", "suspicious"} else 0
            if hasattr(row, "label") and pd.notna(row.label):
                y_true.append(int(row.label))
                y_pred.append(pred)

    summary = {"evaluated": len(df) - errors, "errors": errors, "mode": "api"}
    if y_true:
        summary.update(
            {
                "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
                "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
                "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
                "confusion_matrix": confusion_matrix(y_true, y_pred).tolist(),
            }
        )
    return summary


def evaluate_offline_model(df: pd.DataFrame, model_path: Path) -> dict:
    """Evaluate directly using the packaged joblib model artifact."""
    artifact = joblib.load(model_path)
    threshold = artifact.get("threshold_phishing", 0.60)
    vectors = [features_to_vector(extract_url_features(str(u))) for u in df["url"]]
    probs = artifact["model"].predict_proba(np.asarray(vectors, dtype=np.float32))[:, 1]
    preds = (probs >= threshold).astype(int)

    summary = {"evaluated": len(df), "errors": 0, "mode": "offline_model", "model_version": artifact.get("version_tag")}
    if "label" in df.columns and df["label"].notna().all():
        y_true = df["label"].astype(int).to_numpy()
        summary.update(
            {
                "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
                "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
                "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
                "confusion_matrix": confusion_matrix(y_true, preds).tolist(),
            }
        )
    return summary


def main() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Evaluate PhishGuard on sample or custom CSV URLs.")
    parser.add_argument("--csv", type=Path, default=DEFAULT_SAMPLE_CSV, help="CSV with 'url' (and optional 'label') column.")
    parser.add_argument("--api-url", type=str, default=None, help="If set, evaluate live against running API (e.g. http://localhost:8000).")
    parser.add_argument("--api-key", type=str, default=settings.api_key)
    parser.add_argument("--limit", type=int, default=200, help="Max rows to evaluate.")
    args = parser.parse_args()

    df = pd.read_csv(args.csv).dropna(subset=["url"]).head(args.limit)
    if args.api_url:
        result = evaluate_via_api(df, api_url=args.api_url, api_key=args.api_key)
    else:
        result = evaluate_offline_model(df, model_path=Path(settings.model_path))

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
