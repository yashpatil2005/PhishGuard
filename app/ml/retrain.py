"""Retrain PhishGuard from console feedback + public feeds and preview metrics before activation."""

from __future__ import annotations

import argparse
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from app.db.models import ModelVersion, Report
from app.db.session import SessionLocal, init_db
from app.ml.train import DEFAULT_DATASET, ROOT_DIR, train_model
from app.scripts.collect_data import collect_dataset
from app.services.model_registry import activate_model_version

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("retrain")


def gather_console_feedback_rows() -> pd.DataFrame:
    """Pull resolved staff reports from the Admin Console database as labeled training rows."""
    init_db()
    rows: list[dict[str, object]] = []
    with SessionLocal() as db:
        resolved = (
            db.query(Report)
            .filter(Report.status.in_(["approved_allow", "confirmed_phishing"]))
            .all()
        )
        for r in resolved:
            label = 0 if r.status == "approved_allow" else 1
            rows.append({"url": r.url, "label": label, "source": f"console_{r.status}"})
    return pd.DataFrame(rows) if rows else pd.DataFrame(columns=["url", "label", "source"])


def build_combined_training_dataset(
    base_dataset_path: Path,
    out_dataset_path: Path,
    refresh_feeds: bool = True,
    max_per_class: int = 2000,
) -> tuple[Path, int]:
    """Merge public feed data with resolved console reports into a combined CSV."""
    if refresh_feeds or not base_dataset_path.exists():
        base_dataset_path = collect_dataset(max_per_class=max_per_class)

    base_df = pd.read_csv(base_dataset_path)
    feedback_df = gather_console_feedback_rows()
    feedback_count = len(feedback_df)

    if feedback_count > 0:
        # Console feedback takes precedence if the same URL already existed in feeds
        combined = pd.concat([base_df, feedback_df], ignore_index=True)
        combined = combined.drop_duplicates(subset=["url"], keep="last").reset_index(drop=True)
    else:
        combined = base_df

    out_dataset_path.parent.mkdir(parents=True, exist_ok=True)
    combined.to_csv(out_dataset_path, index=False)
    logger.info(
        "Prepared retraining dataset (%d URLs, including %d console feedback labels) -> %s",
        len(combined),
        feedback_count,
        out_dataset_path,
    )
    return out_dataset_path, feedback_count


def _get_current_active_metrics() -> tuple[str | None, dict | None]:
    init_db()
    with SessionLocal() as db:
        active = db.query(ModelVersion).filter(ModelVersion.is_active.is_(True)).first()
        if active is None:
            return None, None
        return active.version_tag, json.loads(active.metrics_json or "{}")


def print_metric_comparison(
    current_tag: str | None,
    current_metrics: dict | None,
    candidate_tag: str,
    candidate_metrics: dict,
    feedback_count: int,
) -> None:
    """Display clear pre-activation metric comparison to the administrator."""
    print("\n" + "=" * 68)
    print("PHISHGUARD RETRAINING SUMMARY (CANDIDATE NOT YET ACTIVATED)")
    print("=" * 68)
    print(f"Console feedback rows merged : {feedback_count}")
    print(f"Train / Held-out test sizes  : {candidate_metrics['train_size']} / {candidate_metrics['test_size']}")
    print("-" * 68)
    print(f"{'Metric':<18} {'Current (' + (current_tag or 'none') + ')':<24} {'Candidate (' + candidate_tag + ')':<24}")
    print("-" * 68)
    for key in ("f1", "precision", "recall", "roc_auc"):
        cur_val = f"{current_metrics[key]:.4f}" if current_metrics and key in current_metrics else "N/A"
        cand_val = f"{candidate_metrics[key]:.4f}"
        print(f"{key.upper():<18} {cur_val:<24} {cand_val:<24}")
    print("-" * 68)
    print(f"Candidate Confusion Matrix   : {candidate_metrics['confusion_matrix']}")
    print("=" * 68 + "\n")


def run_retrain(
    version_tag: str | None = None,
    refresh_feeds: bool = True,
    max_per_class: int = 2000,
    auto_activate: bool = False,
    dry_run: bool = False,
) -> dict:
    """Train candidate model from feeds + console feedback, display metrics, and optionally activate."""
    tag = version_tag or f"v{datetime.now(timezone.utc).strftime('%Y%m%d.%H%M%S')}-retrain"
    combined_csv = ROOT_DIR / "data" / "processed" / "retrain_dataset.csv"
    candidate_model_path = ROOT_DIR / "models" / f"phishguard_{tag}.joblib"

    current_tag, current_metrics = _get_current_active_metrics()
    dataset_path, feedback_count = build_combined_training_dataset(
        base_dataset_path=DEFAULT_DATASET,
        out_dataset_path=combined_csv,
        refresh_feeds=refresh_feeds,
        max_per_class=max_per_class,
    )

    candidate_metrics = train_model(
        dataset_path=dataset_path,
        model_out=candidate_model_path,
        version_tag=tag,
        notes=f"Retrained from public feeds + {feedback_count} console feedback label(s)",
        activate=False,
        card_path=None,  # Update Model Card only upon activation
    )

    print_metric_comparison(
        current_tag=current_tag,
        current_metrics=current_metrics,
        candidate_tag=tag,
        candidate_metrics=candidate_metrics,
        feedback_count=feedback_count,
    )

    should_activate = False
    if dry_run:
        logger.info("Dry-run mode: candidate '%s' staged in DB (is_active=False).", tag)
    elif auto_activate:
        should_activate = True
    else:
        answer = input(f"Activate candidate model '{tag}' now? [y/N]: ").strip().lower()
        should_activate = answer in {"y", "yes"}

    if should_activate:
        with SessionLocal() as db:
            activate_model_version(db=db, version_tag=tag)
        # Refresh Model Card and canonical model path copy when activated
        train_model(
            dataset_path=dataset_path,
            model_out=ROOT_DIR / "models" / "phishguard_model.joblib",
            version_tag=tag,
            notes=f"Activated retrained model (+{feedback_count} console feedback labels)",
            activate=True,
        )
        print(f"Activated model '{tag}'.")
    else:
        print(
            f"Candidate model '{tag}' was NOT activated. You can inspect or activate it anytime in /admin/models."
        )

    return {
        "version_tag": tag,
        "activated": should_activate,
        "feedback_count": feedback_count,
        "metrics": candidate_metrics,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Retrain PhishGuard from console feedback and public feeds.")
    parser.add_argument("--version-tag", type=str, default=None, help="Explicit version tag for candidate model.")
    parser.add_argument("--skip-feed-fetch", action="store_true", help="Use existing urls_dataset.csv instead of downloading feeds.")
    parser.add_argument("--max-per-class", type=int, default=2000)
    parser.add_argument("--yes", action="store_true", help="Activate candidate model without interactive prompt.")
    parser.add_argument("--dry-run", action="store_true", help="Train and show metrics without activating.")
    args = parser.parse_args()

    run_retrain(
        version_tag=args.version_tag,
        refresh_feeds=not args.skip_feed_fetch,
        max_per_class=args.max_per_class,
        auto_activate=args.yes,
        dry_run=args.dry_run,
    )


if __name__ == "__main__":
    main()
