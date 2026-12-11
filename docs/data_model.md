# PhishGuard Data Model

The relational schema models five core entities (`urls`, `verdicts`, `lists`, `reports`, `model_versions`) using SQLAlchemy 2.0 ORM, supporting SQLite for single-node local setups and PostgreSQL for production Docker deployments.

## Entity Relationship Diagram

```mermaid
erDiagram
    urls ||--o{ verdicts : "has"
    model_versions ||--o{ verdicts : "produces"
    verdicts ||--o{ reports : "referenced_by"

    urls {
        int id PK
        string normalized_url UK
        string hostname
        string domain
        string tld
        string source
        datetime first_seen_at
        datetime last_seen_at
    }

    verdicts {
        int id PK
        int url_id FK
        string raw_url
        string verdict
        float score
        string decision_source
        text reasons_json
        text features_json
        int model_version_id FK
        string requested_by
        float latency_ms
        datetime created_at
    }

    lists {
        int id PK
        string list_type
        string match_type
        string pattern
        string reason
        string added_by
        bool is_active
        datetime created_at
    }

    reports {
        int id PK
        int verdict_id FK
        string url
        string domain
        string reported_by
        string report_type
        text comment
        string status
        string resolved_by
        text resolution_note
        datetime created_at
        datetime resolved_at
    }

    model_versions {
        int id PK
        string version_tag UK
        string algorithm
        text dataset_summary_json
        text metrics_json
        text feature_names_json
        string artifact_path
        bool is_active
        datetime trained_at
        text notes
    }
```

## Table Responsibilities

1. **`urls`**: Deduplicated canonical URLs (`normalized_url`) with extracted `hostname`, registered `domain`, `tld`, and `first_seen_at`/`last_seen_at` timestamps.
2. **`verdicts`**: Immutable audit log of every link check (`safe`, `suspicious`, `phishing`), confidence `score`, `decision_source` (`allowlist`, `blocklist`, `model`, `cache`), plain-English `reasons_json`, `requested_by` (staff/client identity), and link to the `model_versions` row used.
3. **`lists`**: Admin-managed allow and block rules (`list_type` = `allow` | `block`, `match_type` = `domain` | `exact_url`) that override model predictions.
4. **`reports`**: Staff false-positive or false-negative submissions linked to a `verdict_id` (when available), tracking resolution workflow (`open`, `approved_allow`, `confirmed_phishing`, `dismissed`) and feeding retraining datasets.
5. **`model_versions`**: Registry of trained classifiers storing dataset provenance, evaluation metrics (F1, precision, recall, confusion matrix), feature schema, artifact path, and an `is_active` flag.
