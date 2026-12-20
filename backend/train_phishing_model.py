
"""
Train a URL-structure phishing classifier from a labeled CSV.

Expected dataset:
    data/phishing_urls.csv

Default columns:
    URL column: domain
    Label column: label

Label convention:
    0 = legitimate
    1 = phishing

Python: 3.10+
scikit-learn: 1.7.2 compatible
"""

from __future__ import annotations

import argparse
import json
import math
import re
import shutil
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.base import BaseEstimator, TransformerMixin


# --------------------------------------------------
# DEFAULT PATHS AND COLUMNS
# --------------------------------------------------

DEFAULT_CSV = "data/phishing_urls.csv"
DEFAULT_OUTPUT = "models/phishing_model.joblib"

URL_COLUMNS = ["url", "urls", "domain", "link", "website", "uri"]
LABEL_COLUMNS = [
    "label", "class", "status", "result",
    "type", "target", "is_phishing",
]


# --------------------------------------------------
# URL NORMALIZATION
# IMPORTANT: Keep this consistent with app/main.py
# --------------------------------------------------

def prepare_url(value):
    text = str(value).strip()

    if not text or text.lower() == "nan":
        return ""

    # Normalize the scheme for ML feature extraction.
    # This means HTTPS alone does not influence the model.
    # The backend can separately warn about HTTP links.
    text = re.sub(
        r"^[a-z][a-z0-9+.-]*://",
        "",
        text,
        count=1,
        flags=re.IGNORECASE,
    )

    text = text.lstrip("/")

    return "http://" + text


# --------------------------------------------------
# DATASET COLUMN DETECTION
# --------------------------------------------------

def find_column(df, candidates, explicit=None):
    if explicit:
        if explicit not in df.columns:
            raise ValueError(
                f"Column '{explicit}' not found. "
                f"Available columns: {list(df.columns)}"
            )
        return explicit

    lookup = {
        str(column).strip().lower(): column
        for column in df.columns
    }

    for candidate in candidates:
        if candidate in lookup:
            return lookup[candidate]

    raise ValueError(
        f"Could not detect a column from {candidates}. "
        f"Available columns: {list(df.columns)}. "
        "Pass --url-column and --label-column."
    )


# --------------------------------------------------
# LABEL NORMALIZATION
# --------------------------------------------------

def normalize_label(value):
    if pd.isna(value):
        return None

    if isinstance(value, (int, float, np.integer, np.floating)):
        numeric_value = float(value)

        if numeric_value == 0:
            return 0

        if numeric_value == 1:
            return 1

        return None

    text = str(value).strip().lower()

    phishing_labels = {
        "phishing", "phish", "malicious", "bad",
        "unsafe", "fraud", "1", "yes", "true",
    }

    legitimate_labels = {
        "legitimate", "benign", "legit", "good",
        "safe", "0", "no", "false",
    }

    if text in phishing_labels:
        return 1

    if text in legitimate_labels:
        return 0

    return None


# --------------------------------------------------
# URL FEATURE EXTRACTOR
# Keep feature order consistent with app/main.py
# --------------------------------------------------

class URLFeatureExtractor(BaseEstimator, TransformerMixin):

    def fit(self, X, y=None):
        return self

    def transform(self, X):

        if isinstance(X, pd.DataFrame):
            values = X.iloc[:, 0].astype(str).tolist()

        elif isinstance(X, (pd.Series, np.ndarray, list)):
            arr = np.asarray(X, dtype=object)
            values = arr.reshape(-1).tolist()

        else:
            values = list(X)

        output = []

        suspicious_words = (
            "login", "verify", "account", "secure",
            "update", "signin", "bank", "wallet",
            "password", "confirm", "payment", "support",
            "bonus", "free", "gift", "recover",
            "auth", "token",
        )

        for raw in values:
            url = prepare_url(raw)
            parsed = urlparse(url)

            host = (parsed.hostname or "").lower()
            path = (parsed.path or "").lower()
            full = url.lower()

            is_ip = bool(
                re.fullmatch(
                    r"(?:\d{1,3}\.){3}\d{1,3}",
                    host,
                )
            )

            try:
                has_port = bool(parsed.port)
            except ValueError:
                has_port = False

            features = [
                len(url),                                      # 1
                len(host),                                     # 2
                len(path),                                     # 3
                len(parsed.query),                             # 4
                len(parsed.fragment),                          # 5
                url.count("."),                                # 6
                url.count("-"),                                # 7
                url.count("@"),                                # 8
                url.count("?"),                                # 9
                url.count("="),                                # 10
                url.count("%"),                                # 11
                url.count("&"),                                # 12
                url.count("_"),                                # 13
                url.count("~"),                                # 14
                sum(ch.isdigit() for ch in url),               # 15
                sum(ch.isdigit() for ch in host),              # 16
                len(host.split(".")) if host else 0,           # 17
                len([p for p in path.split("/") if p]),        # 18

                # Scheme is normalized above, so this feature
                # will be 1 for both HTTP and HTTPS input.
                int(parsed.scheme.lower() != "https"),         # 19

                int(is_ip),                                    # 20
                int("xn--" in host),                           # 21
                int("@" in parsed.netloc),                     # 22
                int(has_port),                                 # 23
                int(
                    len(host) > 0
                    and not host.startswith("www.")
                ),                                             # 24
                int(bool(re.search(
                    r"https?://[^/]+https?://",
                    url,
                    re.IGNORECASE,
                ))),                                           # 25
                int(bool(re.search(r"[A-Z]", str(raw)))),      # 26
                sum(word in full for word in suspicious_words),# 27
                len(set(full)),                                # 28
                len(full) / max(len(set(full)), 1),            # 29
                -sum(
                    (count / max(len(full), 1))
                    * math.log2(count / max(len(full), 1))
                    for count in Counter(full).values()
                ),                                             # 30
            ]

            output.append(features)

        return np.asarray(output, dtype=np.float32)


# --------------------------------------------------
# MAIN TRAINING
# --------------------------------------------------

def main():

    parser = argparse.ArgumentParser(
        description="Train a URL-based phishing detection model."
    )

    parser.add_argument("--csv", default=DEFAULT_CSV)
    parser.add_argument("--url-column", default=None)
    parser.add_argument("--label-column", default=None)
    parser.add_argument("--output", default=DEFAULT_OUTPUT)

    args = parser.parse_args()

    csv_path = Path(args.csv)
    output_path = Path(args.output)

    if not csv_path.exists():
        raise FileNotFoundError(
            f"Dataset not found: {csv_path.resolve()}"
        )

    print("=" * 60)
    print("MULTI-CHANNEL PHISHING DETECTION")
    print("MODEL TRAINING")
    print("=" * 60)

    print("\nLoading dataset...")
    df = pd.read_csv(csv_path, low_memory=False)

    url_column = find_column(
        df, URL_COLUMNS, args.url_column
    )

    label_column = find_column(
        df, LABEL_COLUMNS, args.label_column
    )

    print("URL column:", url_column)
    print("Label column:", label_column)

    work = pd.DataFrame({
        "url": df[url_column].map(prepare_url),
        "label_raw": df[label_column],
    })

    work["label"] = work["label_raw"].map(normalize_label)

    work = work[
        (work["url"].str.len() > 0)
        & work["label"].isin([0, 1])
    ].copy()

    # Remove duplicate normalized URLs.
    work = work.drop_duplicates(subset=["url"])

    if work["label"].nunique() != 2:
        raise ValueError(
            "Both label classes are required. "
            f"Counts: {work['label'].value_counts().to_dict()}"
        )

    work["label"] = work["label"].astype(int)

    class_counts = work["label"].value_counts().to_dict()

    print("\nDataset rows:", len(work))
    print("Label counts:", class_counts)
    print("Assumed label convention: 0=legitimate, 1=phishing")

    print(
        "\nWARNING: Confirm the dataset documentation "
        "before relying on this label convention."
    )

    # --------------------------------------------------
    # SPLIT DATA
    # --------------------------------------------------

    X = work[["url"]]
    y = work["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y,
    )

    # --------------------------------------------------
    # MODEL
    # --------------------------------------------------

    model = Pipeline([
        ("features", URLFeatureExtractor()),
        ("classifier", RandomForestClassifier(
            n_estimators=350,
            max_depth=None,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        )),
    ])

    print(f"\nTraining rows: {len(X_train)}")
    print(f"Testing rows:  {len(X_test)}")
    print("\nTraining model...")

    model.fit(X_train, y_train)

    # --------------------------------------------------
    # EVALUATION
    # --------------------------------------------------

    predictions = model.predict(X_test)

    class_order = list(
        model.named_steps["classifier"].classes_
    )

    phishing_index = class_order.index(1)

    probabilities = model.predict_proba(X_test)[
        :, phishing_index
    ]

    metrics = {
        "dataset_rows_after_cleaning": int(len(work)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "label_convention": "1=phishing, 0=legitimate",
        "accuracy": float(
            accuracy_score(y_test, predictions)
        ),
        "precision_phishing": float(
            precision_score(
                y_test, predictions, zero_division=0
            )
        ),
        "recall_phishing": float(
            recall_score(
                y_test, predictions, zero_division=0
            )
        ),
        "f1_phishing": float(
            f1_score(
                y_test, predictions, zero_division=0
            )
        ),
        "confusion_matrix_labels_0_legit_1_phishing":
            confusion_matrix(
                y_test,
                predictions,
                labels=[0, 1],
            ).tolist(),
        "classification_report": classification_report(
            y_test,
            predictions,
            labels=[0, 1],
            target_names=["legitimate", "phishing"],
            output_dict=True,
            zero_division=0,
        ),
    }

    try:
        metrics["roc_auc"] = float(
            roc_auc_score(y_test, probabilities)
        )
    except ValueError:
        metrics["roc_auc"] = None

    # --------------------------------------------------
    # BACKUP EXISTING MODEL
    # --------------------------------------------------

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    if output_path.exists():
        backup_path = output_path.with_name(
            output_path.stem + "_backup" + output_path.suffix
        )

        shutil.copy2(output_path, backup_path)

        print("\nPrevious model backup:")
        print(backup_path.resolve())

    # --------------------------------------------------
    # SAVE MODEL AND METRICS
    # --------------------------------------------------

    joblib.dump(model, output_path)

    metrics_path = output_path.with_name(
        "model_metrics.json"
    )

    metrics_path.write_text(
        json.dumps(metrics, indent=2),
        encoding="utf-8",
    )

    # --------------------------------------------------
    # DISPLAY RESULTS
    # --------------------------------------------------

    print("\n" + "=" * 60)
    print("HOLDOUT TEST METRICS")
    print("=" * 60)

    display_metrics = {
        key: value
        for key, value in metrics.items()
        if key != "classification_report"
    }

    print(json.dumps(display_metrics, indent=2))

    print("\nFull classification report saved to:")
    print(metrics_path.resolve())

    print("\nModel saved to:")
    print(output_path.resolve())

    # --------------------------------------------------
    # BASIC URL SANITY CHECK
    # --------------------------------------------------

    print("\n" + "=" * 60)
    print("BASIC URL SANITY CHECK")
    print("=" * 60)

    test_urls = [
        "https://www.google.com",
        "https://www.wikipedia.org",
        "https://www.python.org",
        "http://paypal-login-security.example.com/verify",
    ]

    test_probabilities = model.predict_proba(
        pd.DataFrame({"url": test_urls})
    )

    for url, row in zip(test_urls, test_probabilities):
        phishing_probability = row[phishing_index]

        print(f"\nURL: {url}")
        print(
            "Phishing probability: "
            f"{phishing_probability:.2%}"
        )

    print("\nTraining completed.")
    print(
        "NOTE: Holdout metrics do not guarantee "
        "real-world performance. Verify predictions "
        "with independent legitimate and phishing URLs."
    )


if __name__ == "__main__":
    main()
