
from __future__ import annotations

import json
from pathlib import Path

import joblib
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit

from experiment_model import PhishingExperimentModel, prepare_url


# ==================================================
# 1. PATH CONFIGURATION
# ==================================================

BASE_DIR = Path(__file__).resolve().parent

CSV_PATH = BASE_DIR / "data" / "phishing_urls.csv"

MODEL_PATH = (
    BASE_DIR
    / "models"
    / "phishing_experiment.joblib"
)

METRICS_PATH = (
    BASE_DIR
    / "models"
    / "experiment_metrics.json"
)


# ==================================================
# 2. HOST EXTRACTION
# ==================================================

def extract_host(url):

    from urllib.parse import urlparse

    try:
        return (
            urlparse(prepare_url(url)).hostname or ""
        ).lower()

    except Exception:
        return ""


# ==================================================
# 3. MAIN TRAINING FUNCTION
# ==================================================

def main():

    print("=" * 60)
    print("MULTI-CHANNEL PHISHING DETECTION")
    print("EXPERIMENTAL MODEL TRAINING")
    print("=" * 60)

    # --------------------------------------------------
    # LOAD DATASET
    # --------------------------------------------------

    if not CSV_PATH.exists():

        raise FileNotFoundError(
            f"Dataset not found: {CSV_PATH}"
        )

    print("\nLoading dataset...")

    df = pd.read_csv(
        CSV_PATH,
        low_memory=False,
    )

    if not {"domain", "label"}.issubset(df.columns):

        raise ValueError(
            "Dataset must contain domain and label columns."
        )

    work = pd.DataFrame({

        "url": df["domain"].map(prepare_url),

        "label": pd.to_numeric(
            df["label"],
            errors="coerce",
        ),

    })

    # --------------------------------------------------
    # CLEAN DATA
    # --------------------------------------------------

    work = work.dropna()

    work = work[
        work["label"].isin([0, 1])
    ]

    work = work[
        work["url"].str.len() > 0
    ]

    work = work.drop_duplicates(
        subset=["url"]
    ).reset_index(drop=True)

    work["label"] = work["label"].astype(int)

    # --------------------------------------------------
    # HOST GROUPING
    # --------------------------------------------------

    work["host_group"] = work["url"].map(
        extract_host
    )

    work = work[
        work["host_group"].str.len() > 0
    ].reset_index(drop=True)

    X = work[["url"]]

    y = work["label"]

    groups = work["host_group"]

    print("\nDataset rows:", len(work))

    print("\nLabel counts:")
    print(y.value_counts().to_string())

    print("\nUnique hosts:", groups.nunique())

    # --------------------------------------------------
    # TRAIN / TEST SPLIT
    # --------------------------------------------------

    splitter = GroupShuffleSplit(
        n_splits=1,
        test_size=0.20,
        random_state=42,
    )

    train_idx, test_idx = next(
        splitter.split(
            X,
            y,
            groups=groups,
        )
    )

    X_train = X.iloc[train_idx]

    X_test = X.iloc[test_idx]

    y_train = y.iloc[train_idx]

    y_test = y.iloc[test_idx]

    train_hosts = groups.iloc[train_idx]

    test_hosts = groups.iloc[test_idx]

    print("\nTraining rows:", len(X_train))

    print("Testing rows:", len(X_test))

    print(
        "Training unique hosts:",
        train_hosts.nunique(),
    )

    print(
        "Testing unique hosts:",
        test_hosts.nunique(),
    )

    # --------------------------------------------------
    # CHECK SPLIT
    # --------------------------------------------------

    overlap = set(train_hosts).intersection(
        set(test_hosts)
    )

    if overlap:

        raise RuntimeError(
            "Host leakage detected between train and test sets."
        )

    if y_train.nunique() < 2 or y_test.nunique() < 2:

        raise ValueError(
            "Both classes must be present in training and testing."
        )

    # --------------------------------------------------
    # TRAIN MODEL
    # --------------------------------------------------

    print("\nTraining Character TF-IDF model...")

    model = PhishingExperimentModel()

    model.fit(
        X_train,
        y_train,
    )

    print("\nTraining completed.")

    # --------------------------------------------------
    # EVALUATION
    # --------------------------------------------------

    print("\nEvaluating model...")

    predictions = model.predict(X_test)

    probabilities = model.predict_proba(
        X_test
    )[:, list(model.classifier.classes_).index(1)]

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1],
    )

    tn, fp, fn, tp = matrix.ravel()

    false_positive_rate = (
        fp / max(tn + fp, 1)
    )

    metrics = {

        "model": (
            "Character TF-IDF + URL Structural Features "
            "+ Logistic Regression"
        ),

        "dataset_rows": int(len(work)),

        "train_rows": int(len(X_train)),

        "test_rows": int(len(X_test)),

        "unique_hosts": int(groups.nunique()),

        "accuracy": float(
            accuracy_score(
                y_test,
                predictions,
            )
        ),

        "precision_phishing": float(
            precision_score(
                y_test,
                predictions,
                zero_division=0,
            )
        ),

        "recall_phishing": float(
            recall_score(
                y_test,
                predictions,
                zero_division=0,
            )
        ),

        "f1_phishing": float(
            f1_score(
                y_test,
                predictions,
                zero_division=0,
            )
        ),

        "roc_auc": float(
            roc_auc_score(
                y_test,
                probabilities,
            )
        ),

        "true_negatives": int(tn),

        "false_positives": int(fp),

        "false_negatives": int(fn),

        "true_positives": int(tp),

        "false_positive_rate": float(
            false_positive_rate
        ),

        "classification_report": classification_report(
            y_test,
            predictions,
            labels=[0, 1],
            target_names=[
                "legitimate",
                "phishing",
            ],
            output_dict=True,
            zero_division=0,
        ),
    }

    # --------------------------------------------------
    # SAVE EXPERIMENTAL MODEL
    # --------------------------------------------------

    MODEL_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    joblib.dump(
        model,
        MODEL_PATH,
    )

    METRICS_PATH.write_text(
        json.dumps(
            metrics,
            indent=2,
        ),
        encoding="utf-8",
    )

    # --------------------------------------------------
    # DISPLAY METRICS
    # --------------------------------------------------

    print("\n" + "=" * 60)

    print("EXPERIMENT RESULTS")

    print("=" * 60)

    for key, value in metrics.items():

        if key != "classification_report":

            print(f"{key}: {value}")

    print("\nFull report saved to:")

    print(METRICS_PATH.resolve())

    print("\nExperimental model saved to:")

    print(MODEL_PATH.resolve())

    # --------------------------------------------------
    # INDEPENDENT SANITY TEST
    # --------------------------------------------------

    sanity_urls = [

        "https://www.google.com",

        "https://www.wikipedia.org",

        "https://www.python.org",

        "https://www.microsoft.com",

        "https://www.amazon.com",

        "http://paypal-login-security.example.com/verify",

    ]

    sanity_input = pd.DataFrame({

        "url": sanity_urls,

    })

    sanity_probabilities = model.predict_proba(
        sanity_input
    )[:, list(model.classifier.classes_).index(1)]

    print("\n" + "=" * 60)

    print("INDEPENDENT URL SANITY CHECK")

    print("=" * 60)

    for url, probability in zip(
        sanity_urls,
        sanity_probabilities,
    ):

        print(
            f"{url} -> {probability:.2%} phishing probability"
        )

    print("\nExperimental training completed.")

    print(
        "Note: Independent sanity checks are not "
        "proof of real-world safety."
    )


# ==================================================
# 4. SCRIPT ENTRY POINT
# ==================================================

if __name__ == "__main__":

    main()
