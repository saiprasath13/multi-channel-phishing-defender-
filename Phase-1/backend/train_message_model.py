import csv
import json
from collections import Counter
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline


BACKEND_DIR = Path(__file__).resolve().parent
DATASET_PATH = BACKEND_DIR / "data" / "SMSSpamCollection"
MODEL_PATH = BACKEND_DIR / "models" / "message_text_model.joblib"
METRICS_PATH = BACKEND_DIR / "models" / "message_text_model_metrics.json"
RANDOM_STATE = 42


def load_dataset() -> tuple[list[str], list[str]]:
    messages = []
    labels = []
    with DATASET_PATH.open(encoding="utf-8", newline="") as dataset:
        for row in csv.reader(dataset, delimiter="\t"):
            if len(row) != 2:
                continue
            label, message = row
            label = label.strip().lower()
            message = message.strip()
            if label in {"ham", "spam"} and message:
                messages.append(message)
                labels.append(label)

    if not messages or set(labels) != {"ham", "spam"}:
        raise ValueError(f"Dataset has no valid ham/spam rows: {DATASET_PATH}")
    return messages, labels


def build_pipeline() -> Pipeline:
    features = FeatureUnion([
        (
            "word_tfidf",
            TfidfVectorizer(
                ngram_range=(1, 2),
                min_df=2,
                max_features=40000,
                strip_accents="unicode",
                sublinear_tf=True,
            ),
        ),
        (
            "char_tfidf",
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 5),
                min_df=2,
                max_features=40000,
                sublinear_tf=True,
            ),
        ),
    ])
    return Pipeline([
        ("features", features),
        (
            "classifier",
            LogisticRegression(
                class_weight="balanced",
                max_iter=1000,
                random_state=RANDOM_STATE,
                solver="lbfgs",
            ),
        ),
    ])


def main() -> None:
    messages, labels = load_dataset()
    train_messages, test_messages, train_labels, test_labels = train_test_split(
        messages,
        labels,
        test_size=0.2,
        random_state=RANDOM_STATE,
        stratify=labels,
    )

    evaluation_model = build_pipeline()
    evaluation_model.fit(train_messages, train_labels)
    predictions = evaluation_model.predict(test_messages)
    metrics = {
        "dataset": "UCI SMS Spam Collection",
        "dataset_doi": "10.24432/C5CC84",
        "dataset_rows": len(messages),
        "class_counts": dict(sorted(Counter(labels).items())),
        "train_rows": len(train_messages),
        "test_rows": len(test_messages),
        "random_state": RANDOM_STATE,
        "model": "Word + character TF-IDF with balanced logistic regression",
        "target": "ham/spam (spam likelihood, not a calibrated phishing probability)",
        "accuracy": accuracy_score(test_labels, predictions),
        "precision_spam": precision_score(test_labels, predictions, pos_label="spam"),
        "recall_spam": recall_score(test_labels, predictions, pos_label="spam"),
        "f1_spam": f1_score(test_labels, predictions, pos_label="spam"),
        "confusion_matrix_labels": ["ham", "spam"],
        "confusion_matrix": confusion_matrix(
            test_labels,
            predictions,
            labels=["ham", "spam"],
        ).tolist(),
    }

    trained_model = build_pipeline()
    trained_model.fit(messages, labels)
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(trained_model, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(metrics, indent=2))
    print(f"Saved model: {MODEL_PATH}")
    print(f"Saved metrics: {METRICS_PATH}")


if __name__ == "__main__":
    main()
