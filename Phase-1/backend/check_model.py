import joblib
import pandas as pd
import numpy as np
import math
import re
import sys

from pathlib import Path
from collections import Counter
from urllib.parse import urlparse
from sklearn.base import BaseEstimator, TransformerMixin


# ==========================================
# 1. URL PREPROCESSING
# ==========================================

def prepare_url(value):
    text = str(value).strip()

    if not text or text.lower() == "nan":
        return ""

    if not re.match(
        r"^[a-z][a-z0-9+.-]*://",
        text,
        re.I
    ):
        text = "http://" + text

    return text


# ==========================================
# 2. URL FEATURE EXTRACTOR
# Must match training implementation
# ==========================================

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
            "auth", "token"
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
                    host
                )
            )

            features = [
                len(url),
                len(host),
                len(path),
                len(parsed.query),
                len(parsed.fragment),
                url.count("."),
                url.count("-"),
                url.count("@"),
                url.count("?"),
                url.count("="),
                url.count("%"),
                url.count("&"),
                url.count("_"),
                url.count("~"),
                sum(ch.isdigit() for ch in url),
                sum(ch.isdigit() for ch in host),
                len(host.split(".")) if host else 0,
                len([p for p in path.split("/") if p]),
                int(parsed.scheme.lower() != "https"),
                int(is_ip),
                int("xn--" in host),
                int("@" in parsed.netloc),
                int(bool(parsed.port)),
                int(
                    len(host) > 0
                    and not host.startswith("www.")
                ),
                int(
                    bool(
                        re.search(
                            r"https?://[^/]+https?://",
                            url,
                            re.I
                        )
                    )
                ),
                int(
                    bool(
                        re.search(r"[A-Z]", str(raw))
                    )
                ),
                sum(
                    word in full
                    for word in suspicious_words
                ),
                len(set(full)),
                len(full) / max(len(set(full)), 1),
                -sum(
                    (n / max(len(full), 1))
                    * math.log2(
                        n / max(len(full), 1)
                    )
                    for n in Counter(full).values()
                ),
            ]

            output.append(features)

        return np.asarray(output, dtype=np.float32)


# ==========================================
# 3. MODEL LOADING COMPATIBILITY
# ==========================================

setattr(
    sys.modules["__main__"],
    "URLFeatureExtractor",
    URLFeatureExtractor
)


# ==========================================
# 4. FILE PATHS
# ==========================================

MODEL_PATH = Path("models/phishing_model.joblib")
CSV_PATH = Path("data/phishing_urls.csv")


# ==========================================
# 5. LOAD MODEL
# ==========================================

print("=" * 60)
print("MULTI-CHANNEL PHISHING DETECTION")
print("MODEL DIAGNOSTIC")
print("=" * 60)

if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"Model not found: {MODEL_PATH.resolve()}"
    )

print("\nLoading trained model...")

model = joblib.load(MODEL_PATH)

print("Model loaded successfully.")
print("Model classes:", model.classes_)

if list(model.classes_) != [0, 1]:
    print(
        "WARNING: Expected classes [0, 1]. "
        "Check the trained model's class mapping."
    )

print(
    "\nIMPORTANT: Confirm from the dataset documentation "
    "whether label 0 means legitimate and label 1 means phishing."
)


# ==========================================
# 6. TEST URL PREDICTIONS
# ==========================================

test_urls = [
    "https://www.google.com",
    "https://www.wikipedia.org",
    "https://www.python.org",
    "http://paypal-login-security.example.com/verify"
]

print("\n" + "=" * 60)
print("URL PREDICTION RESULTS")
print("=" * 60)

for url in test_urls:

    probabilities = model.predict_proba(
        np.asarray([url], dtype=object)
    )[0]

    prediction = model.predict(
        np.asarray([url], dtype=object)
    )[0]

    print("\nURL:", url)
    print("Predicted class:", prediction)

    for label, probability in zip(
        model.classes_,
        probabilities
    ):
        print(
            f"Class {label} probability: "
            f"{probability:.4f} "
            f"({probability * 100:.2f}%)"
        )


# ==========================================
# 7. DATASET INSPECTION
# ==========================================

print("\n" + "=" * 60)
print("DATASET INSPECTION")
print("=" * 60)

if not CSV_PATH.exists():

    print(
        "\nDataset not found:",
        CSV_PATH.resolve()
    )

else:

    df = pd.read_csv(
        CSV_PATH,
        low_memory=False
    )

    print("\nDataset columns:")
    print(df.columns.tolist())

    print("\nDataset shape:")
    print(df.shape)

    print("\nFirst 5 rows:")
    print(df.head(5).to_string(index=False))

    if "label" not in df.columns:

        print(
            "\nERROR: A column named 'label' "
            "was not found."
        )

    else:

        print("\nLabel distribution:")
        print(
            df["label"].value_counts(
                dropna=False
            ).sort_index()
        )

        if "domain" not in df.columns:

            print(
                "\nERROR: A column named 'domain' "
                "was not found."
            )

        else:

            # Show examples from both classes.
            for label in [0, 1]:

                print("\n" + "-" * 50)
                print(f"EXAMPLES FOR LABEL {label}")
                print("-" * 50)

                examples = (
                    df.loc[
                        df["label"] == label,
                        "domain"
                    ]
                    .dropna()
                    .head(15)
                )

                if examples.empty:

                    print("No examples found.")

                else:

                    for index, url in enumerate(
                        examples,
                        start=1
                    ):
                        print(f"{index}. {url}")


# ==========================================
# 8. END
# ==========================================

print("\n" + "=" * 60)
print("DIAGNOSTIC COMPLETED")
print("=" * 60)

print(
    "\nNext: Verify label meanings and inspect "
    "the probability results before retraining."
)