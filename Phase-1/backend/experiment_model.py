
from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd

from scipy.sparse import hstack
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler


def prepare_url(value):

    text = str(value).strip()

    if not text or text.lower() == "nan":
        return ""

    text = re.sub(
        r"^[a-z][a-z0-9+.-]*://",
        "",
        text,
        count=1,
        flags=re.IGNORECASE,
    )

    return "http://" + text.lstrip("/")


class URLFeatureExtractor(BaseEstimator, TransformerMixin):

    def fit(self, X, y=None):
        return self

    def transform(self, X):

        if isinstance(X, pd.DataFrame):
            values = X.iloc[:, 0].astype(str).tolist()

        else:
            values = np.asarray(
                X,
                dtype=object
            ).reshape(-1).tolist()

        suspicious_words = (
            "login", "verify", "account", "secure",
            "update", "signin", "bank", "wallet",
            "password", "confirm", "payment", "support",
            "bonus", "free", "gift", "recover", "auth",
            "token",
        )

        output = []

        for raw in values:

            url = prepare_url(raw)

            parsed = urlparse(url)

            host = (parsed.hostname or "").lower()

            path = (parsed.path or "").lower()

            full = url.lower()

            try:

                is_ip = bool(
                    re.fullmatch(
                        r"(?:\d{1,3}\.){3}\d{1,3}",
                        host,
                    )
                )

                has_port = bool(parsed.port)

            except ValueError:

                is_ip = False
                has_port = False

            counts = Counter(full)

            entropy = -sum(
                (count / max(len(full), 1))
                * math.log2(count / max(len(full), 1))
                for count in counts.values()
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
                len([
                    p for p in path.split("/") if p
                ]),
                int(is_ip),
                int("xn--" in host),
                int("@" in parsed.netloc),
                int(has_port),
                int(
                    bool(host)
                    and not host.startswith("www.")
                ),
                int(
                    bool(
                        re.search(
                            r"https?://[^/]+https?://",
                            url
                        )
                    )
                ),
                int(
                    bool(
                        re.search(
                            r"[A-Z]",
                            str(raw)
                        )
                    )
                ),
                sum(
                    word in full
                    for word in suspicious_words
                ),
                len(set(full)),
                len(full) / max(len(set(full)), 1),
                entropy,
            ]

            output.append(features)

        return np.asarray(
            output,
            dtype=np.float32
        )


class PhishingExperimentModel:

    def __init__(self):

        self.char_vectorizer = TfidfVectorizer(
            analyzer="char",
            ngram_range=(3, 5),
            min_df=2,
            max_features=150000,
            sublinear_tf=True,
            dtype=np.float32,
        )

        self.scaler = StandardScaler()

        self.classifier = LogisticRegression(
            C=2.0,
            max_iter=1000,
            class_weight="balanced",
            solver="liblinear",
            random_state=42,
        )

        self.feature_extractor = URLFeatureExtractor()

        self.is_fitted = False

    def fit(self, X, y):

        urls = X["url"].astype(str).tolist()

        char_features = (
            self.char_vectorizer.fit_transform(urls)
        )

        structural = (
            self.feature_extractor.fit_transform(X)
        )

        structural = self.scaler.fit_transform(
            structural
        )

        combined = hstack(
            [char_features, structural],
            format="csr",
        )

        self.classifier.fit(
            combined,
            y
        )

        self.is_fitted = True

        return self

    def _transform(self, X):

        urls = X["url"].astype(str).tolist()

        char_features = (
            self.char_vectorizer.transform(urls)
        )

        structural = (
            self.feature_extractor.transform(X)
        )

        structural = self.scaler.transform(
            structural
        )

        return hstack(
            [char_features, structural],
            format="csr",
        )

    def predict(self, X):

        return self.classifier.predict(
            self._transform(X)
        )

    def predict_proba(self, X):

        return self.classifier.predict_proba(
            self._transform(X)
        )
