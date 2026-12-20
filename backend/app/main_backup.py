
from __future__ import annotations

import ipaddress
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sklearn.base import BaseEstimator, TransformerMixin


# ==================================================
# 1. URL NORMALIZATION
# MUST MATCH train_phishing_model.py
# ==================================================

def prepare_url(value):
    text = str(value).strip()

    if not text or text.lower() == "nan":
        return ""

    # Remove the original scheme.
    # Both HTTP and HTTPS are normalized identically.
    text = re.sub(
        r"^[a-z][a-z0-9+.-]*://",
        "",
        text,
        count=1,
        flags=re.IGNORECASE,
    )

    text = text.lstrip("/")

    return "http://" + text


# ==================================================
# 2. URL FEATURE EXTRACTOR
# MUST MATCH TRAINING FEATURE ORDER
# ==================================================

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
            "password", "confirm", "payment",
            "support", "bonus", "free", "gift",
            "recover", "auth", "token"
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

            try:
                has_port = bool(parsed.port)
            except ValueError:
                has_port = False

            features = [
                len(url),                                  # 1
                len(host),                                 # 2
                len(path),                                 # 3
                len(parsed.query),                         # 4
                len(parsed.fragment),                      # 5
                url.count("."),                            # 6
                url.count("-"),                            # 7
                url.count("@"),                            # 8
                url.count("?"),                            # 9
                url.count("="),                            # 10
                url.count("%"),                            # 11
                url.count("&"),                            # 12
                url.count("_"),                            # 13
                url.count("~"),                            # 14
                sum(ch.isdigit() for ch in url),           # 15
                sum(ch.isdigit() for ch in host),          # 16
                len(host.split(".")) if host else 0,       # 17
                len([p for p in path.split("/") if p]),    # 18

                # Scheme is normalized to HTTP.
                int(parsed.scheme.lower() != "https"),     # 19

                int(is_ip),                                # 20
                int("xn--" in host),                       # 21
                int("@" in parsed.netloc),                 # 22
                int(has_port),                             # 23

                int(
                    len(host) > 0
                    and not host.startswith("www.")
                ),                                         # 24

                int(bool(re.search(
                    r"https?://[^/]+https?://",
                    url,
                    re.IGNORECASE
                ))),                                       # 25

                int(bool(re.search(r"[A-Z]", str(raw)))),  # 26

                sum(
                    word in full
                    for word in suspicious_words
                ),                                         # 27

                len(set(full)),                            # 28

                len(full) / max(len(set(full)), 1),        # 29

                -sum(
                    (count / max(len(full), 1))
                    * math.log2(count / max(len(full), 1))
                    for count in Counter(full).values()
                ),                                         # 30
            ]

            output.append(features)

        return np.asarray(output, dtype=np.float32)


# Compatibility for the custom class saved in the model.
setattr(
    sys.modules["__main__"],
    "URLFeatureExtractor",
    URLFeatureExtractor
)


# ==================================================
# 3. CONFIGURATION
# ==================================================

BACKEND_DIR = Path(__file__).resolve().parent.parent

MODEL_PATH = (
    BACKEND_DIR
    / "models"
    / "phishing_model.joblib"
)

PHISHING_THRESHOLD = float(
    os.getenv("PHISHING_THRESHOLD", "0.70")
)

SUSPICIOUS_THRESHOLD = float(
    os.getenv("SUSPICIOUS_THRESHOLD", "0.45")
)


# ==================================================
# 4. FASTAPI APPLICATION
# ==================================================

app = FastAPI(
    title="Multi-Channel Phishing Detection API",
    version="2.1.0",
    description=(
        "AI-based multi-channel phishing URL analysis API"
    )
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://web.whatsapp.com",
        "https://web.telegram.org",
        "https://mail.google.com",
        "http://localhost:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


# ==================================================
# 5. REQUEST MODEL
# ==================================================

class AnalyzeRequest(BaseModel):

    message: str = Field(
        default="",
        max_length=10000
    )

    urls: list[str] = Field(
        default_factory=list,
        max_length=100
    )


# ==================================================
# 6. URL EXTRACTION
# ==================================================

URL_PATTERN = re.compile(
    r"https?://[^\s<>\"']+|www\.[^\s<>\"']+",
    re.IGNORECASE
)


def normalize_url(raw_url: str) -> str:

    url = (
        str(raw_url or "")
        .strip()
        .rstrip(".,!?;:)")
    )

    if url.lower().startswith("www."):
        url = "http://" + url

    return url


def extract_urls(message: str) -> list[str]:

    found = URL_PATTERN.findall(message or "")

    normalized = [
        normalize_url(url)
        for url in found
    ]

    return list(dict.fromkeys(
        url for url in normalized if url
    ))


# ==================================================
# 7. MODEL LOADING
# ==================================================

model = None
model_load_error = None

try:

    if MODEL_PATH.exists():

        model = joblib.load(MODEL_PATH)

        print("[MCPD] ML model loaded successfully.")

    else:

        model_load_error = (
            f"Model file not found: {MODEL_PATH}"
        )

        print("[MCPD]", model_load_error)

except Exception as exc:

    model_load_error = (
        f"{type(exc).__name__}: {exc}"
    )

    print("[MCPD] Model loading failed:", model_load_error)


def get_phishing_probability(url: str) -> float:

    if model is None:
        raise RuntimeError("ML model is unavailable.")

    probabilities = model.predict_proba(
        np.asarray([url], dtype=object)
    )

    classifier = model.named_steps["classifier"]

    classes = list(classifier.classes_)

    if 1 not in classes:
        raise RuntimeError(
            "Phishing class (1) is missing from the model."
        )

    phishing_index = classes.index(1)

    return float(probabilities[0][phishing_index])


# ==================================================
# 8. URL ANALYSIS
# ==================================================

def inspect_url(raw_url: str) -> dict:

    url = normalize_url(raw_url)

    parsed = urlparse(url)

    host = parsed.hostname

    if (
        parsed.scheme not in ("http", "https")
        or not host
    ):

        return {
            "url": raw_url,
            "status": "UNVERIFIED",
            "risk_score": None,
            "phishing_probability": None,
            "ml_prediction": None,
            "reasons": [
                "URL format could not be validated."
            ],
        }

    reasons = []

    rule_score = 0

    # ------------------------------
    # URL STRUCTURE RULES
    # ------------------------------

    if parsed.scheme != "https":

        rule_score += 15

        reasons.append(
            "Link does not use HTTPS."
        )

    if "@" in parsed.netloc:

        rule_score += 25

        reasons.append(
            "URL contains an @ symbol in its authority section."
        )

    if (
        host.startswith("xn--")
        or ".xn--" in host
    ):

        rule_score += 15

        reasons.append(
            "Domain contains punycode."
        )

    try:

        ip = ipaddress.ip_address(host)

        rule_score += 25

        reasons.append(
            "Link uses an IP address instead of a domain name."
        )

        if ip.is_private or ip.is_loopback:

            reasons.append(
                "Link points to a private or local IP address."
            )

    except ValueError:
        pass

    if len(url) > 180:

        rule_score += 5

        reasons.append(
            "URL is unusually long."
        )

    if host.count("-") >= 3:

        rule_score += 5

        reasons.append(
            "Domain contains several hyphens."
        )

    # ------------------------------
    # MACHINE LEARNING PREDICTION
    # ------------------------------

    phishing_probability = None

    ml_prediction = None

    if model is not None:

        try:

            probability = get_phishing_probability(url)

            phishing_probability = round(
                probability,
                4
            )

            ml_prediction = (
                "PHISHING"
                if probability >= PHISHING_THRESHOLD
                else "LEGITIMATE"
            )

            if probability >= PHISHING_THRESHOLD:

                status = "PHISHING"

                reasons.insert(
                    0,
                    (
                        "ML model estimates a high phishing "
                        f"probability ({probability:.1%})."
                    )
                )

            elif probability >= SUSPICIOUS_THRESHOLD:

                status = "SUSPICIOUS"

                reasons.insert(
                    0,
                    (
                        "ML model estimates an elevated phishing "
                        f"probability ({probability:.1%})."
                    )
                )

            elif (
                probability <= 0.20
                and rule_score < 25
            ):

                status = "SAFE"

                reasons.insert(
                    0,
                    (
                        "ML model estimates a low phishing "
                        f"probability ({probability:.1%}); "
                        "this is not a guarantee of safety."
                    )
                )

            else:

                status = "UNVERIFIED"

                reasons.insert(
                    0,
                    (
                        "ML model estimates a lower-to-moderate "
                        f"phishing probability ({probability:.1%}); "
                        "treat the link cautiously."
                    )
                )

        except Exception as exc:

            status = "UNVERIFIED"

            reasons.insert(
                0,
                (
                    f"ML prediction failed ({type(exc).__name__}); "
                    "URL was not verified."
                )
            )

    else:

        status = (
            "SUSPICIOUS"
            if rule_score >= 40
            else "UNVERIFIED"
        )

        reasons.insert(
            0,
            "Trained ML model is unavailable; "
            "only URL-structure rules were applied."
        )

    if not reasons:

        reasons.append(
            "No obvious URL-structure warning was detected. "
            "This does not guarantee the URL is safe."
        )

    risk_score = (
        round(phishing_probability * 100)
        if phishing_probability is not None
        else min(rule_score, 100)
    )

    return {
        "url": raw_url,
        "status": status,
        "risk_score": risk_score,
        "phishing_probability": phishing_probability,
        "ml_prediction": ml_prediction,
        "reasons": reasons,
    }


# ==================================================
# 9. ROOT ENDPOINT
# ==================================================

@app.get("/")
def root():

    return {
        "name": "Multi-Channel Phishing Detection API",
        "status": "running",
        "model_loaded": model is not None,
        "model_path": str(MODEL_PATH),
        "model_load_error": model_load_error,
    }


# ==================================================
# 10. HEALTH CHECK
# ==================================================

@app.get("/health")
def health():

    return {
        "status": "ok",

        "model_version": (
            "random-forest-url-structure-v1"
            if model is not None
            else "rules-only-fallback"
        ),

        "model_loaded": model is not None,

        "model_load_error": model_load_error,
    }


# ==================================================
# 11. MESSAGE ANALYSIS ENDPOINT
# ==================================================

@app.post("/analyze-message")
def analyze_message(request: AnalyzeRequest):
    from .main import AnalyzeRequest as CurrentAnalyzeRequest
    from .main import analyze_message as analyze_current_message

    return analyze_current_message(
        CurrentAnalyzeRequest(
            message=request.message,
            urls=request.urls,
        )
    )
