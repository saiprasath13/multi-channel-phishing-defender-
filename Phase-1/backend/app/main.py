
from __future__ import annotations

import http.client
import ipaddress
import logging
import math
import os
import re
import socket
import ssl
import sqlite3
import hashlib
import hmac
import base64
import secrets
import time
import json
from pathlib import Path
from urllib.parse import unquote_plus, urljoin, urlparse, urlunsplit

import joblib
import pandas as pd
import tldextract

from fastapi import FastAPI, HTTPException, Header, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator


logger = logging.getLogger("mcpd")
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

# ==================================================
# 1. CONFIGURATION
# ==================================================

BACKEND_DIR = Path(__file__).resolve().parent.parent

MODEL_PATH = (
    BACKEND_DIR
    / "models"
    / "phishing_experiment.joblib"
)

MODEL_VERSION = "char-tfidf-structural-logistic-v1"
TEXT_MODEL_PATH = BACKEND_DIR / "models" / "message_text_model.joblib"
TEXT_MODEL_VERSION = "uci-sms-tfidf-logistic-v1"

def _read_probability_threshold(name: str, default: float) -> float:
    try:
        threshold = float(os.getenv(name, str(default)))
    except ValueError as exc:
        raise RuntimeError(f"{name} must be a number between 0 and 1.") from exc

    if not math.isfinite(threshold) or not 0 <= threshold <= 1:
        raise RuntimeError(f"{name} must be a number between 0 and 1.")

    return threshold


SAFE_THRESHOLD = _read_probability_threshold(
    "SAFE_THRESHOLD",
    0.20,
)
SUSPICIOUS_THRESHOLD = _read_probability_threshold(
    "SUSPICIOUS_THRESHOLD",
    0.45,
)
PHISHING_THRESHOLD = _read_probability_threshold(
    "PHISHING_THRESHOLD",
    0.70,
)

if not SAFE_THRESHOLD < SUSPICIOUS_THRESHOLD < PHISHING_THRESHOLD:
    raise RuntimeError(
        "SAFE_THRESHOLD must be less than SUSPICIOUS_THRESHOLD, "
        "which must be less than PHISHING_THRESHOLD."
    )

CLASSIFICATION_THRESHOLDS = {
    "safe_max_inclusive": SAFE_THRESHOLD,
    "suspicious_min_exclusive": SAFE_THRESHOLD,
    "elevated_suspicious_min_inclusive": SUSPICIOUS_THRESHOLD,
    "phishing_min_inclusive": PHISHING_THRESHOLD,
}
MAX_URLS_PER_REQUEST = 100


# ==================================================
# 2. URL NORMALIZATION
# ==================================================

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


def normalize_url(raw_url: str) -> str:

    url = (
        str(raw_url or "")
        .strip()
        .rstrip(".,!?;:)")
    )

    if not re.match(r"^https?://", url, re.IGNORECASE):
        explicit_scheme = re.match(
            r"^[a-z][a-z0-9+.-]*:",
            url,
            re.IGNORECASE,
        )
        host_with_port = re.match(
            r"^[^/:?#]+:\d+(?:/|$)",
            url,
        )
        if explicit_scheme and not host_with_port:
            return url

        url = "http://" + url

    return url


TRACKING_PARAMETER_KEYS = {
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
}

TRACKING_VALUE_INDICATORS = re.compile(
    r"(?:https?://|www\.|xn--|@|"
    r"\b(?:login|verify|account|secure|bank|wallet|password|payment|phish)\b|"
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b)",
    re.IGNORECASE,
)

PUBLIC_SUFFIX_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    fallback_to_snapshot=True,
)


def _normalize_percent_encoding(value: str) -> str:
    unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"

    def normalize_escape(match: re.Match[str]) -> str:
        character = chr(int(match.group(1), 16))
        return character if character in unreserved else f"%{match.group(1).upper()}"

    return re.sub(r"%([0-9a-fA-F]{2})", normalize_escape, value)


def _is_tracking_parameter(name: str) -> bool:
    normalized_name = unquote_plus(name).lower()
    return (
        normalized_name.startswith("utm_")
        or normalized_name in TRACKING_PARAMETER_KEYS
    )


def _tracking_parameter_requires_model_analysis(value: str) -> bool:
    decoded_value = unquote_plus(value)
    return bool(TRACKING_VALUE_INDICATORS.search(decoded_value))


def _registered_domain(hostname: str) -> str | None:
    try:
        ipaddress.ip_address(hostname)
        return None
    except ValueError:
        pass

    hostname = hostname.rstrip(".").encode("idna").decode("ascii").lower()
    return (
        PUBLIC_SUFFIX_EXTRACTOR(hostname).top_domain_under_public_suffix
        or None
    )


def _model_input_url(url: str) -> str:
    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        raise RuntimeError("The URL has no hostname.")

    try:
        hostname = hostname.rstrip(".").encode("idna").decode("ascii").lower()
        port = parsed.port
    except (UnicodeError, ValueError) as exc:
        raise RuntimeError("The URL hostname or port is invalid.") from exc

    if port == (80 if parsed.scheme.lower() == "http" else 443):
        port = None

    authority_suffix = f":{port}" if port is not None else ""
    path = _normalize_percent_encoding(parsed.path)
    if path == "/":
        path = ""

    query_parts = []
    tracking_parameters = []
    inspect_tracking_values = False
    for parameter in parsed.query.split("&") if parsed.query else []:
        name, _, value = parameter.partition("=")
        if _is_tracking_parameter(name):
            tracking_parameters.append(parameter)
            if _tracking_parameter_requires_model_analysis(value):
                inspect_tracking_values = True
        else:
            query_parts.append(_normalize_percent_encoding(parameter))

    if tracking_parameters and inspect_tracking_values:
        query_parts.extend(
            _normalize_percent_encoding(parameter)
            for parameter in tracking_parameters
        )

    query = "&".join(query_parts)
    fragment = _normalize_percent_encoding(parsed.fragment)

    formatted_host = f"[{hostname}]" if ":" in hostname else hostname
    return urlunsplit((
        parsed.scheme.lower(),
        f"{formatted_host}{authority_suffix}",
        path,
        query,
        fragment,
    ))


# ==================================================
# 3. FASTAPI APPLICATION
# ==================================================

app = FastAPI(
    title="Multi-Channel Phishing Detection API",
    version="3.0.0",
    description=(
        "AI-based multi-channel phishing detection "
        "using Character TF-IDF and URL Structural Features."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://web.whatsapp.com",
        "https://web.telegram.org",
        "https://mail.google.com",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:5175",
        "http://localhost:8081",
        "http://127.0.0.1:8081",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)


# ==================================================
# 4. REQUEST MODEL
# ==================================================

class AnalyzeRequest(BaseModel):

    message: str = Field(
        default="",
        max_length=10000,
    )

    urls: list[str] = Field(
        default_factory=list,
        max_length=100,
    )

    @field_validator("urls")
    @classmethod
    def validate_url_lengths(cls, urls: list[str]) -> list[str]:
        if any(len(url) > 2048 for url in urls):
            raise ValueError("Each URL must be at most 2048 characters.")
        return urls


class AuthRequest(BaseModel):
    name: str = Field(default="", max_length=100)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8, max_length=128)


DB_PATH = Path(os.getenv("MCPD_DB_PATH", str(BACKEND_DIR / "mcpd.db")))
JWT_SECRET = os.getenv("MCPD_JWT_SECRET", secrets.token_hex(32))
JWT_TTL_SECONDS = int(os.getenv("MCPD_JWT_TTL_SECONDS", "86400"))


def _db() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def _init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _db() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                channel TEXT NOT NULL,
                input_text TEXT,
                scanned_urls TEXT,
                status TEXT NOT NULL,
                risk_score INTEGER,
                phishing_probability REAL,
                reasons TEXT,
                url_results TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            """
        )


def _hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    resolved_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        resolved_salt.encode("ascii"),
        200_000,
    )
    return digest.hex(), resolved_salt


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _jwt_encode(payload: dict) -> str:
    header = _b64url(b'{"alg":"HS256","typ":"JWT"}')
    import json

    body = _b64url(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signature = hmac.new(
        JWT_SECRET.encode("utf-8"),
        f"{header}.{body}".encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{header}.{body}.{_b64url(signature)}"


def _jwt_decode(token: str) -> dict:
    import json

    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed token")
    header, body, signature = parts
    expected = hmac.new(
        JWT_SECRET.encode("utf-8"),
        f"{header}.{body}".encode("ascii"),
        hashlib.sha256,
    ).digest()
    try:
        supplied = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
    except Exception as exc:
        raise ValueError("Malformed token") from exc
    if not hmac.compare_digest(expected, supplied):
        raise ValueError("Invalid token")
    try:
        payload = json.loads(
            base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8")
        )
        if payload.get("exp", 0) < int(time.time()):
            raise ValueError("Token expired")
        return payload
    except Exception as exc:
        raise ValueError("Malformed or expired token") from exc


def _current_user(authorization: str | None) -> dict:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Authentication required.")
    try:
        payload = _jwt_decode(authorization.split(None, 1)[1].strip())
        user_id = int(payload["sub"])
    except (ValueError, KeyError, TypeError):
        raise HTTPException(status_code=401, detail="Invalid or expired session.")

    with _db() as connection:
        user = connection.execute(
            "SELECT id, name, email, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    if user is None:
        raise HTTPException(status_code=401, detail="User not found.")
    return dict(user)


_init_db()


# ==================================================
# 5. URL EXTRACTION
# ==================================================

URL_PATTERN = re.compile(
    r"https?://[^\s<>\"']+|www\.[^\s<>\"']+",
    re.IGNORECASE,
)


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
# 5A. MESSAGE TEXT ANALYSIS
# ==================================================

MESSAGE_REQUEST_ACTIONS = (
    r"(?:send|share|provide|reply|give|enter|submit|confirm|verify|"
    r"update|reveal|forward|tell|type|need)"
)
MESSAGE_OTP_TERMS = (
    r"(?:otp|one[ -]?time (?:password|passcode)|verification code|"
    r"security code|2fa code)"
)
MESSAGE_CREDENTIAL_TERMS = (
    r"(?:password|passcode|credentials?|username|user name|login details|"
    r"sign[ -]?in details|pin)"
)
MESSAGE_NEGATED_DISCLOSURE = re.compile(
    r"\b(?:never|do not|don't|should not|shouldn't|cannot|can't)\b"
    r".{0,50}\b(?:send|share|provide|reply|give|reveal|forward|tell)\b"
    r".{0,50}\b(?:"
    + MESSAGE_OTP_TERMS
    + r"|"
    + MESSAGE_CREDENTIAL_TERMS
    + r"|bank(?:ing)? details|bank account|account number|routing number|"
    r"sort code|credit card|debit card|card number|cvv|cvc|iban)\b",
    re.IGNORECASE,
)


def _message_indicators(message: str) -> list[dict[str, object]]:
    text = re.sub(r"\s+", " ", message).lower()
    indicators: list[dict[str, object]] = []

    def add(code: str, pattern: str, points: int, reason: str) -> None:
        if re.search(pattern, text, re.IGNORECASE):
            indicators.append({
                "code": code,
                "points": points,
                "reason": reason,
            })

    add(
        "urgency",
        r"\b(?:urgent(?:ly)?|immediately|asap|act now|action required|"
        r"within\s+\d+\s+(?:minute|hour|day)s?|final notice|deadline|"
        r"expires? (?:today|soon|in))\b",
        12,
        "The message applies urgency or a deadline to prompt quick action.",
    )
    add(
        "threat",
        r"\b(?:suspend(?:ed|ing)?|lock(?:ed|out)?|deactivat(?:e|ed|ing)|"
        r"terminat(?:e|ed|ion)|legal action|arrest|penalt(?:y|ies)|"
        r"account (?:will be )?closed|blocked)\b",
        15,
        "The message threatens account restriction or another negative consequence.",
    )

    not_to_disclose = MESSAGE_NEGATED_DISCLOSURE.search(text) is not None
    requested_otp = re.search(
        rf"\b{MESSAGE_REQUEST_ACTIONS}\b.{{0,60}}\b{MESSAGE_OTP_TERMS}\b"
        rf"|\b{MESSAGE_OTP_TERMS}\b.{{0,60}}\b{MESSAGE_REQUEST_ACTIONS}\b",
        text,
        re.IGNORECASE,
    )
    requested_credentials = re.search(
        rf"\b{MESSAGE_REQUEST_ACTIONS}\b.{{0,60}}\b{MESSAGE_CREDENTIAL_TERMS}\b"
        rf"|\b{MESSAGE_CREDENTIAL_TERMS}\b.{{0,60}}\b{MESSAGE_REQUEST_ACTIONS}\b",
        text,
        re.IGNORECASE,
    )
    if requested_otp and not not_to_disclose:
        indicators.append({
            "code": "otp_request",
            "points": 45,
            "reason": "The message asks for a one-time passcode or verification code.",
        })
    if requested_credentials and not not_to_disclose:
        indicators.append({
            "code": "credential_request",
            "points": 38,
            "reason": "The message asks the recipient to disclose or enter login credentials.",
        })

    banking_details = (
        r"(?:bank(?:ing)? details|bank account|account number|routing number|"
        r"sort code|credit card|debit card|card number|cvv|cvc|iban|"
        r"security code)"
    )
    requested_banking_details = re.search(
        rf"\b{MESSAGE_REQUEST_ACTIONS}\b.{{0,60}}\b{banking_details}\b"
        rf"|\b{banking_details}\b.{{0,60}}\b{MESSAGE_REQUEST_ACTIONS}\b",
        text,
        re.IGNORECASE,
    )
    if requested_banking_details and not not_to_disclose:
        indicators.append({
            "code": "banking_information_request",
            "points": 38,
            "reason": "The message requests banking or payment-card information.",
        })

    add(
        "impersonation",
        r"\b(?:we are|we're|this is|from|official|on behalf of)\b.{0,60}"
        r"\b(?:your )?(?:bank|credit union|paypal|amazon|apple|microsoft|"
        r"google|netflix|irs|hmrc|dhl|fedex|ups|whatsapp|meta|telegram|"
        r"security team|support team|customer service)\b"
        r"|\b(?:your bank|your credit union|your payment provider)\b",
        20,
        "The sender claims to represent a bank, service, or support organization.",
    )
    add(
        "suspicious_language",
        r"\b(?:claim (?:your )?(?:prize|reward|gift|bonus)|you have won|"
        r"gift card|free money|unusual activity|payment failed|delivery fee)\b",
        8,
        "The message contains common prize, account-alert, or payment-bait language.",
    )

    return indicators


def analyze_message_text(message: str) -> dict[str, object]:
    if message_text_model is None:
        raise RuntimeError("The message text classifier is unavailable.")

    probabilities = message_text_model.predict_proba([message])
    classes = list(message_text_model.classes_)
    if "spam" not in classes or len(probabilities) != 1:
        raise RuntimeError("The message text classifier returned an invalid result.")

    spam_probability = float(probabilities[0][classes.index("spam")])
    if not math.isfinite(spam_probability) or not 0 <= spam_probability <= 1:
        raise RuntimeError("The message text classifier returned an invalid probability.")

    indicators = _message_indicators(message)
    codes = {indicator["code"] for indicator in indicators}
    points = sum(int(indicator["points"]) for indicator in indicators)
    if (
        codes.intersection({
            "credential_request",
            "otp_request",
            "banking_information_request",
        })
        and codes.intersection({"urgency", "threat", "impersonation"})
    ):
        points += 15

    risk_score = min(100, round(spam_probability * 50 + points))
    if risk_score >= math.ceil(PHISHING_THRESHOLD * 100):
        status = "PHISHING"
    elif risk_score > SAFE_THRESHOLD * 100:
        status = "SUSPICIOUS"
    else:
        status = "SAFE"

    reasons = [
        (
            "Text model estimates "
            f"{spam_probability:.1%} spam-like language probability; "
            "this is not a calibrated phishing probability."
        )
    ]
    reasons.extend(indicator["reason"] for indicator in indicators)
    if status == "SAFE":
        reasons.append(
            "No high-risk text indicators were detected; this result is not a guarantee of safety."
        )

    return {
        "status": status,
        "risk_score": risk_score,
        "spam_probability": round(spam_probability, 4),
        "model_version": TEXT_MODEL_VERSION,
        "model_loaded": True,
        "reasons": list(dict.fromkeys(reasons)),
    }


# ==================================================
# 6. EXPERIMENTAL MODEL LOADING
# ==================================================

model = None
model_load_error = None

try:

    if MODEL_PATH.exists():

        model = joblib.load(MODEL_PATH)

        logger.info("Phishing model loaded (%s)", MODEL_VERSION)

    else:

        model_load_error = "Model file not found"
        logger.error("Phishing model file is missing")

except Exception as exc:

    model_load_error = type(exc).__name__
    logger.exception("Phishing model could not be loaded")

message_text_model = None
message_text_model_load_error = None

try:
    if TEXT_MODEL_PATH.exists():
        message_text_model = joblib.load(TEXT_MODEL_PATH)
        logger.info("Message text model loaded (%s)", TEXT_MODEL_VERSION)
    else:
        message_text_model_load_error = "Model file not found"
        logger.error("Message text model file is missing")
except Exception as exc:
    message_text_model_load_error = type(exc).__name__
    logger.exception("Message text model could not be loaded")


# ==================================================
# 7. MODEL PREDICTION
# ==================================================

def get_model_prediction(url: str) -> tuple[float, str]:

    if model is None:

        raise RuntimeError(
            "Experimental ML model is unavailable."
        )

    input_url = _model_input_url(url)
    input_data = pd.DataFrame({
        "url": [prepare_url(input_url)]
    })

    probabilities = model.predict_proba(input_data)

    classifier = model.classifier
    classes = list(classifier.classes_)

    if 1 not in classes:

        raise RuntimeError(
            "Phishing class (1) is missing from the model."
        )

    if len(probabilities) != 1 or len(probabilities[0]) != len(classes):
        raise RuntimeError("The model returned an invalid probability result.")

    class_probabilities = [
        float(probability)
        for probability in probabilities[0]
    ]

    if any(
        not math.isfinite(probability) or not 0 <= probability <= 1
        for probability in class_probabilities
    ) or not math.isclose(
        sum(class_probabilities),
        1.0,
        rel_tol=1e-5,
        abs_tol=1e-7,
    ):
        raise RuntimeError("The model returned an invalid probability.")

    phishing_index = classes.index(1)
    predicted_class = classes[class_probabilities.index(max(class_probabilities))]

    if predicted_class not in (0, 1):
        raise RuntimeError("The model returned an unsupported prediction class.")

    return class_probabilities[phishing_index], (
        "PHISHING" if predicted_class == 1 else "LEGITIMATE"
    )


def get_phishing_probability(url: str) -> float:
    return get_model_prediction(url)[0]


# ==================================================
# 8. SHORTENED URL / REDIRECT INSPECTION
# ==================================================

SHORTENER_HOSTS = {
    "bit.ly",
    "t.co",
    "tinyurl.com",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
    "lnkd.in",
    "youtu.be",
    "goo.gl",
    "eej.at",
}

REDIRECT_TIMEOUT_SECONDS = 4


def is_shortened_host(host: str) -> bool:

    return (
        (host or "").lower().rstrip(".")
        in SHORTENER_HOSTS
    )


def _is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass

    try:
        ascii_host = host.rstrip(".").encode("idna").decode("ascii")
    except UnicodeError:
        return False

    if not ascii_host:
        return False

    return all(
        len(label) <= 63
        and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in ascii_host.lower().split(".")
    )


def _resolve_public_addresses(host: str) -> list[str]:
    """Resolve once and reject a host if any answer is not globally routable."""
    try:
        address = ipaddress.ip_address(host)
        return [str(address)] if address.is_global else []
    except ValueError:
        pass

    try:
        addresses = socket.getaddrinfo(
            host,
            None,
            type=socket.SOCK_STREAM,
        )

    except OSError:
        return []

    if not addresses:
        return []

    public_addresses = []
    for item in addresses:
        try:
            address = ipaddress.ip_address(item[4][0])
        except ValueError:
            return []

        if not address.is_global:
            return []

        normalized = str(address)
        if normalized not in public_addresses:
            public_addresses.append(normalized)

    return public_addresses


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a previously validated IP while retaining host TLS checks."""

    def __init__(self, host: str, address: str, timeout: int):
        super().__init__(
            host=host,
            port=443,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
        self.address = address

    def connect(self) -> None:
        sock = socket.create_connection(
            (self.address, self.port),
            self.timeout,
            self.source_address,
        )
        self.sock = self._context.wrap_socket(
            sock,
            server_hostname=self.host,
        )


def inspect_shortener_redirect(url: str) -> dict:

    """Inspect one HEAD response without following redirects."""

    result = {
        "is_shortened": False,
        "checked": False,
        "http_status": None,
        "redirect_url": None,
        "destination_host": None,
        "error": None,
    }

    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        result["is_shortened"] = is_shortened_host(host)
    except ValueError:
        result["error"] = "URL authority could not be parsed."
        return result

    if not result["is_shortened"]:
        return result

    if parsed.scheme != "https":

        result["error"] = (
            "Shortener inspection requires HTTPS."
        )

        return result

    try:
        port = parsed.port
    except ValueError:
        result["error"] = "Shortener URL contains an invalid port."
        return result

    if port not in (None, 443):
        result["error"] = "Shortener inspection only permits HTTPS port 443."
        return result

    addresses = _resolve_public_addresses(host)
    if not addresses:

        result["error"] = (
            "Shortener host could not be verified as a public address."
        )

        return result

    connection = PinnedHTTPSConnection(
        host,
        addresses[0],
        REDIRECT_TIMEOUT_SECONDS,
    )
    try:
        request_target = urlunsplit(
            ("", "", parsed.path or "/", parsed.query, "")
        )
        connection.request(
            "HEAD",
            request_target,
            headers={
                "User-Agent": "MCPD-Redirect-Inspector/1.0",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        result["checked"] = True
        result["http_status"] = response.status
        location = response.getheader("Location")

        if location:
            destination = urljoin(url, location.strip())
            try:
                destination_parsed = urlparse(destination)
                destination_scheme = destination_parsed.scheme
                destination_host = destination_parsed.hostname
                destination_username = destination_parsed.username
                destination_password = destination_parsed.password
                destination_port = destination_parsed.port
            except ValueError:
                destination_scheme = None
                destination_host = None
                destination_username = None
                destination_password = None
                destination_port = None

            if (
                destination_scheme in ("http", "https")
                and destination_host
                and destination_username is None
                and destination_password is None
                and destination_port in (None, 80, 443)
                and _is_valid_hostname(destination_host)
                and len(destination) <= 2048
                and not any(ord(character) < 32 for character in destination)
            ):
                result["redirect_url"] = destination
                result["destination_host"] = (
                    destination_host.lower()
                )

    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
        logger.info(
            "Shortener inspection failed for %s: %s",
            host,
            type(exc).__name__,
        )
        result["error"] = "Redirect inspection could not be completed."
    finally:
        connection.close()

    return result


# ==================================================
# 9. URL ANALYSIS
# ==================================================

def inspect_url(raw_url: str) -> dict:

    url = normalize_url(raw_url)

    try:
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port
        valid_host = _is_valid_hostname(host or "")
    except ValueError:
        parsed = None
        host = None
        port = None
        valid_host = False

    if (
        parsed is None
        or parsed.scheme.lower() not in ("http", "https")
        or not host
        or not valid_host
        or any(character.isspace() for character in url)
        or len(url) > 2048
        or parsed.username is not None
        or parsed.password is not None
        or (port is not None and not 1 <= port <= 65535)
    ):

        return {
            "url": raw_url,
            "status": "UNVERIFIED",
            "registered_domain": None,
            "risk_score": None,
            "phishing_probability": None,
            "ml_prediction": None,
            "reasons": [
                "URL format could not be validated."
            ],
            "classification_thresholds": CLASSIFICATION_THRESHOLDS,
            "redirect_analysis": {
                "is_shortened": False,
                "checked": False,
                "http_status": None,
                "redirect_url": None,
                "destination_host": None,
                "error": None,
            },
        }

    registered_domain = _registered_domain(host)
    reasons = []

    rule_score = 0

    # --------------------------------------------------
    # SHORTENED URL INSPECTION
    # --------------------------------------------------

    redirect_analysis = inspect_shortener_redirect(url)

    is_shortened = redirect_analysis["is_shortened"]

    if is_shortened:

        rule_score += 5

        reasons.append(
            "URL uses a known link-shortening service; "
            "inspect its destination carefully."
        )

        if redirect_analysis["redirect_url"]:

            reasons.append(
                "Shortened URL redirects to "
                f"{redirect_analysis['destination_host']} "
                f"(HTTP {redirect_analysis['http_status']})."
            )

        elif redirect_analysis["error"]:

            reasons.append(
                "Shortened URL destination could not be verified: "
                f"{redirect_analysis['error']}"
            )

        else:

            reasons.append(
                "Shortened URL did not provide a redirect "
                "destination in the HEAD response."
            )

    if any(
        _is_tracking_parameter(parameter.partition("=")[0])
        for parameter in parsed.query.split("&")
    ):
        reasons.append(
            "Standard tracking parameters are treated as metadata, not as "
            "evidence that a URL is safe; the hostname, path, and remaining "
            "query are still analyzed."
        )

    # --------------------------------------------------
    # URL STRUCTURE RULES
    # --------------------------------------------------

    if parsed.scheme.lower() != "https":

        rule_score += 15

        reasons.append(
            "Link does not use HTTPS."
        )

    if "@" in parsed.netloc:

        rule_score += 25

        reasons.append(
            "URL contains an @ symbol in its authority section."
        )

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        ascii_host = host.lower()

    if any(label.startswith("xn--") for label in ascii_host.split(".")):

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

    # --------------------------------------------------
    # MACHINE LEARNING PREDICTION
    # --------------------------------------------------

    phishing_probability = None

    ml_prediction = None

    if model is not None:

        try:

            probability, ml_prediction = get_model_prediction(url)

            if redirect_analysis["redirect_url"]:
                destination_probability, destination_prediction = (
                    get_model_prediction(redirect_analysis["redirect_url"])
                )
                reasons.append(
                    "The final redirect destination was also analyzed by the "
                    "ML model (phishing probability "
                    f"{destination_probability:.1%})."
                )
                if destination_probability > probability:
                    probability = destination_probability
                    ml_prediction = destination_prediction

            phishing_probability = round(
                probability,
                4,
            )

            if probability >= PHISHING_THRESHOLD:

                status = "PHISHING"

                reasons.insert(
                    0,
                    (
                        "ML model estimates a high phishing "
                        f"probability ({probability:.1%})."
                    ),
                )

            elif probability >= SUSPICIOUS_THRESHOLD:

                status = "SUSPICIOUS"

                reasons.insert(
                    0,
                    (
                        "ML model estimates an elevated phishing "
                        f"probability ({probability:.1%})."
                    ),
                )

            elif probability > SAFE_THRESHOLD:

                status = "SUSPICIOUS"

                reasons.insert(
                    0,
                    (
                        "ML model estimates a low-to-moderate phishing "
                        f"probability ({probability:.1%}); treat the link cautiously."
                    ),
                )

            elif rule_score >= 25:

                status = "SUSPICIOUS"

                reasons.insert(
                    0,
                    (
                        "URL structure checks detected multiple "
                        f"caution indicators (rule score {rule_score})."
                    ),
                )

            else:
                status = "SAFE"

                reasons.insert(
                    0,
                    (
                        "ML model estimates a low phishing "
                        f"probability ({probability:.1%}); "
                        "this is not a guarantee of safety."
                    ),
                )

            # Do not label a shortened link SAFE
            # based on its short URL alone.

            if is_shortened and status == "SAFE":

                status = "UNVERIFIED"

                reasons.insert(
                    0,
                    "Shortened URL was not classified as SAFE "
                    "because its final destination is not "
                    "independently verified.",
                )

        except Exception as exc:

            logger.exception(
                "ML prediction failed for a validated URL (%s)",
                type(exc).__name__,
            )
            status = "UNVERIFIED"

            reasons.insert(
                0,
                "ML prediction failed; URL was not verified.",
            )

    else:
        status = "UNVERIFIED"

        reasons.insert(
            0,
            "Trained ML model is unavailable; "
            "URL-structure checks alone cannot produce a reliable verdict.",
        )

    if not reasons:

        reasons.append(
            "No obvious URL-structure warning was detected. "
            "This does not guarantee the URL is safe."
        )

    # --------------------------------------------------
    # FINAL RISK SCORE
    # --------------------------------------------------

    ml_risk_score = (
        round(phishing_probability * 100)
        if phishing_probability is not None
        else 0
    )
    risk_score = max(ml_risk_score, min(rule_score, 100))

    if status == "SAFE":
        risk_score = min(
            risk_score,
            math.floor(SAFE_THRESHOLD * 100),
        )
    elif status == "SUSPICIOUS":
        risk_score = min(
            max(risk_score, math.floor(SAFE_THRESHOLD * 100) + 1),
            math.ceil(PHISHING_THRESHOLD * 100) - 1,
        )
    elif status == "PHISHING":
        risk_score = max(
            risk_score,
            math.ceil(PHISHING_THRESHOLD * 100),
        )

    return {
        "url": raw_url,
        "status": status,
        "registered_domain": registered_domain,
        "risk_score": risk_score,
        "phishing_probability": phishing_probability,
        "ml_prediction": ml_prediction,
        "reasons": reasons,
        "classification_thresholds": CLASSIFICATION_THRESHOLDS,
        "redirect_analysis": redirect_analysis,
    }


# ==================================================
# 10. ROOT ENDPOINT
# ==================================================

@app.get("/")
def root():

    return {
        "name": "Multi-Channel Phishing Detection API",
        "status": "running",
        "model_loaded": model is not None,
        "text_model_loaded": message_text_model is not None,
        "text_model_version": (
            TEXT_MODEL_VERSION
            if message_text_model is not None
            else None
        ),
        "model_version": (
            MODEL_VERSION
            if model is not None
            else "rules-only-fallback"
        ),
        "classification_thresholds": CLASSIFICATION_THRESHOLDS,
    }


# ==================================================
# 11. HEALTH CHECK
# ==================================================

@app.get("/health")
def health():

    return {
        "status": (
            "ok"
            if model is not None and message_text_model is not None
            else "degraded"
        ),
        "model_version": (
            MODEL_VERSION
            if model is not None
            else "rules-only-fallback"
        ),
        "model_loaded": model is not None,
        "text_model_loaded": message_text_model is not None,
        "text_model_version": (
            TEXT_MODEL_VERSION
            if message_text_model is not None
            else None
        ),
        "classification_thresholds": CLASSIFICATION_THRESHOLDS,
    }


# ==================================================
# 12. MESSAGE ANALYSIS ENDPOINT
# ==================================================

@app.post("/analyze-message")
def analyze_message(request: AnalyzeRequest):
    message = request.message.strip()
    message_urls = extract_urls(message)
    supplied_urls = [
        normalize_url(url)
        for url in request.urls
        if url.strip()
    ]

    all_urls = list(dict.fromkeys(
        message_urls + supplied_urls
    ))

    if len(all_urls) > MAX_URLS_PER_REQUEST:
        raise HTTPException(
            status_code=422,
            detail=f"A message can contain at most {MAX_URLS_PER_REQUEST} unique URLs.",
        )

    results = [inspect_url(url) for url in all_urls]

    text_analysis = None
    if message:
        try:
            text_analysis = analyze_message_text(message)
        except RuntimeError as exc:
            logger.error("Message text analysis failed: %s", exc)
            if not results:
                raise HTTPException(
                    status_code=503,
                    detail="The message text classifier is unavailable.",
                ) from exc
            text_analysis = {
                "status": "UNVERIFIED",
                "risk_score": None,
                "spam_probability": None,
                "model_version": None,
                "model_loaded": False,
                "reasons": [
                    "Message text could not be classified; URL results are reported separately."
                ],
            }

    if not message and not results:
        empty_text_analysis = {
            "status": "UNVERIFIED",
            "risk_score": None,
            "spam_probability": None,
            "model_version": (
                TEXT_MODEL_VERSION
                if message_text_model is not None
                else None
            ),
            "model_loaded": message_text_model is not None,
            "reasons": ["No message text or URL was provided."],
        }
        return {
            "status": "UNVERIFIED",
            "overall_status": "UNVERIFIED",
            "risk_score": None,
            "reasons": empty_text_analysis["reasons"],
            "scanned_urls": [],
            "model_version": MODEL_VERSION if model is not None else "rules-only-fallback",
            "model_loaded": model is not None,
            "text_model_version": empty_text_analysis["model_version"],
            "text_model_loaded": message_text_model is not None,
            "text_analysis": empty_text_analysis,
            "classification_thresholds": CLASSIFICATION_THRESHOLDS,
            "ml_prediction": None,
            "phishing_probability": None,
            "probabilities": None,
            "url_results": [],
        }

    status_priority = {
        "SAFE": 0,
        "UNVERIFIED": 1,
        "SUSPICIOUS": 2,
        "PHISHING": 3,
    }
    statuses = [item["status"] for item in results]
    if text_analysis is not None:
        statuses.append(str(text_analysis["status"]))
    overall_status = max(statuses, key=status_priority.__getitem__)

    overall_reasons = []
    if text_analysis is not None:
        overall_reasons.extend(text_analysis["reasons"])
    for item in results:
        if item["status"] != "SAFE":
            overall_reasons.extend(item["reasons"])
    if not overall_reasons:
        overall_reasons = [
            "No high-risk message or URL indicators were detected. This is not a guarantee of safety."
        ]
    overall_reasons = list(dict.fromkeys(overall_reasons))

    logger.info(
        "Analyzed message text and %d URLs with overall status %s",
        len(results),
        overall_status,
    )

    scores = [item["risk_score"] for item in results if item["risk_score"] is not None]
    if text_analysis is not None and text_analysis["risk_score"] is not None:
        scores.append(int(text_analysis["risk_score"]))
    probabilities = [
        item["phishing_probability"]
        for item in results
        if item["phishing_probability"] is not None
    ]
    highest_probability_result = max(
        (
            item
            for item in results
            if item["phishing_probability"] is not None
        ),
        key=lambda item: item["phishing_probability"],
        default={},
    )

    combined_probabilities = {}
    if text_analysis is not None and text_analysis["spam_probability"] is not None:
        combined_probabilities["text_spam_like"] = text_analysis["spam_probability"]
    if probabilities:
        combined_probabilities["phishing"] = max(probabilities)

    return {
        "status": overall_status,
        "overall_status": overall_status,
        "risk_score": max(scores, default=None),
        "reasons": overall_reasons,
        "scanned_urls": all_urls,
        "model_version": (
            MODEL_VERSION
            if model is not None
            else "rules-only-fallback"
        ),
        "model_loaded": model is not None,
        "text_model_version": (
            TEXT_MODEL_VERSION
            if message_text_model is not None
            else None
        ),
        "text_model_loaded": message_text_model is not None,
        "text_analysis": text_analysis,
        "ml_prediction": highest_probability_result.get("ml_prediction"),
        "probabilities": combined_probabilities or None,
        "phishing_probability": max(probabilities, default=None),
        "classification_thresholds": CLASSIFICATION_THRESHOLDS,
        "url_results": results,
    }


# ==================================================
# 13. AUTHENTICATION AND PRIVATE SCAN HISTORY
# ==================================================

@app.post("/auth/register")
def register(request: AuthRequest):
    email = request.email.strip().lower()
    if "@" not in email or "." not in email:
        raise HTTPException(status_code=422, detail="Enter a valid email address.")

    password_hash, salt = _hash_password(request.password)
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        with _db() as connection:
            cursor = connection.execute(
                "INSERT INTO users (name, email, password_hash, salt, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (request.name.strip() or email.split("@")[0], email, password_hash, salt, created_at),
            )
            user_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="An account already exists for this email.")

    token = _jwt_encode({
        "sub": str(user_id),
        "email": email,
        "iat": int(time.time()),
        "exp": int(time.time()) + JWT_TTL_SECONDS,
    })
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {"id": user_id, "name": request.name.strip() or email.split("@")[0], "email": email},
    }


@app.post("/auth/login")
def login(request: LoginRequest):
    email = request.email.strip().lower()
    with _db() as connection:
        user = connection.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,),
        ).fetchone()
    if user is None:
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    supplied_hash, _ = _hash_password(request.password, user["salt"])
    if not hmac.compare_digest(supplied_hash, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    token = _jwt_encode({
        "sub": str(user["id"]),
        "email": email,
        "iat": int(time.time()),
        "exp": int(time.time()) + JWT_TTL_SECONDS,
    })
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {"id": user["id"], "name": user["name"], "email": user["email"]},
    }


@app.get("/auth/me")
def me(Authorization: str | None = Header(default=None)):
    return {"user": _current_user(Authorization)}


@app.post("/analyze-url")
def analyze_url(
    payload: dict,
    Authorization: str | None = Header(default=None),
):
    url = str(payload.get("url", "")).strip()
    if not url:
        raise HTTPException(status_code=422, detail="A URL is required.")
    if len(url) > 2048:
        raise HTTPException(status_code=422, detail="The URL is too long.")

    result = inspect_url(url)
    user = None
    try:
        if Authorization:
            user = _current_user(Authorization)
    except HTTPException:
        user = None

    if user is not None:
        created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with _db() as connection:
            connection.execute(
                "INSERT INTO scans "
                "(user_id, channel, input_text, scanned_urls, status, risk_score, "
                "phishing_probability, reasons, url_results, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    user["id"],
                    str(payload.get("channel", "url")).lower(),
                    url,
                    json.dumps([url]),
                    result["status"],
                    result["risk_score"],
                    result["phishing_probability"],
                    json.dumps(result["reasons"]),
                    json.dumps([result]),
                    created_at,
                ),
            )
    return result


@app.post("/scans")
def create_scan(
    payload: dict,
    Authorization: str | None = Header(default=None),
):
    user = _current_user(Authorization)
    status = str(payload.get("status", "UNVERIFIED")).upper()
    if status not in {"SAFE", "SUSPICIOUS", "PHISHING", "UNVERIFIED"}:
        status = "UNVERIFIED"
    risk_score = payload.get("risk_score")
    if isinstance(risk_score, (int, float)):
        risk_score = max(0, min(100, int(risk_score)))
    else:
        risk_score = None

    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with _db() as connection:
        cursor = connection.execute(
            "INSERT INTO scans "
            "(user_id, channel, input_text, scanned_urls, status, risk_score, "
            "phishing_probability, reasons, url_results, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                user["id"],
                str(payload.get("channel", "message")).lower(),
                str(payload.get("input_text", ""))[:10000],
                json.dumps(payload.get("scanned_urls", [])),
                status,
                risk_score,
                payload.get("phishing_probability"),
                json.dumps(payload.get("reasons", [])),
                json.dumps(payload.get("url_results", [])),
                created_at,
            ),
        )
    return {"id": cursor.lastrowid, "status": status}


@app.get("/scans")
def list_scans(
    status: str | None = None,
    Authorization: str | None = Header(default=None),
):
    user = _current_user(Authorization)
    query = "SELECT * FROM scans WHERE user_id = ?"
    parameters: list = [user["id"]]
    if status:
        normalized_status = status.upper()
        if normalized_status in {"SAFE", "SUSPICIOUS", "PHISHING", "UNVERIFIED"}:
            query += " AND status = ?"
            parameters.append(normalized_status)
    query += " ORDER BY id DESC LIMIT 500"

    with _db() as connection:
        rows = connection.execute(query, parameters).fetchall()

    scans = []
    for row in rows:
        item = dict(row)
        for key in ("scanned_urls", "reasons", "url_results"):
            try:
                item[key] = json.loads(item[key] or "[]")
            except json.JSONDecodeError:
                item[key] = []
        scans.append(item)
    return {"scans": scans}


@app.delete("/scans/{scan_id}")
def delete_scan(
    scan_id: int,
    Authorization: str | None = Header(default=None),
):
    user = _current_user(Authorization)
    with _db() as connection:
        cursor = connection.execute(
            "DELETE FROM scans WHERE id = ? AND user_id = ?",
            (scan_id, user["id"]),
        )
    if cursor.rowcount == 0:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"deleted": True}


@app.post("/extract-qr")
async def extract_qr(
    file: UploadFile = File(...),
    Authorization: str | None = Header(default=None),
):
    if file.content_type not in {"image/jpeg", "image/png", "image/webp"}:
        raise HTTPException(status_code=415, detail="Upload a JPEG, PNG, or WebP image.")
    try:
        import cv2
        import numpy as np
    except ImportError:
        raise HTTPException(
            status_code=501,
            detail="QR image decoding is not installed on the server.",
        )

    content = await file.read()
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Image exceeds 10 MB.")
    array = np.frombuffer(content, dtype=np.uint8)
    image = cv2.imdecode(array, cv2.IMREAD_GRAYSCALE)
    if image is None:
        raise HTTPException(status_code=422, detail="The image could not be decoded.")

    detector = cv2.QRCodeDetector()
    value, points, _ = detector.detectAndDecode(image)
    if not value:
        raise HTTPException(status_code=422, detail="No QR code or URL was found.")
    return {"url": value}


@app.post("/extract-screenshot")
async def extract_screenshot(
    file: UploadFile = File(...),
    Authorization: str | None = Header(default=None),
):
    if file.content_type not in {"image/jpeg", "image/png", "image/webp"}:
        raise HTTPException(status_code=415, detail="Upload a JPEG, PNG, or WebP image.")
    try:
        import pytesseract
        from PIL import Image
        from io import BytesIO
    except ImportError:
        raise HTTPException(
            status_code=501,
            detail="Screenshot OCR dependencies are not installed on the server.",
        )

    content = await file.read()
    if len(content) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Image exceeds 10 MB.")
    try:
        image = Image.open(BytesIO(content))
        text = pytesseract.image_to_string(image)
    except Exception as exc:
        raise HTTPException(status_code=422, detail="OCR could not read the screenshot.") from exc
    if not text.strip():
        raise HTTPException(status_code=422, detail="No text was recognized.")
    return {"text": text, "urls": extract_urls(text)}
