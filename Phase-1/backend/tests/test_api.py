import math
from pathlib import Path

import pandas as pd
import pytest
from pydantic import ValidationError

from app import main, main_backup


def _no_redirect(url):
    return {
        "is_shortened": False,
        "checked": False,
        "http_status": None,
        "redirect_url": None,
        "destination_host": None,
        "error": None,
    }


def test_health_response_does_not_expose_server_paths():
    response = main.health()

    assert response["status"] in {"ok", "degraded"}
    assert isinstance(response["model_loaded"], bool)
    assert response["classification_thresholds"] == {
        "safe_max_inclusive": main.SAFE_THRESHOLD,
        "suspicious_min_exclusive": main.SAFE_THRESHOLD,
        "elevated_suspicious_min_inclusive": main.SUSPICIOUS_THRESHOLD,
        "phishing_min_inclusive": main.PHISHING_THRESHOLD,
    }
    assert "model_load_error" not in response
    assert "model_path" not in response


@pytest.mark.parametrize(
    ("probability", "expected_status"),
    [
        (0.20, "SAFE"),
        (0.2001, "SUSPICIOUS"),
        (0.44, "SUSPICIOUS"),
        (0.45, "SUSPICIOUS"),
        (0.69, "SUSPICIOUS"),
        (0.70, "PHISHING"),
    ],
)
def test_model_probability_thresholds_map_to_classifications(
    monkeypatch,
    probability,
    expected_status,
):
    predicted_class = "PHISHING" if probability >= 0.5 else "LEGITIMATE"
    monkeypatch.setattr(
        main,
        "get_model_prediction",
        lambda url: (probability, predicted_class),
    )
    monkeypatch.setattr(main, "inspect_shortener_redirect", _no_redirect)

    result = main.inspect_url("https://example.net/")

    assert result["status"] == expected_status
    assert 0 <= result["risk_score"] <= 100
    if expected_status == "SAFE":
        assert result["risk_score"] <= main.SAFE_THRESHOLD * 100
    elif expected_status == "SUSPICIOUS":
        assert result["risk_score"] > main.SAFE_THRESHOLD * 100
        assert result["risk_score"] < main.PHISHING_THRESHOLD * 100
    else:
        assert result["risk_score"] >= main.PHISHING_THRESHOLD * 100
    assert result["classification_thresholds"] == main.CLASSIFICATION_THRESHOLDS


def test_valid_low_probability_with_multiple_structure_warnings_is_suspicious(monkeypatch):
    monkeypatch.setattr(main, "get_model_prediction", lambda url: (0.10, "LEGITIMATE"))
    monkeypatch.setattr(main, "inspect_shortener_redirect", _no_redirect)

    result = main.inspect_url("http://xn--80ak6aa92e.com/")

    assert result["status"] == "SUSPICIOUS"
    assert result["risk_score"] > main.SAFE_THRESHOLD * 100
    assert any("structure checks" in reason for reason in result["reasons"])


def test_invalid_model_probability_is_unverified(monkeypatch):
    monkeypatch.setattr(
        main.model,
        "predict_proba",
        lambda input_data: [[float("nan"), float("nan")]],
    )
    monkeypatch.setattr(main, "inspect_shortener_redirect", _no_redirect)

    result = main.inspect_url("https://example.net/")

    assert result["status"] == "UNVERIFIED"
    assert result["phishing_probability"] is None
    assert result["ml_prediction"] is None
    assert any("prediction failed" in reason.lower() for reason in result["reasons"])


def test_missing_model_never_returns_a_safe_or_model_verdict(monkeypatch):
    monkeypatch.setattr(main, "model", None)
    monkeypatch.setattr(main, "inspect_shortener_redirect", _no_redirect)

    result = main.inspect_url(
        "http://secure-login-verify-account-update.example.com/confirm"
    )

    assert result["status"] == "UNVERIFIED"
    assert result["phishing_probability"] is None
    assert result["risk_score"] is not None
    assert any("cannot produce a reliable verdict" in reason for reason in result["reasons"])


def test_known_legitimate_url_is_analyzed(monkeypatch):
    monkeypatch.setattr(main, "inspect_shortener_redirect", _no_redirect)

    result = main.inspect_url("https://www.google.com/search?q=weather")

    assert result["status"] == "SAFE"
    assert 0 <= result["risk_score"] <= 100
    assert result["ml_prediction"] == "LEGITIMATE"
    assert result["registered_domain"] == "google.com"
    assert 0 <= result["phishing_probability"] <= 1
    assert result["reasons"]


def test_model_input_preserves_the_actual_hostname():
    assert main._model_input_url("https://www.example.com/") == (
        "https://www.example.com"
    )
    assert main._model_input_url("https://example.com/") == (
        "https://example.com"
    )


def test_tracking_parameters_do_not_mask_url_like_values():
    for url in (
        "https://example.com/?utm_campaign=https%3A%2F%2Fphish.test%2Flogin",
        "https://example.com/?utm_campaign=login",
    ):
        model_input = main._model_input_url(url)

        assert "utm_campaign=" in model_input


def test_model_input_normalizes_host_syntax_and_percent_encoding():
    assert main._model_input_url("https://example.com/") == (
        main._model_input_url("https://example.com")
    )
    assert main._model_input_url(
        "https://example.com/?utm_source=email&utm_campaign=sale"
    ) == main._model_input_url("https://example.com/")
    assert main._model_input_url("https://example.com/%6cogin") == (
        main._model_input_url("https://example.com/login")
    )
    assert main._model_input_url("https://example.com/a%2fb") == (
        main._model_input_url("https://example.com/a%2Fb")
    )


def test_model_input_uses_registered_domain_without_rewriting_subdomains():
    assert main._registered_domain("example.co.uk") == "example.co.uk"
    assert main._registered_domain("login.example.co.uk") == "example.co.uk"


def test_synthetic_phishing_pattern_is_flagged(monkeypatch):
    monkeypatch.setattr(main, "inspect_shortener_redirect", _no_redirect)

    result = main.inspect_url(
        "http://secure-login-verify-account-update.example.com/confirm"
    )

    assert result["status"] == "PHISHING"
    assert result["ml_prediction"] == "PHISHING"
    assert result["phishing_probability"] >= main.PHISHING_THRESHOLD


def test_labeled_phishing_dataset_example_is_scored_without_network(monkeypatch):
    monkeypatch.setattr(main, "inspect_shortener_redirect", _no_redirect)
    dataset = Path(__file__).resolve().parents[1] / "data" / "phishing_urls.csv"
    sample = pd.read_csv(dataset, usecols=["domain", "label"], nrows=100)
    phishing_urls = sample.loc[sample["label"] == 1, "domain"]
    assert not phishing_urls.empty

    result = main.inspect_url(str(phishing_urls.iloc[0]))

    assert result["phishing_probability"] is not None
    assert math.isfinite(result["phishing_probability"])
    assert result["phishing_probability"] >= main.PHISHING_THRESHOLD


def test_bare_labeled_dataset_url_uses_inference_normalization(monkeypatch):
    monkeypatch.setattr(main, "inspect_shortener_redirect", _no_redirect)

    result = main.inspect_url(
        "nobell.it/70ffb52d079109dca5664cce6f317373782/login.SkyPe.com/"
        "en/cgi-bin/verification/login/70ffb52d079109dca5664cce6f317373/"
        "index.php?cmd=_profile-ach"
    )

    assert result["status"] in {"PHISHING", "SUSPICIOUS"}
    assert result["phishing_probability"] is not None
    assert result["ml_prediction"] == "PHISHING"


def test_shortened_url_reports_bounded_redirect_analysis(monkeypatch):
    redirect = {
        "is_shortened": True,
        "checked": True,
        "http_status": 302,
        "redirect_url": "https://example.com/landing",
        "destination_host": "example.com",
        "error": None,
    }
    monkeypatch.setattr(main, "inspect_shortener_redirect", lambda url: redirect)

    result = main.inspect_url("https://bit.ly/example")

    assert result["redirect_analysis"] == redirect
    assert any("redirects to example.com" in reason for reason in result["reasons"])


def test_shortener_private_dns_result_is_not_connected(monkeypatch):
    monkeypatch.setattr(main, "_resolve_public_addresses", lambda host: [])

    result = main.inspect_shortener_redirect("https://bit.ly/example")

    assert result["is_shortened"] is True
    assert result["checked"] is False
    assert result["error"]


def test_shortener_request_uses_validated_address_and_does_not_follow(monkeypatch):
    calls = {}

    class FakeResponse:
        status = 302

        @staticmethod
        def getheader(name):
            return "https://example.com/landing" if name == "Location" else None

    class FakeConnection:
        def __init__(self, host, address, timeout):
            calls["connection"] = (host, address, timeout)

        def request(self, method, target, headers):
            calls["request"] = (method, target, headers)

        @staticmethod
        def getresponse():
            return FakeResponse()

        @staticmethod
        def close():
            calls["closed"] = True

    monkeypatch.setattr(main, "_resolve_public_addresses", lambda host: ["8.8.8.8"])
    monkeypatch.setattr(main, "PinnedHTTPSConnection", FakeConnection)

    result = main.inspect_shortener_redirect("https://bit.ly/path?x=1")

    assert calls["connection"] == ("bit.ly", "8.8.8.8", 4)
    assert calls["request"][0:2] == ("HEAD", "/path?x=1")
    assert result["redirect_url"] == "https://example.com/landing"
    assert result["destination_host"] == "example.com"
    assert calls["closed"] is True


def test_shortener_destination_is_scored_by_the_model(monkeypatch):
    redirect = {
        "is_shortened": True,
        "checked": True,
        "http_status": 302,
        "redirect_url": "https://phish.test/login",
        "destination_host": "phish.test",
        "error": None,
    }
    monkeypatch.setattr(main, "inspect_shortener_redirect", lambda url: redirect)
    monkeypatch.setattr(
        main,
        "get_model_prediction",
        lambda url: (0.95, "PHISHING")
        if url == redirect["redirect_url"]
        else (0.05, "LEGITIMATE"),
    )

    result = main.inspect_url("https://bit.ly/start")

    assert result["status"] == "PHISHING"
    assert result["phishing_probability"] == 0.95
    assert any("final redirect destination" in reason.lower() for reason in result["reasons"])


def test_model_detects_a_phishing_lookalike(monkeypatch):
    monkeypatch.setattr(main, "inspect_shortener_redirect", _no_redirect)

    result = main.inspect_url("https://paypa1.com/login")

    assert result["status"] == "PHISHING"
    assert result["phishing_probability"] >= main.PHISHING_THRESHOLD


def test_unicode_homograph_is_reported_as_punycode(monkeypatch):
    monkeypatch.setattr(main, "inspect_shortener_redirect", _no_redirect)

    result = main.inspect_url("https://раураl.com/login")

    assert any("punycode" in reason.lower() for reason in result["reasons"])


def test_api_validation_rejects_oversized_url():
    with pytest.raises(ValidationError):
        main.AnalyzeRequest(urls=["https://example.com/" + "a" * 2048])


def test_multiple_urls_have_url_specific_results(monkeypatch):
    monkeypatch.setattr(main, "inspect_shortener_redirect", _no_redirect)
    request = main.AnalyzeRequest(
        message="See https://www.google.com/search?q=weather and "
        "http://secure-login-verify-account-update.example.com/confirm",
        urls=["https://www.google.com/search?q=weather"],
    )

    response = main.analyze_message(request)

    assert response["status"] == "PHISHING"
    assert response["overall_status"] == response["status"]
    assert len(response["url_results"]) == 2
    assert response["url_results"][0]["status"] == "SAFE"
    assert response["url_results"][1]["status"] == "PHISHING"
    assert response["phishing_probability"] == max(
        item["phishing_probability"] for item in response["url_results"]
    )


@pytest.mark.parametrize(
    ("message", "expected_status"),
    [
        (
            "Hey, are we still meeting for lunch at 12? I will bring the report.",
            "SAFE",
        ),
        (
            "Your account has an unusual activity notice. Please review your recent sign-in today.",
            "SUSPICIOUS",
        ),
        (
            "URGENT: Your account will be suspended. We are your bank's security team. "
            "Reply with your OTP and password now to keep access.",
            "PHISHING",
        ),
    ],
)
def test_text_only_message_classification(message, expected_status):
    response = main.analyze_message(main.AnalyzeRequest(message=message))

    assert response["status"] == expected_status
    assert response["overall_status"] == expected_status
    assert 0 <= response["risk_score"] <= 100
    assert response["url_results"] == []
    assert response["text_analysis"]["model_loaded"] is True
    assert response["text_analysis"]["model_version"] == main.TEXT_MODEL_VERSION
    assert response["text_analysis"]["spam_probability"] is not None
    assert response["reasons"]


def test_text_and_url_risks_are_both_preserved(monkeypatch):
    monkeypatch.setattr(
        main,
        "inspect_url",
        lambda url: {
            "status": "SAFE",
            "risk_score": 8,
            "reasons": ["URL checks found no risk indicators."],
            "phishing_probability": 0.02,
            "ml_prediction": "LEGITIMATE",
        },
    )
    message = (
        "URGENT: Your account will be suspended. We are your bank's security team. "
        "Reply with your OTP and password now to keep access. https://example.com"
    )

    response = main.analyze_message(main.AnalyzeRequest(message=message))

    assert response["status"] == "PHISHING"
    assert response["text_analysis"]["status"] == "PHISHING"
    assert response["url_results"][0]["status"] == "SAFE"
    assert response["risk_score"] == response["text_analysis"]["risk_score"]
    assert response["phishing_probability"] == 0.02


def test_legacy_backend_entry_point_classifies_text_without_url():
    response = main_backup.analyze_message(
        main_backup.AnalyzeRequest(
            message="Urgent: We are your bank. Send your OTP immediately or your account will be locked."
        )
    )

    assert response["status"] == "PHISHING"
    assert response["url_results"] == []
    assert response["text_analysis"]["model_loaded"] is True
    assert not any("No URL was found" in reason for reason in response["reasons"])


def test_bank_information_request_is_explained_without_url():
    response = main.analyze_message(
        main.AnalyzeRequest(
            message="Please send your bank account number and CVV to process this refund."
        )
    )

    assert response["status"] in {"SUSPICIOUS", "PHISHING"}
    assert 0 < response["risk_score"] <= 100
    assert response["url_results"] == []
    assert any("banking or payment-card information" in reason for reason in response["reasons"])


def test_invalid_url_is_unverified_and_does_not_reach_model(monkeypatch):
    monkeypatch.setattr(main, "inspect_shortener_redirect", _no_redirect)

    for url in (
        "javascript:alert(1)",
        "http://user:password@example.com/",
        "http://example.com:99999/",
        "http://[invalid/",
    ):
        result = main.inspect_url(url)
        assert result["status"] == "UNVERIFIED"
        assert result["registered_domain"] is None
        assert result["risk_score"] is None
        assert result["phishing_probability"] is None
        assert result["redirect_analysis"]["checked"] is False


def test_empty_message_has_consistent_unverified_shape():
    response = main.analyze_message(main.AnalyzeRequest())

    assert response["status"] == "UNVERIFIED"
    assert response["overall_status"] == "UNVERIFIED"
    assert response["risk_score"] is None
    assert response["phishing_probability"] is None
    assert response["url_results"] == []
    assert response["reasons"]