import numpy as np
import pandas as pd
import pytest

from app import main
from app.main import prepare_url as inference_prepare_url
from experiment_model import URLFeatureExtractor, prepare_url as training_prepare_url


@pytest.mark.parametrize(
    "url",
    [
        "example.com/path",
        "http://example.com/path",
        "https://example.com/path",
        "WWW.Example.com",
    ],
)
def test_training_and_inference_url_normalization_match(url):
    assert inference_prepare_url(url) == training_prepare_url(url)


def test_feature_extractor_matches_loaded_model_and_returns_finite_features():
    urls = pd.DataFrame({
        "url": [
            "http://www.example.com/",
            "http://secure-login.example.com/account",
        ]
    })

    features = URLFeatureExtractor().transform(urls)

    assert features.shape == (2, main.model.scaler.n_features_in_)
    assert np.isfinite(features).all()
    np.testing.assert_array_equal(
        features,
        main.model.feature_extractor.transform(urls),
    )
