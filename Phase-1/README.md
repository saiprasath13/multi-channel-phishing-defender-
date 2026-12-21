# Multi-Channel Phishing Detection

URL risk analysis for messages and links shared through WhatsApp Web, Telegram
Web, and Gmail Web. The Python API uses the bundled character TF-IDF and
structural-feature model. Results are estimates, not proof that a URL is safe.

## Start the backend (Windows PowerShell)

From the project root:

```powershell
cd backend
py -3.10 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r ml_requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

If `backend\.venv` already exists, skip the `venv` command. The model is loaded
from `backend\models\phishing_experiment.joblib`. Check readiness at
`http://127.0.0.1:8000/health`; `model_loaded` should be `true`.

The development server binds only to loopback. Do not expose it to a public
network: redirect inspection performs a bounded HEAD request for a small
allowlist of known HTTPS shortener hosts, never follows the redirect, and
rejects hosts that do not resolve exclusively to public IP addresses.

The default classification thresholds are `SAFE_THRESHOLD=0.20`,
`SUSPICIOUS_THRESHOLD=0.45`, and `PHISHING_THRESHOLD=0.70`. Probabilities at
or below the safe threshold are SAFE unless URL-structure checks raise caution;
probabilities above it and below the phishing threshold are SUSPICIOUS, with
the suspicious threshold marking elevated suspicion. Probabilities at or above
the phishing threshold are PHISHING. The backend returns active thresholds in
`/health` and analysis responses, and the extension uses the backend verdict
rather than maintaining separate threshold values. Override them in
PowerShell before starting the server when needed:

```powershell
$env:SAFE_THRESHOLD = "0.20"
$env:SUSPICIOUS_THRESHOLD = "0.40"
$env:PHISHING_THRESHOLD = "0.75"
```

All thresholds must be between 0 and 1 and satisfy
`SAFE_THRESHOLD < SUSPICIOUS_THRESHOLD < PHISHING_THRESHOLD`.

URL preprocessing preserves the supplied hostname and path, removes only a
root trailing slash, normalizes unreserved percent-encoding, and omits common
tracking parameters unless their values contain URL or phishing indicators.
Each URL result includes the Public Suffix List-derived `registered_domain`.
The trained model and its scaler are unchanged. In particular, `www` and apex
hostnames are not merged or averaged: the bundled model can score those forms
differently, and this is reported as a known limitation rather than masking a
high-risk prediction.

## API demonstration

In another PowerShell window, run:

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8000/health
Invoke-RestMethod -Uri http://127.0.0.1:8000/analyze-message `
  -Method Post -ContentType 'application/json' `
  -Body '{"message":"Review https://www.google.com/ and http://secure-login-verify-account-update.example.com/confirm"}' |
  ConvertTo-Json -Depth 8
```

The second URL is a synthetic `example.com` model demonstration input; do not
try to open it. Responses include an overall status and risk score, reasons,
URL-specific predictions/probabilities, registered domains, and
redirect-analysis details when available. URLs are analyzed, not opened.

Run backend tests from `backend`:

```powershell
.\.venv\Scripts\python.exe -m pip install pytest
.\.venv\Scripts\python.exe -m pytest -q
```

## Load the Chrome extension

1. Start the backend and confirm `/health` reports `model_loaded: true`.
2. Open `chrome://extensions` in Chrome and enable **Developer mode**.
3. Select **Load unpacked** and choose the project `extension` folder.
4. Open the extension popup and confirm it reports **Backend Connected**.
5. Open WhatsApp Web, Telegram Web, or Gmail Web. Reload a page if it was
   already open when the extension was loaded.
6. Use messages containing the safe example URL `https://www.google.com/` and
   the synthetic `example.com` phishing-pattern URL above. Do not click either
   unknown or suspicious links during the demonstration.
7. To demonstrate click warnings safely, use a local browser test page only
   after a suspicious verdict is visible; never follow a real malicious link.
8. For a shortened-link demonstration, use a shortener URL only if you accept
   that the backend will make one bounded HEAD request to the allowlisted
   shortener. The destination is displayed but is never fetched by this
   application.

The integrations rely on third-party web application DOM structures and should
be manually checked after platform UI changes. Gmail and live WhatsApp/Telegram
browser behavior must not be presented as externally validated solely from
backend tests.

The automated tests exercise backend inference and redirect-safety behavior.
They do not log in to or automate WhatsApp Web, Telegram Web, or Gmail. Those
integrations require manual verification in Chrome with the corresponding
accounts and currently loaded platform pages.

## Model evaluation

The checked-in `backend\models\experiment_metrics.json` describes a
host-grouped holdout evaluation of the experimental model; it is not a new
measurement from the changes in this repository. Do not interpret the score as
a guarantee of protection or as a measurement of current real-world accuracy.