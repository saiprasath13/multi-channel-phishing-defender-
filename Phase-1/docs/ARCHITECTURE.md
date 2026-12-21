# Architecture

## Backend

`backend/app/main.py` exposes `GET /health`, `GET /`, and
`POST /analyze-message`. The message endpoint extracts and deduplicates URLs,
scores each URL with the serialized model at
`backend/models/phishing_experiment.joblib`, and combines the URL-specific
results into an overall verdict. A missing model produces an explicitly
degraded health status and unverified/rule-only analysis rather than silently
claiming a model verdict.

The default probability thresholds are 0.20 for SAFE, 0.45 for elevated
SUSPICIOUS, and 0.70 for PHISHING. The band above 0.20 and below 0.70 is
SUSPICIOUS, while structural checks can also raise the verdict. These values
are environment-configurable and returned as `classification_thresholds` by
health and analysis endpoints. The extension displays the backend's status
directly, so it does not apply an independent threshold set.

Training/inference URL normalization is implemented by the model's
`prepare_url` function in `backend/experiment_model.py`. The API handles
malformed URL inputs before prediction. Optional redirect inspection is limited
to known shortener hosts, performs one HTTPS `HEAD`, rejects non-public DNS
answers, pins the connection to the validated IP, restricts requests to port
443, and does not follow redirects or fetch destination content.

## Chrome extension

`extension/manifest.json` registers separate content scripts for WhatsApp,
Telegram, and Gmail. Each sends URL analysis requests to the Manifest V3
service worker (`background.js`), which requests the local FastAPI service and
deduplicates equivalent requests while they are in flight.

The WhatsApp script maintains independent chat-preview and message badges,
shares cached URL verdicts across messages/re-rendered elements, and uses a
debounced mutation observer without a periodic full-page scan. Its bounded URL
cache reuses verdicts across re-rendered message elements and briefly caches
backend failures as `UNVERIFIED` to prevent request/flicker loops. Telegram and
Gmail scan message/email anchors, reuse bounded URL results, and warn before
opening known high-risk links. Gmail Google redirect wrappers are unwrapped
only for analysis; the extension does not navigate to their destinations
automatically.

SAFE links open normally. PHISHING and SUSPICIOUS links require an explicit
confirmation, while links with a pending, missing, or failed scan are treated
as UNVERIFIED and also require explicit confirmation rather than silently
opening as if safe.

## Security and limitations

The backend is intended to bind to loopback for local demonstration. The model
is URL-based and is not a content, attachment, or reputation service.
`SAFE`/`LOW RISK` is a model estimate, never a safety guarantee. Live integration
behavior depends on third-party web application DOMs and needs manual
verification in Chrome.