
"use strict";

const API_URL = "http://127.0.0.1:8000/analyze-message";
const REQUEST_TIMEOUT = 15000;

// Short-lived cache for identical requests and deduplication of requests
// that are already running (for example, chat preview + open message).
const RESULT_CACHE_TTL = 30000;
const RESULT_CACHE_LIMIT = 500;
const resultCache = new Map();
const inFlightRequests = new Map();

function makeRequestKey(message, urls) {
  const extractedUrls = String(message || "")
    .match(/https?:\/\/[^\s<>"']+|www\.[^\s<>"']+/gi) || [];
  const urlCandidates = urls.length ? urls : extractedUrls;
  const requestUrls = [...new Set(
    urlCandidates.map(normalizeRequestKey).filter(Boolean)
  )].sort();

  return JSON.stringify({
    urls: requestUrls.length ? requestUrls : [],
    message: requestUrls.length ? "" : message.trim()
  });
}

function normalizeRequestUrl(value) {
  try {
    let normalized = String(value).trim();
    let previous;

    do {
      previous = normalized;
      normalized = normalized
        .replace(/[.,!?;:…。，！？；：、]+$/u, "")
        .replace(/[\uFE0E\uFE0F\u200D]+$/u, "")
        .replace(
          /(?:[#*0-9]\uFE0F?\u20E3|\p{Regional_Indicator}{2}|\p{Extended_Pictographic}(?:\uFE0E|\uFE0F)?\p{Emoji_Modifier}?(?:\u200D\p{Extended_Pictographic}(?:\uFE0E|\uFE0F)?\p{Emoji_Modifier}?)*)$/u,
          ""
        );

      for (const [opening, closing] of [
        ["(", ")"],
        ["[", "]"],
        ["{", "}"]
      ]) {
        const openingCount = normalized.split(opening).length - 1;
        const closingCount = normalized.split(closing).length - 1;
        if (normalized.endsWith(closing) && closingCount > openingCount) {
          normalized = normalized.slice(0, -closing.length);
        }
      }
    } while (normalized !== previous);

    const url = new URL(normalized);
    url.protocol = url.protocol.toLowerCase();
    url.hostname = url.hostname.toLowerCase();

    const hasExplicitRootSlash = /^https?:\/\/[^/?#]+\/(?:[?#]|$)/i
      .test(normalized);
    if (url.pathname === "/" && !hasExplicitRootSlash) {
      return `${url.origin}${url.search}${url.hash}`;
    }

    return url.href;
  } catch {
    return String(value || "").trim();
  }
}

function normalizeRequestKey(value) {
  try {
    return new URL(normalizeRequestUrl(value)).href;
  } catch {
    return String(value || "").trim();
  }
}

function getCachedResult(key) {
  const entry = resultCache.get(key);
  if (!entry) return null;

  if (Date.now() - entry.savedAt > RESULT_CACHE_TTL) {
    resultCache.delete(key);
    return null;
  }

  return entry.value;
}

function shouldCacheResult(result) {
  return Boolean(
    result &&
    result.model_loaded === true &&
    ["SAFE", "SUSPICIOUS", "PHISHING", "UNVERIFIED"].includes(
      String(result.status || "").toUpperCase()
    )
  );
}

console.log("[MCPD] Background service worker loaded.");
console.info("[MCPD][Background] API configuration:", {
  endpoint: API_URL,
  method: "POST",
  hostPermissions: chrome.runtime.getManifest().host_permissions
});

// ------------------------------------------
// 1. MESSAGE LISTENER
// ------------------------------------------

chrome.runtime.onMessage.addListener(
  (request, sender, sendResponse) => {

    console.info("[MCPD][WhatsApp][BACKGROUND_RECEIVED]", {
      requestId: request?.request_id || null,
      type: request?.type || null,
      senderUrl: sender?.url || null
    });

    if (request?.type !== "ANALYZE_MESSAGE") {
      return false;
    }

    console.info("[MCPD][Background] Analysis request details:", {
      requestId: request.request_id || null,
      type: request.type,
      senderUrl: sender?.url || null,
      messageLength: typeof request.message === "string"
        ? request.message.length
        : null,
      urls: Array.isArray(request.urls) ? request.urls : []
    });

    analyzeMessage(request)
      .then(result => {
        console.info("[MCPD][WhatsApp][ML_RESULT_RECEIVED]", {
          requestId: request.request_id || null,
          status: result?.status,
          modelLoaded: result?.model_loaded,
          urlResults: Array.isArray(result?.url_results)
            ? result.url_results.map(item => ({
                url: item?.url,
                status: item?.status,
                riskScore: item?.risk_score
              }))
            : []
        });
        sendResponse(result);
      })
      .catch(error => {
        console.error(
          "[MCPD][Background] Runtime request failed:",
          request.request_id || null,
          error.message
        );

        const failure = {
          status: "UNVERIFIED",
          risk_score: null,
          reasons: [
            error.message.includes("exceeded")
              ? "The local analysis server did not respond before the timeout."
              : "The local analysis server could not be reached or returned an error.",
            "No verdict was generated; do not treat this URL as safe."
          ],
          model_loaded: false
        };
        console.warn("[MCPD][Background] Sending failure response:", {
          requestId: request.request_id || null,
          status: failure.status,
          modelLoaded: failure.model_loaded,
          reason: failure.reasons
        });
        sendResponse(failure);
      });

    console.info("[MCPD][Background] Listener kept open for async response:", {
      requestId: request.request_id || null,
      returnsTrue: true
    });
    return true;
  }
);

// ------------------------------------------
// 2. BACKEND API REQUEST
// ------------------------------------------

async function analyzeMessage(request) {
  const message =
    typeof request.message === "string"
      ? request.message
      : "";

  const urls = Array.isArray(request.urls)
    ? [...new Set(request.urls
        .filter(url => typeof url === "string" && url.trim())
        .map(normalizeRequestUrl)
        .filter(Boolean))]
    : [];

  console.info("[MCPD][Background] Request normalized:", {
    requestId: request.request_id || null,
    messageLength: message.length,
    urls
  });

  if (!message.trim() && urls.length === 0) {
    return {
      status: "UNVERIFIED",
      risk_score: null,
      reasons: ["No message content or URL available to scan."],
      model_loaded: false
    };
  }

  const requestKey = makeRequestKey(message, urls);
  const cached = getCachedResult(requestKey);

  if (cached) {
    console.info("[MCPD][Background] Cache hit:", {
      requestId: request.request_id || null,
      status: cached.status,
      modelLoaded: cached.model_loaded
    });
    return cached;
  }

  const existingRequest = inFlightRequests.get(requestKey);

  if (existingRequest) {
    console.info("[MCPD][Background] In-flight request reused:", {
      requestId: request.request_id || null
    });
    return existingRequest;
  }

  const analysisPromise = performBackendRequest(
    urls.length ? "" : message,
    urls,
    request.request_id || null
  )
    .then(result => {
      if (shouldCacheResult(result)) {
        resultCache.delete(requestKey);
        resultCache.set(requestKey, {
          savedAt: Date.now(),
          value: result
        });

        while (resultCache.size > RESULT_CACHE_LIMIT) {
          resultCache.delete(resultCache.keys().next().value);
        }
        console.info("[MCPD][Background] Result cached:", {
          requestId: request.request_id || null,
          status: result.status,
          modelLoaded: result.model_loaded
        });
      } else {
        console.warn("[MCPD][Background] Result not cached:", {
          requestId: request.request_id || null,
          status: result?.status,
          modelLoaded: result?.model_loaded
        });
      }

      return result;
    })
    .finally(() => {
      inFlightRequests.delete(requestKey);
    });

  inFlightRequests.set(requestKey, analysisPromise);

  return analysisPromise;
}

async function performBackendRequest(message, urls, requestId) {
  const requestBody = {
    message,
    urls
  };
  console.info("[MCPD][Background][BACKEND_REQUEST_SENT]", {
    requestId,
    endpoint: API_URL,
    method: "POST",
    messageLength: message.length,
    urls,
    bodyShape: {
      message: typeof requestBody.message,
      urls: Array.isArray(requestBody.urls) ? "array" : typeof requestBody.urls
    },
    contentType: "application/json"
  });

  const controller = new AbortController();

  const timeoutId = setTimeout(
    () => controller.abort(),
    REQUEST_TIMEOUT
  );

  try {
    const response = await fetch(API_URL, {
      method: "POST",

      headers: {
        "Content-Type": "application/json"
      },

      body: JSON.stringify(requestBody),

      signal: controller.signal
    });

    console.info("[MCPD][WhatsApp][BACKEND_RESPONSE_RECEIVED]", {
      requestId,
      status: response.status,
      statusText: response.statusText,
      ok: response.ok,
      contentType: response.headers.get("content-type")
    });

    if (!response.ok) {
      throw new Error(
        `Backend returned HTTP ${response.status}`
      );
    }

    let data;
    try {
      data = await response.json();
    } catch (error) {
      console.error("[MCPD][Background] Backend JSON parsing failed:", {
        requestId,
        message: error.message
      });
      throw new Error("Backend returned invalid JSON.");
    }

    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("Backend returned an invalid response.");
    }
    console.info("[MCPD][Background] Backend JSON parsed:", {
      stage: "payload-parsed",
      requestId,
      topLevelStatus: data.status,
      overallStatus: data.overall_status,
      modelLoaded: data.model_loaded,
      riskScore: data.risk_score,
      phishingProbability: data.phishing_probability,
      urlResults: Array.isArray(data.url_results)
        ? data.url_results.map(item => ({
            url: item?.url,
            status: item?.status,
            riskScore: item?.risk_score,
            phishingProbability: item?.phishing_probability
          }))
        : null
    });
    const result = normalizeResponse(data);

    console.info("[MCPD][WhatsApp][ML_RESULT_RECEIVED]", {
      requestId,
      apiStatus: data.status,
      overallStatus: data.overall_status,
      status: result.status,
      classification: result.status,
      requestedUrls: urls
    });

    return result;

  } catch (error) {

    if (error.name === "AbortError") {
      console.error("[MCPD][Background] Backend fetch timed out:", {
        requestId,
        endpoint: API_URL,
        timeoutMs: REQUEST_TIMEOUT
      });
      throw new Error(
        `Backend analysis exceeded ${REQUEST_TIMEOUT / 1000} seconds.`
      );
    }

    console.error("[MCPD][Background] Backend fetch failed:", {
      requestId,
      endpoint: API_URL,
      errorName: error.name,
      message: error.message
    });
    throw error;

  } finally {
    clearTimeout(timeoutId);
  }
}

// ------------------------------------------
// 3. RESPONSE NORMALIZATION
// ------------------------------------------

function normalizeResponse(data) {

  const allowedStatuses = [
    "SAFE",
    "SUSPICIOUS",
    "PHISHING",
    "UNVERIFIED",
    "UNKNOWN"
  ];

  const rawStatus = String(
    data?.status || "UNVERIFIED"
  ).toUpperCase();

  const status = allowedStatuses.includes(rawStatus)
    ? rawStatus === "UNKNOWN"
      ? "UNVERIFIED"
      : rawStatus
    : "UNVERIFIED";

  const response = {
    ...data,

    status: status,

    risk_score:
      data?.risk_score !== null &&
      data?.risk_score !== undefined &&
      Number.isFinite(Number(data.risk_score))
        ? Number(data.risk_score)
        : null,

    reasons: Array.isArray(data?.reasons)
      ? data.reasons
      : [
          "No detailed explanation returned by the backend."
        ]
  };

  console.info("[MCPD][Background] Response normalization:", {
    backendStatus: data?.status,
    backendOverallStatus: data?.overall_status,
    finalClassification: response.status,
    modelLoaded: response.model_loaded,
    riskScore: response.risk_score,
    urlResults: Array.isArray(data?.url_results)
      ? data.url_results.map(result => ({
          url: normalizeRequestUrl(result?.url),
          status: result?.status,
          riskScore: result?.risk_score,
          reasons: result?.reasons
        }))
      : []
  });

  return response;
}
