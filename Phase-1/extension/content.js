(() => {
  "use strict";

  // Prevent duplicate initialization
  if (globalThis.__MCPD_WHATSAPP_V8__) {
    console.log("[MCPD] WhatsApp V8 already initialized.");
    return;
  }

  globalThis.__MCPD_WHATSAPP_V8__ = true;

  const ROW_SELECTOR =
    "#pane-side [data-testid='cell-frame-container']";

  const MESSAGE_SELECTOR =
    "#main [data-testid='msg-container']";

  const BADGE_CLASS = "mcpd-scan-badge";
  const MESSAGE_BADGE_CLASS = "mcpd-message-scan-badge";
  const LINK_BADGE_CLASS = "mcpd-link-scan-badge";

  const STATUS = {
    SCANNING: {
      label: "⏳ SCANNING",
      color: "#1d4ed8",
      background: "#eff6ff"
    },
    SAFE: {
      label: "✓ SAFE",
      color: "#166534",
      background: "#f0fdf4"
    },
    SUSPICIOUS: {
      label: "⚠ SUSPICIOUS",
      color: "#92400e",
      background: "#fffbeb"
    },
    PHISHING: {
      label: "⚠ PHISHING",
      color: "#b91c1c",
      background: "#fef2f2"
    },
    UNVERIFIED: {
      label: "🔹 UNVERIFIED",
      color: "#475569",
      background: "#f1f5f9"
    }
  };

  const rowStates = new WeakMap();
  const messageStates = new WeakMap();

  const pendingRows = new WeakSet();
  const pendingMessages = new WeakSet();
  const retryTimers = new WeakMap();

  const urlCache = new Map();
  const urlInFlight = new Map();

  // Keep the existing short-lived TTL; reuse is keyed by the exact URL identity.
  const URL_CACHE_TTL = 5 * 60 * 1000;
  const URL_CACHE_LIMIT = 500;
  const URL_FAILURE_CACHE_TTL = 10 * 1000;

  let observer = null;
  let scanTimer = null;

  console.log("[MCPD] WhatsApp V8 scanner loaded.");
  console.info("[MCPD][WhatsApp] Runtime and API path:", {
    runtimeAvailable: Boolean(globalThis.chrome?.runtime?.sendMessage),
    origin: location.origin,
    extensionId: chrome.runtime?.id || null
  });

  // ------------------------------------------
  // 1. URL EXTRACTION
  // ------------------------------------------

  function extractUrls(text) {
    if (!text) return [];

    const urlPattern = /https?:\/\/[^\s<>"']+|www\.[^\s<>"']+/gi;
    const rawUrls = [];
    const textWithoutMarkdownLinks = String(text).replace(
      /\[([^\]]*)\]\((https?:\/\/[^\s)]+|www\.[^\s)]+)\)/gi,
      (match, label, target) => {
        rawUrls.push(...(label.match(urlPattern) || []), target);
        return " ";
      }
    );

    rawUrls.push(...(textWithoutMarkdownLinks.match(urlPattern) || []));

    const urls = [...new Set(rawUrls
      .map(url => {
        let value = url;
        let previousValue;

        do {
          previousValue = value;
          value = value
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
            const openingCount = value.split(opening).length - 1;
            const closingCount = value.split(closing).length - 1;

            if (value.endsWith(closing) && closingCount > openingCount) {
              value = value.slice(0, -closing.length);
            }
          }
        } while (value !== previousValue);

        if (value.toLowerCase().startsWith("www.")) {
          value = `https://${value}`;
        }

        return value ? normalizeScanUrl(value) : "";
      })
      .filter(Boolean))];

    console.log("[MCPD] Extracted URLs before normalization:", rawUrls);
    console.log("[MCPD] Extracted URLs after normalization:", urls);

    return urls;
  }

  function getScanUrls(container, text, context) {
    const textUrls = extractUrls(text);
    const anchorUrls = [...(container?.querySelectorAll("a[href]") || [])]
      .map(anchor => {
        const href = anchor.getAttribute("href");
        return /^https?:\/\//i.test(href || "") ? href : anchor.href;
      })
      .filter(url => /^https?:\/\//i.test(url))
      .map(normalizeScanUrl);
    const urlsByKey = new Map();
    [...textUrls, ...anchorUrls].forEach(url => {
      const key = normalizeUrlKey(url);
      if (key && !urlsByKey.has(key)) {
        urlsByKey.set(key, url);
      }
    });
    const urls = [...urlsByKey.values()];

    console.info("[MCPD][WhatsApp][URL_EXTRACTED]", {
      context,
      textUrls,
      anchorUrls,
      urls
    });

    return urls;
  }

  // ------------------------------------------
  // 2. CHAT PREVIEW EXTRACTION
  // ------------------------------------------

  function getChatTitle(row) {
    const element = row.querySelector(
      "[data-testid='cell-frame-title']"
    );

    return (element?.innerText || "").trim();
  }

  function getPreviewText(row) {
    if (!row) return "";

    const title = getChatTitle(row);
    const clone = row.cloneNode(true);

    clone.querySelectorAll(
      "[data-mcpd='true'], " +
      ".mcpd-scan-badge, " +
      ".mcpd-message-scan-badge, " +
      ".mcpd-link-scan-badge"
    ).forEach(element => element.remove());

    const lines = (clone.innerText || clone.textContent || "")
      .split("\n")
      .map(value => value.trim())
      .filter(Boolean)
      .filter(value => value !== title)
      .filter(value => !/^\d{1,2}:\d{2}$/.test(value))
      .filter(value => !/^(Yesterday|Today)$/i.test(value))
      .filter(value => !value.includes("AI Checked"))
      .filter(value => !value.includes("MCPD"));

    return lines.join(" ").trim();
  }

  function getRowSignature(row, text) {
    const anchorTargets = [...row.querySelectorAll("a[href]")]
      .map(anchor => anchor.getAttribute("href") || anchor.href)
      .join("|");
    return `${getChatTitle(row)}::${text}::${anchorTargets}`;
  }

  // ------------------------------------------
  // 3. ATTACHMENT DETECTION
  // ------------------------------------------

  function hasPreviewAttachment(text) {
    return /\b(photo|image|video|document|audio|voice message|sticker|gif)\b/i
      .test(String(text || ""));
  }

  function hasMessageAttachment(element) {
    if (!element) return false;

    return Boolean(element.querySelector(
      "video, audio, " +
      "[data-testid*='image'], " +
      "[data-testid*='video'], " +
      "[data-testid*='audio'], " +
      "[data-testid*='document'], " +
      "[aria-label*='Photo'], " +
      "[aria-label*='Video'], " +
      "[aria-label*='Document']"
    ));
  }

  function attachmentReason() {
    return (
      "Media detected. Current URL-only model cannot analyse attachment contents."
    );
  }

  // ------------------------------------------
  // 4. COMPACT BADGE STYLING
  // ------------------------------------------

  function styleBadge(badge, status, isRowBadge = false) {
    const config = STATUS[String(status).toUpperCase()];

    if (!config) return;

    badge.textContent = config.label;

    const styles = {
      display: "inline-flex",
      alignItems: "center",
      justifyContent: "center",
      boxSizing: "border-box",
      width: "max-content",
      minWidth: "0",
      maxWidth: "125px",
      minHeight: "0",
      height: "auto",
      padding: "4px 7px",
      margin: "0",
      borderRadius: "5px",
      font: "600 10px/1.3 Arial,sans-serif",
      whiteSpace: "nowrap",
      flex: "0 0 auto",
      color: config.color,
      background: config.background,
      border: `1px solid ${config.color}`,
      visibility: "visible",
      opacity: "1",
      zIndex: "9999"
    };

    for (const [property, value] of Object.entries(styles)) {
      badge.style.setProperty(
        property.replace(/[A-Z]/g, m => "-" + m.toLowerCase()),
        value,
        "important"
      );
    }

    if (isRowBadge) {
      badge.style.setProperty("position", "absolute", "important");
      badge.style.setProperty("right", "6px", "important");
      badge.style.setProperty("bottom", "6px", "important");
      badge.style.setProperty("max-width", "125px", "important");
    } else {
      badge.style.setProperty("position", "relative", "important");
    }
  }

  function createBadge(
    parent,
    className,
    status,
    reasons = [],
    isRowBadge = false,
    riskScore = null
  ) {
    if (!parent || !parent.isConnected) return null;

    if (isRowBadge && getComputedStyle(parent).position === "static") {
      parent.style.setProperty("position", "relative");
    }

    let badge = parent.querySelector(
      `:scope > .${className}`
    );

    if (!badge) {
      badge = document.createElement("span");
      badge.className = className;
      badge.setAttribute("data-mcpd", "true");
      badge.setAttribute("role", "status");

      parent.appendChild(badge);
    }

    styleBadge(badge, status, isRowBadge);

    badge.title = [
      ...reasons,
      riskScore !== null && riskScore !== undefined
        ? `Risk score: ${riskScore}/100.`
        : "",
      "AI-assisted URL risk estimate. Not a safety guarantee."
    ].filter(Boolean).join(" ");

    console.info("[MCPD][WhatsApp][BADGE_RENDERED]", {
      className,
      status: String(status).toUpperCase(),
      riskScore,
      reasons,
      parentConnected: parent.isConnected
    });

    return badge;
  }

  function displayRowBadge(row, status, reasons = [], riskScore = null) {
    return createBadge(
      row,
      BADGE_CLASS,
      status,
      reasons,
      true,
      riskScore
    );
  }

  function displayMessageBadge(
    message,
    status,
    reasons = [],
    riskScore = null
  ) {
    return createBadge(
      message,
      MESSAGE_BADGE_CLASS,
      status,
      reasons,
      false,
      riskScore
    );
  }

  function displayLinkBadge(anchor, status, reasons = [], riskScore = null) {
    if (!anchor?.isConnected) return;

    let badge = anchor.nextElementSibling?.classList.contains(LINK_BADGE_CLASS)
      ? anchor.nextElementSibling
      : null;

    if (!badge) {
      badge = document.createElement("span");
      badge.className = LINK_BADGE_CLASS;
      badge.setAttribute("data-mcpd", "true");

      anchor.insertAdjacentElement("afterend", badge);
    }

    styleBadge(badge, status);
    badge.title = [
      ...reasons,
      riskScore !== null && riskScore !== undefined
        ? `Risk score: ${riskScore}/100.`
        : ""
    ].filter(Boolean).join(" ");

    console.info("[MCPD][WhatsApp][BADGE_RENDERED]", {
      href: anchor.href,
      status: String(status).toUpperCase(),
      riskScore,
      reasons
    });
  }

  // ------------------------------------------
  // 5. BACKGROUND SERVICE WORKER COMMUNICATION
  // ------------------------------------------

  async function analyzeText(text, urls) {
    return new Promise((resolve, reject) => {
      let settled = false;
      const requestId = `wa-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      const request = {
        type: "ANALYZE_MESSAGE",
        request_id: requestId,
        message: urls?.length ? "" : (text || ""),
        urls: urls || []
      };

      console.info("[MCPD][WhatsApp][SCAN_REQUEST_SENT]", {
        requestId,
        type: request.type,
        messageLength: request.message.length,
        urls: request.urls
      });

      const timeoutId = setTimeout(() => {
        if (settled) return;

        settled = true;

        console.error("[MCPD][WhatsApp] Runtime response timed out:", {
          requestId,
          timeoutMs: 16000
        });
        reject(
          new Error("Background analysis timed out after 16 seconds.")
        );
      }, 16000);

      try {
        chrome.runtime.sendMessage(
          request,
          response => {
            const runtimeError = chrome.runtime.lastError;
            console.info("[MCPD][WhatsApp][ML_RESULT_RECEIVED]", {
              requestId,
              hasResponse: Boolean(response),
              status: response?.status,
              modelLoaded: response?.model_loaded,
              runtimeError: runtimeError?.message || null,
              urlResults: Array.isArray(response?.url_results)
                ? response.url_results.map(result => ({
                    url: result?.url,
                    status: result?.status,
                    riskScore: result?.risk_score
                  }))
                : []
            });

            if (settled) return;

            settled = true;
            clearTimeout(timeoutId);

            if (runtimeError) {
              console.error("[MCPD][WhatsApp] Runtime lastError:", {
                requestId,
                message: runtimeError.message
              });
              reject(new Error(runtimeError.message));
              return;
            }

            if (!response) {
              console.error("[MCPD][WhatsApp] Runtime returned no response:", {
                requestId
              });
              reject(
                new Error("No response received from background service worker.")
              );
              return;
            }

            console.log("[MCPD] Actual backend response:", response);
            resolve(response);
          }
        );
      } catch (error) {
        console.error("[MCPD][WhatsApp] Runtime sendMessage threw:", {
          requestId,
          name: error.name,
          message: error.message
        });
        if (!settled) {
          settled = true;
          clearTimeout(timeoutId);
          reject(error);
        }
      }
    });
  }

  // ------------------------------------------
  // 6. RESPONSE NORMALIZATION
  // ------------------------------------------

  function getRedirectDetails(redirectAnalysis) {
    if (!redirectAnalysis || redirectAnalysis.is_shortened !== true) {
      return [];
    }

    const details = ["Shortened URL detected."];

    if (redirectAnalysis.checked === true) {
      let destinationHost = redirectAnalysis.destination_host || "";

      if (!destinationHost && redirectAnalysis.redirect_url) {
        try {
          destinationHost = new URL(redirectAnalysis.redirect_url).hostname;
        } catch {
          destinationHost = "";
        }
      }

      if (destinationHost) {
        details.push(`Redirect destination host: ${destinationHost}.`);
      }

      if (
        redirectAnalysis.http_status !== null &&
        redirectAnalysis.http_status !== undefined &&
        Number.isFinite(Number(redirectAnalysis.http_status))
      ) {
        details.push(`Redirect HTTP status: ${redirectAnalysis.http_status}.`);
      }

      if (redirectAnalysis.error) {
        details.push(`Redirect inspection note: ${redirectAnalysis.error}.`);
      }

      details.push(
        "Only the first redirect hop was inspected; destination content was not verified."
      );
    } else {
      details.push("Redirect destination could not be checked.");

      if (redirectAnalysis.error) {
        details.push(`Redirect inspection note: ${redirectAnalysis.error}.`);
      }
    }

    return details;
  }
  function normalizeResult(data, url, requestUrls = []) {
    const normalizedUrl = normalizeUrlKey(url);
    const results = Array.isArray(data?.url_results) ? data.url_results : [];
    const resultCandidates = results.map(item => ({
      url: item?.url,
      normalizedUrl: typeof item?.url === "string"
        ? normalizeUrlKey(item.url)
        : null,
      status: item?.status
    }));
    let result = results.find(item =>
      typeof item?.url === "string" &&
      normalizeUrlKey(item.url) === normalizedUrl
    );

    const singleUrlRequest = requestUrls.length === 1;
    const canUseTopLevelResult = !result && singleUrlRequest;
    console.info("[MCPD][WhatsApp][URL_RESULT_MATCHED]", {
      requestedUrl: url,
      normalizedRequestedUrl: normalizedUrl,
      requestUrls: requestUrls.map(normalizeUrlKey),
      backendUrlResults: resultCandidates,
      matchedUrl: result?.url || null,
      usingTopLevelFallback: canUseTopLevelResult,
      topLevelStatus: data?.status || null
    });
    const rawStatus = String(
      result?.status || (canUseTopLevelResult ? data?.status : "") || "UNVERIFIED"
    ).toUpperCase();

    const status = STATUS[rawStatus]
      ? rawStatus
      : "UNVERIFIED";

    const redirectAnalysis = result?.redirect_analysis || null;

    const baseReasons = Array.isArray(result?.reasons)
      ? result.reasons
      : canUseTopLevelResult && Array.isArray(data?.reasons)
        ? data.reasons
        : ["No URL-specific analysis was returned by the backend."];

    const reasons = [
      ...new Set([
        ...baseReasons,
        ...getRedirectDetails(redirectAnalysis)
      ])
    ];

    const riskScore =
      result?.risk_score ??
      (canUseTopLevelResult ? data?.risk_score : null);
    const normalizedResult = {
      url: normalizedUrl,
      status,
      risk_score:
        riskScore !== null &&
        riskScore !== undefined &&
        Number.isFinite(Number(riskScore))
        ? Number(riskScore)
        : null,
      reasons,
      redirect_analysis: redirectAnalysis
    };

    console.log("[MCPD] URL-specific result selected:", {
      normalizedUrl,
      selectedUrlResult: result || null,
      finalClassification: normalizedResult.status,
      riskScore: normalizedResult.risk_score,
      reasons: normalizedResult.reasons
    });

    return normalizedResult;
  }

  // ------------------------------------------
  // 7. URL RESULT CACHE
  // ------------------------------------------

  function normalizeUrlKey(url) {
    try {
      const parsed = new URL(String(url).trim());
      parsed.protocol = parsed.protocol.toLowerCase();
      parsed.hostname = parsed.hostname.toLowerCase();
      return parsed.href;
    } catch {
      return String(url || "").trim();
    }
  }

  function normalizeScanUrl(value) {
    try {
      const rawUrl = String(value).trim();
      const parsed = new URL(rawUrl);
      parsed.protocol = parsed.protocol.toLowerCase();
      parsed.hostname = parsed.hostname.toLowerCase();

      const hasExplicitRootSlash = /^https?:\/\/[^/?#]+\/(?:[?#]|$)/i
        .test(rawUrl);
      if (parsed.pathname === "/" && !hasExplicitRootSlash) {
        return `${parsed.origin}${parsed.search}${parsed.hash}`;
      }

      return parsed.href;
    } catch {
      return String(value || "").trim();
    }
  }

  function getFreshUrlResult(url) {
    const key = normalizeUrlKey(url);
    const entry = urlCache.get(key);

    if (!entry) return null;

    if (Date.now() > (entry.expiresAt || entry.savedAt + URL_CACHE_TTL)) {
      urlCache.delete(key);
      return null;
    }

    urlCache.delete(key);
    urlCache.set(key, entry);
    return entry.value;
  }

  function cacheResults(data, urls) {
    if (data?.model_loaded === false) {
      console.warn("[MCPD][WhatsApp] Cache update skipped: backend model unavailable.", {
        status: data?.status,
        modelLoaded: data?.model_loaded,
        urls
      });
      return;
    }

    urls.forEach(url => {
      const key = normalizeUrlKey(url);
      const results = Array.isArray(data?.url_results) ? data.url_results : [];
      const hasMatchingResult = results.some(item =>
          typeof item?.url === "string" &&
          normalizeUrlKey(item.url) === key
        );

      console.info("[MCPD][WhatsApp] Cache response check:", {
        requestedUrl: url,
        normalizedKey: key,
        responseStatus: data?.status,
        modelLoaded: data?.model_loaded,
        matchingUrlResults: results.map(item => ({
          url: item?.url,
          normalizedUrl: typeof item?.url === "string"
            ? normalizeUrlKey(item.url)
            : null,
          status: item?.status
        })),
        hasMatchingResult
      });

      if (!hasMatchingResult) {
        if (urls.length !== 1) {
          console.warn("[MCPD][WhatsApp] Cache update skipped: no matching URL result for a multi-URL request.", {
            key,
            urls
          });
          return;
        }
        if (!STATUS[String(data?.status || "").toUpperCase()]) {
          console.warn("[MCPD][WhatsApp] Cache update skipped: no matching URL result or valid top-level status.", {
            key,
            status: data?.status
          });
          return;
        }
      }

      const result = normalizeResult(data, url, urls);
      if (!result.url) {
        return;
      }

      const previous = getFreshUrlResult(key);
      if (
        result.status === "UNVERIFIED" &&
        previous &&
        ["SAFE", "SUSPICIOUS", "PHISHING"].includes(previous.status)
      ) {
        console.warn(
          "[MCPD] Keeping the completed URL verdict because a later response was unverified:",
          key
        );
        return;
      }

      urlCache.delete(key);
      urlCache.set(key, {
        savedAt: Date.now(),
        value: result
      });
      console.info("[MCPD][WhatsApp][CACHE_UPDATED]", {
        requestedUrl: url,
        cacheKey: key,
        status: result.status,
        riskScore: result.risk_score,
        modelLoaded: data?.model_loaded
      });
    });

    while (urlCache.size > URL_CACHE_LIMIT) {
      urlCache.delete(urlCache.keys().next().value);
    }
  }

  function getUrlResults(text, urls) {
    const uniqueUrls = [...new Map(urls.map(url => [
      normalizeUrlKey(url),
      normalizeScanUrl(url)
    ]).filter(([key]) => key)).values()];
    const resultPromises = new Map();
    const uncachedUrls = [];

    uniqueUrls.forEach(url => {
      const key = normalizeUrlKey(url);
      const cached = getFreshUrlResult(url);
      if (cached) {
        resultPromises.set(key, Promise.resolve(cached));
      } else if (urlInFlight.has(key)) {
        resultPromises.set(key, urlInFlight.get(key));
      } else {
        uncachedUrls.push(url);
      }
    });

    console.info("[MCPD][WhatsApp] URL cache lookup:", {
      requestedUrls: uniqueUrls,
      cachedUrls: uniqueUrls.filter(url => getFreshUrlResult(url)),
      inFlightUrls: uniqueUrls.filter(url => urlInFlight.has(normalizeUrlKey(url))),
      urlsToRequest: uncachedUrls
    });

    if (uncachedUrls.length) {
      console.info("[MCPD][WhatsApp] Background request required:", {
        requestedUrls: uniqueUrls,
        urlsToRequest: uncachedUrls
      });
      const requestPromise = analyzeText(text, uncachedUrls)
        .then(data => {
          console.info("[MCPD][WhatsApp] Runtime response received by URL scan:", {
            status: data?.status,
            modelLoaded: data?.model_loaded,
            requestedUrls: uncachedUrls,
            urlResults: Array.isArray(data?.url_results)
              ? data.url_results.map(item => ({
                  url: item?.url,
                  status: item?.status,
                  riskScore: item?.risk_score
                }))
              : null
          });
          cacheResults(data, uncachedUrls);
          return new Map(uncachedUrls.map(url => {
            const cachedResult = getFreshUrlResult(url);
            if (!cachedResult) {
              console.error("[MCPD][WhatsApp] No cached URL result after response:", {
                requestedUrl: url,
                responseStatus: data?.status,
                responseUrls: Array.isArray(data?.url_results)
                  ? data.url_results.map(item => item?.url)
                  : []
              });
            }
            return [
              normalizeUrlKey(url),
              cachedResult || {
              url,
              status: "UNVERIFIED",
              risk_score: null,
              reasons: ["No URL-specific analysis was returned by the backend."],
              redirect_analysis: null
              }
            ];
          }));
        })
        .catch(error => {
          console.error("[MCPD][WhatsApp] URL analysis request rejected:", {
            requestedUrls: uncachedUrls,
            name: error.name,
            message: error.message
          });
          const expiresAt = Date.now() + URL_FAILURE_CACHE_TTL;
          uncachedUrls.forEach(url => {
            const key = normalizeUrlKey(url);
            const previous = getFreshUrlResult(key);
            if (
              previous &&
              ["SAFE", "SUSPICIOUS", "PHISHING"].includes(previous.status)
            ) {
              return;
            }
            urlCache.delete(key);
            urlCache.set(key, {
              savedAt: Date.now(),
              expiresAt,
              value: {
                url,
                status: "UNVERIFIED",
                risk_score: null,
                reasons: [
                  `Backend unavailable: ${error.message}`,
                  "No reliable URL verdict was generated."
                ],
                redirect_analysis: null
              }
            });
          });
          while (urlCache.size > URL_CACHE_LIMIT) {
            urlCache.delete(urlCache.keys().next().value);
          }
          throw error;
        });

      uncachedUrls.forEach(url => {
        const key = normalizeUrlKey(url);
        const urlPromise = requestPromise.then(results => results.get(key));
        urlInFlight.set(key, urlPromise);
        resultPromises.set(key, urlPromise);
        urlPromise.finally(() => {
          if (urlInFlight.get(key) === urlPromise) {
            urlInFlight.delete(key);
          }
        }).catch(() => {});
      });
    }

    function scheduleRetry(target, signature, getCurrentSignature, scan, context) {
      const previousTimer = retryTimers.get(target);
      if (previousTimer) clearTimeout(previousTimer);

      const timer = setTimeout(() => {
        retryTimers.delete(target);
        if (!target.isConnected || getCurrentSignature() !== signature) {
          console.info("[MCPD][WhatsApp][SCAN_RETRY_SKIPPED]", {
            context,
            reason: "Target disconnected or message changed."
          });
          return;
        }

        console.info("[MCPD][WhatsApp][SCAN_RETRY]", {
          context,
          delayMs: URL_FAILURE_CACHE_TTL + 100
        });
        void scan(target);
      }, URL_FAILURE_CACHE_TTL + 100);

      retryTimers.set(target, timer);
    }

    return Promise.all(uniqueUrls.map(async url => ({
      url,
      result: await resultPromises.get(normalizeUrlKey(url))
    })));
  }

  function getOverallStatus(results) {
    const statuses = results.map(item => item.status);

    const classification = statuses.includes("PHISHING")
      ? "PHISHING"
      : statuses.includes("SUSPICIOUS")
        ? "SUSPICIOUS"
        : statuses.includes("UNVERIFIED")
          ? "UNVERIFIED"
          : statuses.length
            ? "SAFE"
            : "UNVERIFIED";

    console.log("[MCPD] Final URL classification:", {
      results: results.map(item => ({
        normalizedUrl: normalizeUrlKey(item.url),
        status: item.status,
        riskScore: item.risk_score,
        reasons: item.reasons
      })),
      classification
    });

    return classification;
  }

  function getOverallReasons(results) {
    return [
      ...new Set(results.flatMap(item => item.reasons || []))
    ];
  }

  function getOverallRiskScore(results) {
    const scores = results
      .map(item => item?.risk_score)
      .filter(score => Number.isFinite(score));
    return scores.length ? Math.max(...scores) : null;
  }

  // ------------------------------------------
  // 8. CHAT LIST SCANNING
  // ------------------------------------------

  async function scanRow(row) {
    if (
      !row ||
      !row.isConnected ||
      pendingRows.has(row)
    ) {
      if (row && pendingRows.has(row)) {
        console.info("[MCPD][WhatsApp] Duplicate chat preview scan coalesced:", {
          chat: getChatTitle(row)
        });
      }
      return;
    }

    const text =
      getPreviewText(row) || "No preview text available.";

    const urls = getScanUrls(row, text, "chat-preview");
    const attachment = hasPreviewAttachment(text);
    const signature = getRowSignature(row, text);
    const previous = rowStates.get(row);

    if (previous?.signature === signature && previous.status !== "UNVERIFIED") {
      const cachedResults = urls.map(getFreshUrlResult);
      if (
        cachedResults.length &&
        cachedResults.every(Boolean) &&
        cachedResults.every(item => item.status !== "UNVERIFIED")
      ) {
        const status = getOverallStatus(cachedResults);
        const reasons = getOverallReasons(cachedResults);
        const riskScore = getOverallRiskScore(cachedResults);

        if (attachment) {
          reasons.push(attachmentReason());
        }

        displayRowBadge(row, status, reasons, riskScore);
        rowStates.set(row, { signature, status, reasons, riskScore });
        return;
      }

      if (!row.querySelector(`:scope > .${BADGE_CLASS}`)) {
        displayRowBadge(
          row,
          previous.status,
          previous.reasons,
          previous.riskScore
        );
      }

      console.info("[MCPD][WhatsApp] Chat preview unchanged; retaining prior badge:", {
        chat: getChatTitle(row),
        status: previous.status,
        urls
      });
      return;
    }

    // Check cached results BEFORE displaying SCANNING.
    if (urls.length) {
      const cachedResults = urls.map(getFreshUrlResult);

      if (cachedResults.every(Boolean)) {
        let status = getOverallStatus(cachedResults);
        const reasons = getOverallReasons(cachedResults);
        const riskScore = getOverallRiskScore(cachedResults);

        if (attachment) {
          reasons.push(attachmentReason());
        }

        displayRowBadge(
          row,
          status,
          reasons,
          getOverallRiskScore(cachedResults)
        );

        rowStates.set(row, {
          signature,
          status,
          reasons,
          riskScore
        });

        console.log(
          "[MCPD] Chat cache reused:",
          getChatTitle(row),
          urls,
          status
        );

        return;
      }
    }

    pendingRows.add(row);

    if (urls.length) {
      displayRowBadge(row, "SCANNING", [
        "Checking latest chat preview."
      ]);
    }

    try {
      if (!urls.length) {
        const reasons = attachment
          ? [attachmentReason()]
          : ["No URL found. Current model analyses URLs only."];

        displayRowBadge(row, "UNVERIFIED", reasons);
        console.warn("[MCPD][WhatsApp] Chat preview is UNVERIFIED because extraction found no URL:", {
          chat: getChatTitle(row),
          previewLength: text.length,
          anchorCount: row.querySelectorAll("a[href]").length
        });

        rowStates.set(row, {
          signature,
          status: "UNVERIFIED",
          reasons,
          riskScore: null
        });

        return;
      }

      console.log(
        "[MCPD] Sending chat scan through background:",
        getChatTitle(row),
        urls
      );

      const urlResults = await getUrlResults(text, urls);

      const latestText =
        getPreviewText(row) || "No preview text available.";

      if (
        !row.isConnected ||
        getRowSignature(row, latestText) !== signature
      ) {
        return;
      }

      const results = urlResults.map(item =>
        getFreshUrlResult(item.url) || item.result
      ).filter(Boolean);
      const riskScore = getOverallRiskScore(results);

      let status = getOverallStatus(results);
      const reasons = getOverallReasons(results);

      if (attachment) {
        reasons.push(attachmentReason());
      }

      displayRowBadge(
        row,
        status,
        reasons,
        getOverallRiskScore(results)
      );

      rowStates.set(row, {
        signature,
        status,
        reasons,
        riskScore
      });

      console.log(
        "[MCPD] Chat scan completed:",
        getChatTitle(row),
        urls,
        status
      );

    } catch (error) {
      console.error(
        "[MCPD] Chat scan error:",
        getChatTitle(row),
        error.message
      );

      const latestText =
        getPreviewText(row) || "No preview text available.";
      const cachedResults = urls.map(getFreshUrlResult);

      if (
        row.isConnected &&
        getRowSignature(row, latestText) === signature
      ) {
        if (
          cachedResults.length &&
          cachedResults.every(Boolean) &&
          cachedResults.every(item => item.status !== "UNVERIFIED")
        ) {
          const status = getOverallStatus(cachedResults);
          const reasons = getOverallReasons(cachedResults);
          const riskScore = getOverallRiskScore(cachedResults);
          if (attachment) reasons.push(attachmentReason());
          displayRowBadge(row, status, reasons, riskScore);
          rowStates.set(row, { signature, status, reasons, riskScore });
        } else {
          const reasons = [
            `Backend unavailable: ${error.message}`,
            "No reliable URL verdict was generated."
          ];
          displayRowBadge(row, "UNVERIFIED", reasons);
          rowStates.set(row, {
            signature,
            status: "UNVERIFIED",
            reasons,
            riskScore: null
          });
          scheduleRetry(
            row,
            signature,
            () => getRowSignature(
              row,
              getPreviewText(row) || "No preview text available."
            ),
            scanRow,
            "chat-preview"
          );
        }
      }

    } finally {
      pendingRows.delete(row);

      const latestText =
        getPreviewText(row) || "No preview text available.";

      if (
        row.isConnected &&
        getRowSignature(row, latestText) !== signature
      ) {
        scheduleScan();
      }
    }
  }

  function scanChatList() {
    const rows = document.querySelectorAll(ROW_SELECTOR);

    rows.forEach(row => {
      void scanRow(row);
    });

    console.log("[MCPD] Visible chat rows:", rows.length);
  }

  // ------------------------------------------
  // 9. OPEN MESSAGE SCANNING
  // ------------------------------------------

  function getMessageText(message) {
    const nodes = [
      ...message.querySelectorAll("[data-testid='selectable-text']")
    ].filter(node => !node.closest("[data-mcpd='true']"));

    const text = nodes
      .map(node => node.innerText || node.textContent || "")
      .join(" ")
      .trim();

    if (text) return text;

    const clone = message.cloneNode(true);

    clone.querySelectorAll(
      "[data-mcpd='true'], .mcpd-scan-badge, " +
      ".mcpd-message-scan-badge, .mcpd-link-scan-badge"
    ).forEach(node => node.remove());

    return (clone.innerText || clone.textContent || "").trim();
  }

  function getMessageAnchors(message, urls) {
    const anchors = [
      ...message.querySelectorAll("a[href]")
    ];

    return urls.map(url => {
      const anchor = anchors.find(item => {
        try {
          return normalizeUrlKey(item.href) ===
            normalizeUrlKey(url);
        } catch {
          return false;
        }
      });

      return { url, anchor };
    });
  }

  async function scanMessage(message) {
    if (
      !message ||
      !message.isConnected ||
      pendingMessages.has(message)
    ) {
      if (message && pendingMessages.has(message)) {
        console.info("[MCPD][WhatsApp] Duplicate opened-message scan coalesced.");
      }
      return;
    }

    const text = getMessageText(message);
    const urls = getScanUrls(message, text, "opened-message");
    const attachment = hasMessageAttachment(message);

    if (!text && !attachment && !urls.length) return;

    const signature =
      `${text}::${urls.join("|")}::${attachment}`;

    const previousState = messageStates.get(message);
    if (
      previousState?.signature === signature &&
      previousState.status !== "UNVERIFIED"
    ) {
      const cachedResults = urls.map(getFreshUrlResult);
      if (
        cachedResults.length &&
        cachedResults.every(Boolean) &&
        cachedResults.every(item => item.status !== "UNVERIFIED")
      ) {
        const status = getOverallStatus(cachedResults);
        const reasons = getOverallReasons(cachedResults);
        const riskScore = getOverallRiskScore(cachedResults);

        if (attachment) {
          reasons.push(attachmentReason());
        }

        displayMessageBadge(message, status, reasons, riskScore);
        getMessageAnchors(message, urls).forEach(({ url, anchor }) => {
          const result = getFreshUrlResult(url);
          if (anchor && result) {
            displayLinkBadge(
              anchor,
              result.status,
              result.reasons,
              result.risk_score
            );
          }
        });
        messageStates.set(message, { signature, status, reasons, riskScore });
        return;
      }

      if (!message.querySelector(`:scope > .${MESSAGE_BADGE_CLASS}`)) {
        displayMessageBadge(
          message,
          previousState.status,
          previousState.reasons,
          previousState.riskScore
        );
      }

      getMessageAnchors(message, urls).forEach(({ url, anchor }) => {
        const result = getFreshUrlResult(url);
        if (anchor && result) {
          displayLinkBadge(
            anchor,
            result.status,
            result.reasons,
            result.risk_score
          );
        }
      });
      return;
    }

    if (!urls.length) {
      const reasons = [
        attachment
          ? attachmentReason()
          : "No URL found. Message is not classified by the URL-only model."
      ];

      displayMessageBadge(message, "UNVERIFIED", reasons);
      console.warn("[MCPD][WhatsApp] Opened message is UNVERIFIED because extraction found no URL:", {
        textLength: text.length,
        anchorCount: message.querySelectorAll("a[href]").length,
        attachment
      });

      messageStates.set(message, {
        signature,
        status: "UNVERIFIED",
        reasons,
        riskScore: null
      });
      return;
    }

    // Reuse recent URL verdicts before showing SCANNING.
    const cachedResults = urls.map(getFreshUrlResult);

    if (cachedResults.every(Boolean)) {
      let status = getOverallStatus(cachedResults);
      const reasons = getOverallReasons(cachedResults);
      const riskScore = getOverallRiskScore(cachedResults);

      if (attachment) {
        reasons.push(attachmentReason());
      }

      displayMessageBadge(message, status, reasons, riskScore);

      getMessageAnchors(message, urls).forEach(({ url, anchor }) => {
        const result = getFreshUrlResult(url);

        if (anchor && result) {
          displayLinkBadge(
            anchor,
            result.status,
            result.reasons,
            result.risk_score
          );
        }
      });

      messageStates.set(message, {
        signature,
        status,
        reasons,
        riskScore
      });

      console.log(
        "[MCPD] Cached message result reused:",
        urls,
        status
      );

      return;
    }

    pendingMessages.add(message);

    displayMessageBadge(message, "SCANNING", [
      "Analysing message URLs."
    ]);

    getMessageAnchors(message, urls).forEach(({ anchor }) => {
      if (anchor) {
        displayLinkBadge(anchor, "SCANNING", [
          "URL analysis in progress."
        ]);
      }
    });

    try {
      console.log(
        "[MCPD] Sending message scan through background:",
        urls
      );

      const urlResults = await getUrlResults(text, urls);

      const latestText = getMessageText(message);
      const latestUrls = getScanUrls(message, latestText, "opened-message-rescan");
      const latestAttachment = hasMessageAttachment(message);

      const latestSignature =
        `${latestText}::${latestUrls.join("|")}::${latestAttachment}`;

      if (
        !message.isConnected ||
        latestSignature !== signature
      ) {
        return;
      }

      const results = urlResults.map(item =>
        getFreshUrlResult(item.url) || item.result
      ).filter(Boolean);
      const riskScore = getOverallRiskScore(results);

      let status = getOverallStatus(results);
      const reasons = getOverallReasons(results);

      if (attachment) {
        reasons.push(attachmentReason());
      }

      displayMessageBadge(message, status, reasons, riskScore);

      getMessageAnchors(message, urls).forEach(({ url, anchor }) => {
        const result = getFreshUrlResult(url);

        if (anchor && result) {
          displayLinkBadge(
            anchor,
            result.status,
            result.reasons,
            result.risk_score
          );
        }
      });

      messageStates.set(message, {
        signature,
        status,
        reasons,
        riskScore
      });

      console.log(
        "[MCPD] Message scan completed:",
        urls,
        status
      );

    } catch (error) {
      console.error(
        "[MCPD] Message scan error:",
        error.message
      );

      const latestText = getMessageText(message);
      const latestUrls = getScanUrls(
        message,
        latestText,
        "opened-message-failure-check"
      );
      const latestAttachment = hasMessageAttachment(message);
      const latestSignature =
        `${latestText}::${latestUrls.join("|")}::${latestAttachment}`;
      if (!message.isConnected || latestSignature !== signature) {
        console.warn("[MCPD][WhatsApp][STALE_SCAN_IGNORED]", {
          context: "opened-message",
          requestedUrls: urls,
          currentUrls: latestUrls
        });
        return;
      }

      const cachedResults = urls.map(getFreshUrlResult);
      if (
        cachedResults.length &&
        cachedResults.every(Boolean) &&
        cachedResults.every(item => item.status !== "UNVERIFIED")
      ) {
        const status = getOverallStatus(cachedResults);
        const reasons = getOverallReasons(cachedResults);
        const riskScore = getOverallRiskScore(cachedResults);
        if (attachment) reasons.push(attachmentReason());
        displayMessageBadge(message, status, reasons, riskScore);
        getMessageAnchors(message, urls).forEach(({ url, anchor }) => {
          const result = getFreshUrlResult(url);
          if (anchor && result) {
            displayLinkBadge(
              anchor,
              result.status,
              result.reasons,
              result.risk_score
            );
          }
        });
        messageStates.set(message, { signature, status, reasons, riskScore });
      } else {
        const reasons = [
          `Backend unavailable: ${error.message}`,
          "No reliable URL verdict was generated."
        ];
        displayMessageBadge(message, "UNVERIFIED", reasons);
        messageStates.set(message, {
          signature,
          status: "UNVERIFIED",
          reasons,
          riskScore: null
        });
        scheduleRetry(
          message,
          signature,
          () => {
            const currentText = getMessageText(message);
            const currentUrls = getScanUrls(
              message,
              currentText,
              "opened-message-retry-check"
            );
            return `${currentText}::${currentUrls.join("|")}::${hasMessageAttachment(message)}`;
          },
          scanMessage,
          "opened-message"
        );
      }

    } finally {
      pendingMessages.delete(message);

      const latestText = getMessageText(message);
      const latestUrls = getScanUrls(message, latestText, "opened-message-final-check");
      const latestAttachment = hasMessageAttachment(message);

      const latestSignature =
        `${latestText}::${latestUrls.join("|")}::${latestAttachment}`;

      if (
        message.isConnected &&
        latestSignature !== signature
      ) {
        scheduleScan();
      }
    }
  }

  function scanOpenMessages() {
    const pane = document.querySelector("#main");

    if (!pane) return;

    pane.querySelectorAll(MESSAGE_SELECTOR).forEach(message => {
      void scanMessage(message);
    });
  }
    // ------------------------------------------
  // 10. REAL-TIME OBSERVER
  // ------------------------------------------

  function scheduleScan() {
    clearTimeout(scanTimer);

    console.info("[MCPD][WhatsApp] Scan scheduled after DOM change.");
    scanTimer = setTimeout(() => {
      scanChatList();
      scanOpenMessages();
    }, 500);
  }

  function startObserver() {
    if (!document.body || observer) return;

    observer = new MutationObserver(records => {
      const hasRelevantPageChange = records.some(record => {
        const target = record.target;

        const targetElement =
          target?.nodeType === Node.ELEMENT_NODE
            ? target
            : target?.parentElement;

        if (targetElement?.closest?.("[data-mcpd='true']")) {
          return false;
        }

        if (record.type === "childList") {
          const changedNodes = [
            ...record.addedNodes,
            ...record.removedNodes
          ];

          if (
            changedNodes.length > 0 &&
            changedNodes.every(node => {
              const element =
                node?.nodeType === Node.ELEMENT_NODE
                  ? node
                  : node?.parentElement;

              if (
                element?.matches?.("[data-mcpd='true']") ||
                element?.closest?.("[data-mcpd='true']")
              ) {
                return true;
              }
              return false;
            })
          ) {
            return false;
          }

          if (
            targetElement?.closest?.(
              `${ROW_SELECTOR}, ${MESSAGE_SELECTOR}`
            )
          ) {
            return true;
          }

          return changedNodes.some(node => {
            const element =
              node?.nodeType === Node.ELEMENT_NODE
                ? node
                : node?.parentElement;
            return Boolean(
              element?.matches?.(`${ROW_SELECTOR}, ${MESSAGE_SELECTOR}`) ||
              element?.querySelector?.(`${ROW_SELECTOR}, ${MESSAGE_SELECTOR}`)
            );
          });
        }

        return Boolean(
          targetElement?.closest?.(
            `${ROW_SELECTOR}, ${MESSAGE_SELECTOR}`
          )
        );
      });

      if (hasRelevantPageChange) {
        console.info("[MCPD][WhatsApp] MutationObserver detected relevant WhatsApp DOM change.");
        scheduleScan();
      }
    });

    observer.observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true,
      attributes: true,
      attributeFilter: [
        "href",
        "src",
        "aria-label"
      ]
    });

    console.log("[MCPD] Real-time observer started.");

    scanChatList();
    scanOpenMessages();
  }

  // ------------------------------------------
  // 11. HIGH-RISK LINK WARNING
  // ------------------------------------------

  document.addEventListener("click", event => {
    const anchor = event.target?.closest?.("a[href]");

    if (!anchor) return;
    if (!anchor.closest(`${MESSAGE_SELECTOR}, ${ROW_SELECTOR}`)) return;
    if (!/^https?:/i.test(anchor.href)) return;

    const clickedUrl = anchor.href;
    const verdict = getFreshUrlResult(clickedUrl);
    const status = verdict?.status || "UNVERIFIED";

    if (status === "SAFE") return;

    event.preventDefault();
    event.stopImmediatePropagation();

    const proceed = window.confirm(
      "AI SECURITY WARNING\n\n" +
      (
        ["PHISHING", "SUSPICIOUS"].includes(status)
          ? `This URL is classified as ${status}.\n`
          : "This URL could not be verified and is not confirmed safe.\n"
      ) +
      `Risk score: ${verdict?.risk_score ?? "N/A"}/100\n` +
      `${(verdict?.reasons || []).join(" ")}\n\n` +
      "Do you still want to open it?"
    );

    if (proceed) {
      window.open(
        clickedUrl,
        "_blank",
        "noopener,noreferrer"
      );
    }
  }, true);

  // ------------------------------------------
  // 12. INITIALIZATION
  // ------------------------------------------

  function startScanner() {
    startObserver();
  }

  if (document.readyState === "loading") {
    document.addEventListener(
      "DOMContentLoaded",
      startScanner,
      { once: true }
    );
  } else {
    startScanner();
  }

  // Manual scan helper
  globalThis.__MCPD_SCAN_NOW__ = () => {
    scanChatList();
    scanOpenMessages();

    console.log("[MCPD] Manual scan triggered.");
  };

})();