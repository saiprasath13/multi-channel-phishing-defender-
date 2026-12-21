(() => {
  "use strict";

  if (globalThis.__MCPD_TELEGRAM_INITIALIZED__) return;
  globalThis.__MCPD_TELEGRAM_INITIALIZED__ = true;

  const API_URL = "http://127.0.0.1:8000/analyze-message";
  const BADGE_CLASS = "mcpd-telegram-badge";

  const scanned = new WeakMap();
  const pending = new WeakSet();
  const verdicts = new WeakMap();
  const urlCache = new Map();
  const urlInFlight = new Map();
  const URL_CACHE_TTL = 5 * 60 * 1000;
  const URL_CACHE_LIMIT = 500;
  const URL_FAILURE_CACHE_TTL = 10 * 1000;
  const MESSAGE_SCOPE_SELECTOR =
    "#MiddleColumn, #column-center, [data-message-id], [class*='message']";

  let timer = null;

  console.log("[MCPD] Telegram scanner loaded.");

  function normalizeUrlKey(value) {
    try {
      const url = new URL(String(value).trim());
      url.protocol = url.protocol.toLowerCase();
      url.hostname = url.hostname.toLowerCase();
      return url.href;
    } catch {
      return String(value || "").trim();
    }
  }

  function getCachedResult(url) {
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

  function cacheResult(key, value, expiresAt = null) {
    urlCache.delete(key);
    urlCache.set(key, { savedAt: Date.now(), expiresAt, value });

    while (urlCache.size > URL_CACHE_LIMIT) {
      urlCache.delete(urlCache.keys().next().value);
    }
  }

  // ------------------------------------------
  // 1. REDIRECT DETAILS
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

  // ------------------------------------------
  // 2. RESPONSE NORMALIZATION
  // ------------------------------------------

  function getStatus(data, url) {
    const results = Array.isArray(data?.url_results)
      ? data.url_results
      : [];

    const result = results.find(item =>
      typeof item?.url === "string" &&
      normalizeUrlKey(item.url) === normalizeUrlKey(url)
    );
    const hasUrlResults = results.length > 0;
    const selectedResult = result || (hasUrlResults ? {} : data || {});

    const status = String(
      selectedResult.status ||
      (hasUrlResults ? "UNVERIFIED" : data?.status) ||
      "UNVERIFIED"
    ).toUpperCase();

    const baseReasons = Array.isArray(selectedResult.reasons)
      ? selectedResult.reasons
      : hasUrlResults
        ? ["Backend response did not contain a result for this URL."]
        : Array.isArray(data?.reasons)
          ? data.reasons
          : [];

    const redirectAnalysis = selectedResult.redirect_analysis || null;

    return {
      status: [
        "SAFE",
        "SUSPICIOUS",
        "PHISHING"
      ].includes(status) ? status : "UNVERIFIED",

      reasons: [...new Set([
        ...baseReasons,
        ...getRedirectDetails(redirectAnalysis)
      ])],

      risk_score:
        selectedResult.risk_score ??
        (hasUrlResults ? null : data?.risk_score) ??
        null,
      redirect_analysis: redirectAnalysis
    };
  }

  // ------------------------------------------
  // 3. URL EXTRACTION
  // ------------------------------------------

  function extractUrl(anchor) {
    try {
      const url = new URL(anchor.href);

      if (!["http:", "https:"].includes(url.protocol)) {
        return null;
      }

      return url.href;
    } catch {
      return null;
    }
  }

  // ------------------------------------------
  // 4. BADGE DISPLAY
  // ------------------------------------------

  function createBadge(anchor, verdict) {
    let badge = anchor.nextElementSibling?.classList.contains(BADGE_CLASS)
      ? anchor.nextElementSibling
      : null;

    if (!badge) {
      badge = document.createElement("span");
      badge.className = BADGE_CLASS;
      badge.setAttribute("data-mcpd", "true");

      anchor.insertAdjacentElement("afterend", badge);
    }

    const styles = {
      SCANNING: {
        text: "SCANNING",
        color: "#175cd3",
        background: "#eff8ff"
      },
      PHISHING: {
        text: "⚠ PHISHING",
        color: "#b42318",
        background: "#fef3f2"
      },
      SUSPICIOUS: {
        text: "⚠ SUSPICIOUS",
        color: "#b54708",
        background: "#fffaeb"
      },
      SAFE: {
        text: "✓ SAFE",
        color: "#027a48",
        background: "#ecfdf3"
      },
      UNVERIFIED: {
        text: "UNVERIFIED",
        color: "#475467",
        background: "#f2f4f7"
      }
    };

    const style = styles[verdict.status];

    badge.textContent = style.text;

    badge.title = [
      ...(verdict.reasons || []),
      verdict.risk_score !== null && verdict.risk_score !== undefined
        ? `Risk score: ${verdict.risk_score}/100.`
        : "",
      "AI-assisted URL risk estimate. Not a safety guarantee."
    ].filter(Boolean).join(" ");

    badge.style.cssText = `
      display:inline-block;
      margin:3px 5px;
      padding:3px 6px;
      border-radius:4px;
      font:600 10px Arial,sans-serif;
      color:${style.color};
      background:${style.background};
      border:1px solid ${style.color};
    `;

    verdicts.set(anchor, verdict);
  }

  function removeBadge(anchor) {
    if (anchor.nextElementSibling?.classList.contains(BADGE_CLASS)) {
      anchor.nextElementSibling.remove();
    }
    verdicts.delete(anchor);
  }

  // ------------------------------------------
  // 5. BACKEND ANALYSIS
  // ------------------------------------------

  async function analyzeUrl(url) {
    const key = normalizeUrlKey(url);
    const cached = getCachedResult(url);
    if (cached) return cached;

    if (urlInFlight.has(key)) {
      return urlInFlight.get(key);
    }

    const request = fetch(API_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        message: url,
        urls: [url]
      }),
      signal: AbortSignal.timeout(12000)
    })
      .then(response => {
        if (!response.ok) {
          throw new Error(`Backend HTTP ${response.status}`);
        }
        return response.json();
      })
      .then(data => {
        const verdict = getStatus(data, url);
        cacheResult(key, verdict);
        return verdict;
      })
      .catch(error => {
        cacheResult(key, {
          status: "UNVERIFIED",
          reasons: ["Backend unavailable. URL was not verified."],
          risk_score: null,
          redirect_analysis: null
        }, Date.now() + URL_FAILURE_CACHE_TTL);
        throw error;
      })
      .finally(() => {
        urlInFlight.delete(key);
      });

    urlInFlight.set(key, request);
    return request;
  }

  // ------------------------------------------
  // 6. MESSAGE CONTAINER
  // ------------------------------------------

  function findMessageContainer(anchor) {
    return anchor.closest(
      "[data-message-id], .message, .Message, .bubble, " +
      "[class*='message']"
    );
  }

  // ------------------------------------------
  // 7. SCAN URL
  // ------------------------------------------

  async function scanAnchor(anchor) {
    if (!anchor || !anchor.isConnected) return;

    const url = extractUrl(anchor);
    if (!url) {
      scanned.delete(anchor);
      removeBadge(anchor);
      return;
    }

    const message = findMessageContainer(anchor);
    if (!message) {
      scanned.delete(anchor);
      removeBadge(anchor);
      return;
    }

    if (pending.has(anchor)) return;

    const key = normalizeUrlKey(url);
    const previous = scanned.get(anchor);

    if (previous === key) {
      const cached = getCachedResult(url);
      if (cached) {
        createBadge(anchor, cached);
        return;
      }
    }

    scanned.set(anchor, key);
    removeBadge(anchor);

    const cached = getCachedResult(url);
    if (cached) {
      createBadge(anchor, cached);
      return;
    }

    pending.add(anchor);
    createBadge(anchor, {
      status: "SCANNING",
      reasons: ["Checking URL risk."],
      risk_score: null
    });

    try {
      const verdict = await analyzeUrl(url);

      if (anchor.isConnected && normalizeUrlKey(extractUrl(anchor)) === key) {
        createBadge(anchor, verdict);
      }

      console.log("[MCPD] Telegram URL:", url, verdict.status);
    } catch (error) {
      console.error("[MCPD] Telegram scan error:", error.message);

      if (anchor.isConnected && normalizeUrlKey(extractUrl(anchor)) === key) {
        createBadge(anchor, {
          status: "UNVERIFIED",
          reasons: ["Backend unavailable."],
          risk_score: null,
          redirect_analysis: null
        });
      }
    } finally {
      pending.delete(anchor);
      if (
        anchor.isConnected &&
        normalizeUrlKey(extractUrl(anchor)) !== key
      ) {
        scheduleScan();
      }
    }
  }

  // ------------------------------------------
  // 8. SCAN TELEGRAM MESSAGES
  // ------------------------------------------

  function scanMessages() {
    const anchors = document.querySelectorAll(
      "#MiddleColumn a[href], " +
      "#column-center a[href], " +
      "[class*='message'] a[href], " +
      "[data-message-id] a[href]"
    );

    anchors.forEach(anchor => {
      void scanAnchor(anchor);
    });
  }

  function scheduleScan() {
    clearTimeout(timer);
    timer = setTimeout(scanMessages, 600);
  }

  // ------------------------------------------
  // 9. HIGH-RISK LINK WARNING
  // ------------------------------------------

  document.addEventListener("click", event => {
    const anchor = event.target?.closest?.("a[href]");
    if (!anchor) return;
    if (!anchor.closest(MESSAGE_SCOPE_SELECTOR)) return;
    if (!/^https?:/i.test(anchor.href)) return;

    const verdict = verdicts.get(anchor);
    const status = verdict?.status || "UNVERIFIED";

    if (status === "SAFE") return;

    event.preventDefault();
    event.stopImmediatePropagation();

    const proceed = window.confirm(
      `AI SECURITY WARNING\n\n` +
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
        anchor.href,
        "_blank",
        "noopener,noreferrer"
      );
    }
  }, true);

  // ------------------------------------------
  // 10. REAL-TIME OBSERVER
  // ------------------------------------------

  const observer = new MutationObserver(records => {
    const hasPageChanges = records.some(record => {
      const target = record.target;
      const targetElement = target?.nodeType === Node.ELEMENT_NODE
        ? target
        : target?.parentElement;

      if (targetElement?.closest?.("[data-mcpd='true']")) return false;
      if (record.type === "attributes") {
        return Boolean(targetElement?.closest?.(MESSAGE_SCOPE_SELECTOR));
      }

      const changedNodes = [...record.addedNodes, ...record.removedNodes];
      if (
        changedNodes.length &&
        changedNodes.every(node => {
          const element = node.nodeType === Node.ELEMENT_NODE
            ? node
            : node.parentElement;
          return Boolean(
            element?.matches?.("[data-mcpd='true']") ||
            element?.closest?.("[data-mcpd='true']")
          );
        })
      ) {
        return false;
      }

      if (targetElement?.closest?.(MESSAGE_SCOPE_SELECTOR)) return true;

      return changedNodes.some(node => {
        const element = node.nodeType === Node.ELEMENT_NODE
          ? node
          : node.parentElement;
        return Boolean(
          element?.matches?.(MESSAGE_SCOPE_SELECTOR) ||
          element?.querySelector?.(MESSAGE_SCOPE_SELECTOR)
        );
      });
    });

    if (hasPageChanges) scheduleScan();
  });

  function startScanner() {
    if (!document.body) {
      setTimeout(startScanner, 500);
      return;
    }

    observer.observe(document.body, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["href"]
    });

    scanMessages();

    console.log("[MCPD] Telegram observer started.");
  }

  startScanner();

})();