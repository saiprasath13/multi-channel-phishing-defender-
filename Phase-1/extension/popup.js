const API_HEALTH_URL = "http://127.0.0.1:8000/health";

const statusDot = document.getElementById("statusDot");
const connectionTitle = document.getElementById("connectionTitle");
const connectionText = document.getElementById("connectionText");
const checkButton = document.getElementById("checkButton");

const whatsappButton = document.getElementById("whatsappButton");
const telegramButton = document.getElementById("telegramButton");
const gmailButton = document.getElementById("gmailButton");

async function checkBackend() {
  checkButton.disabled = true;
  checkButton.textContent = "Checking...";

  statusDot.className = "status-dot";
  connectionTitle.textContent = "Checking backend...";
  connectionText.textContent = "Contacting local server";

  try {
    const response = await fetch(API_HEALTH_URL, {
      method: "GET",
      signal: AbortSignal.timeout(5000)
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    const data = await response.json();

    if (data.status !== "ok" || data.model_loaded !== true) {
      throw new Error("Model is not ready.");
    }

    statusDot.className = "status-dot online";
    connectionTitle.textContent = "Backend Connected";

    const thresholds = data.classification_thresholds;
    const safeMaximum = Number(
      thresholds?.safe_max_inclusive
    );
    const suspiciousMinimum = Number(
      thresholds?.elevated_suspicious_min_inclusive
    );
    const phishingMinimum = Number(
      thresholds?.phishing_min_inclusive
    );
    const thresholdSummary =
      Number.isFinite(safeMaximum) &&
      Number.isFinite(suspiciousMinimum) &&
      Number.isFinite(phishingMinimum)
        ? `SAFE <=${(safeMaximum * 100).toFixed(1)}%; ` +
          `SUSPICIOUS >${(safeMaximum * 100).toFixed(1)}%-` +
          `<${(phishingMinimum * 100).toFixed(1)}%; ` +
          `elevated >=${(suspiciousMinimum * 100).toFixed(1)}%; ` +
          `PHISHING >=${(phishingMinimum * 100).toFixed(1)}%.`
        : "";

    connectionText.textContent = [
      `Model ready: ${data.model_version || "Available"}.`,
      thresholdSummary
    ].filter(Boolean).join(" ");

  } catch (error) {
    statusDot.className = "status-dot offline";
    connectionTitle.textContent = "Backend Unavailable";
    connectionText.textContent =
      "Start the FastAPI server and try again.";

  } finally {
    checkButton.disabled = false;
    checkButton.textContent = "Check Backend Connection";
  }
}

checkButton.addEventListener("click", checkBackend);

whatsappButton.addEventListener("click", () => {
  chrome.tabs.create({
    url: "https://web.whatsapp.com/"
  });
});

telegramButton.addEventListener("click", () => {
  chrome.tabs.create({
    url: "https://web.telegram.org/"
  });
});

gmailButton.addEventListener("click", () => {
  chrome.tabs.create({
    url: "https://mail.google.com/"
  });
});

checkBackend();