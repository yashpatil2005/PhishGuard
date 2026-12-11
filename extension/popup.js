const DEFAULTS = {
  enabled: true,
  apiBaseUrl: "http://localhost:8000",
  apiKey: "change-me-local-dev-key",
  staffUser: "staff-browser"
};

document.addEventListener("DOMContentLoaded", async () => {
  const connBadge = document.getElementById("connBadge");
  const enabledToggle = document.getElementById("enabledToggle");
  const apiBaseUrlInput = document.getElementById("apiBaseUrl");
  const apiKeyInput = document.getElementById("apiKey");
  const staffUserInput = document.getElementById("staffUser");
  const saveBtn = document.getElementById("saveBtn");
  const saveMsg = document.getElementById("saveMsg");
  const checkTabBtn = document.getElementById("checkTabBtn");
  const tabResult = document.getElementById("tabResult");
  const openConsoleLink = document.getElementById("openConsoleLink");

  const stored = await chrome.storage.local.get(DEFAULTS);
  enabledToggle.checked = stored.enabled !== false;
  apiBaseUrlInput.value = stored.apiBaseUrl;
  apiKeyInput.value = stored.apiKey;
  staffUserInput.value = stored.staffUser;
  openConsoleLink.href = `${stored.apiBaseUrl.replace(/\/+$/, "")}/admin`;

  function refreshHealth() {
    chrome.runtime.sendMessage({ type: "HEALTH_CHECK" }, (resp) => {
      if (resp && resp.ok && resp.health.status === "ok") {
        connBadge.textContent = `Online (${resp.health.model_version || "ready"})`;
        connBadge.style.background = "#dcfce7";
        connBadge.style.color = "#166534";
      } else {
        connBadge.textContent = "Offline";
        connBadge.style.background = "#fee2e2";
        connBadge.style.color = "#991b1b";
      }
    });
  }

  refreshHealth();

  enabledToggle.addEventListener("change", async () => {
    await chrome.storage.local.set({ enabled: enabledToggle.checked });
  });

  saveBtn.addEventListener("click", async () => {
    const cleanUrl = (apiBaseUrlInput.value.trim() || DEFAULTS.apiBaseUrl).replace(/\/+$/, "");
    await chrome.storage.local.set({
      enabled: enabledToggle.checked,
      apiBaseUrl: cleanUrl,
      apiKey: apiKeyInput.value.trim() || DEFAULTS.apiKey,
      staffUser: staffUserInput.value.trim() || DEFAULTS.staffUser
    });
    openConsoleLink.href = `${cleanUrl}/admin`;
    saveMsg.textContent = "Settings saved.";
    setTimeout(() => { saveMsg.textContent = ""; }, 2000);
    refreshHealth();
  });

  checkTabBtn.addEventListener("click", async () => {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.url || (!tab.url.startsWith("http://") && !tab.url.startsWith("https://"))) {
      tabResult.style.display = "block";
      tabResult.textContent = "Active tab is not an HTTP/HTTPS web page.";
      return;
    }

    tabResult.style.display = "block";
    tabResult.textContent = "Checking link...";
    const baseUrl = (apiBaseUrlInput.value.trim() || DEFAULTS.apiBaseUrl).replace(/\/+$/, "");
    try {
      const resp = await fetch(`${baseUrl}/api/v1/check`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": apiKeyInput.value.trim() || DEFAULTS.apiKey
        },
        body: JSON.stringify({
          url: tab.url,
          requested_by: staffUserInput.value.trim() || DEFAULTS.staffUser
        })
      });
      const data = await resp.json();
      tabResult.innerHTML = `<strong>${data.verdict.toUpperCase()}</strong> (score: ${data.score})<br>${(data.reasons || []).join(" ")}`;
    } catch (err) {
      tabResult.textContent = `Check failed: ${err?.message || "API offline"}`;
    }
  });
});
