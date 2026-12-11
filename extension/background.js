const DEFAULT_SETTINGS = {
  enabled: true,
  apiBaseUrl: "http://localhost:8000",
  apiKey: "change-me-local-dev-key",
  staffUser: "staff-browser"
};

// Short-lived in-memory maps (per service worker lifecycle) to avoid duplicate checks
// between content-script click checks and webNavigation.onBeforeNavigate.
const recentChecked = new Map();
const temporaryBypass = new Map();

async function getSettings() {
  const stored = await chrome.storage.local.get(DEFAULT_SETTINGS);
  return {
    enabled: stored.enabled !== false,
    apiBaseUrl: (stored.apiBaseUrl || DEFAULT_SETTINGS.apiBaseUrl).replace(/\/+$/, ""),
    apiKey: stored.apiKey || DEFAULT_SETTINGS.apiKey,
    staffUser: stored.staffUser || DEFAULT_SETTINGS.staffUser
  };
}

function shouldSkipUrl(urlStr, apiBaseUrl) {
  if (!urlStr || (!urlStr.startsWith("http://") && !urlStr.startsWith("https://"))) {
    return true;
  }
  try {
    const target = new URL(urlStr);
    const apiOrigin = new URL(apiBaseUrl).origin;
    if (target.origin === apiOrigin) {
      return true;
    }
    if (target.hostname === "localhost" || target.hostname === "127.0.0.1") {
      // Allow local admin/dev portals unless specifically configured differently
      if (target.origin === apiOrigin) return true;
    }
  } catch {
    return true;
  }
  return false;
}

function isBypassed(urlStr) {
  const exp = temporaryBypass.get(urlStr);
  if (!exp) return false;
  if (Date.now() > exp) {
    temporaryBypass.delete(urlStr);
    return false;
  }
  return true;
}

async function checkUrlWithApi(urlStr) {
  const settings = await getSettings();
  if (!settings.enabled || shouldSkipUrl(urlStr, settings.apiBaseUrl) || isBypassed(urlStr)) {
    return { allow: true, skipped: true };
  }

  const recent = recentChecked.get(urlStr);
  if (recent && Date.now() - recent.ts < 3000) {
    return recent.result;
  }

  try {
    const resp = await fetch(`${settings.apiBaseUrl}/api/v1/check`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": settings.apiKey
      },
      body: JSON.stringify({
        url: urlStr,
        requested_by: settings.staffUser
      })
    });

    if (!resp.ok) {
      return { allow: true, error: `API returned HTTP ${resp.status}` };
    }

    const data = await resp.json();
    const isFlagged = data.verdict === "phishing" || data.verdict === "suspicious";

    let result;
    if (isFlagged) {
      const token = `${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
      await chrome.storage.local.set({ [`warning_${token}`]: data });
      const warningUrl = `${chrome.runtime.getURL("warning.html")}?id=${encodeURIComponent(token)}`;
      result = { allow: false, verdict: data, warningUrl };
    } else {
      result = { allow: true, verdict: data };
    }

    recentChecked.set(urlStr, { ts: Date.now(), result });
    return result;
  } catch (err) {
    return { allow: true, error: err?.message || "API unreachable" };
  }
}

// Fallback interception for typed URLs, bookmarks, or target=_blank navigations
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0 || details.tabId < 0) return;
  const urlStr = details.url;
  if (!urlStr || urlStr.startsWith(chrome.runtime.getURL(""))) return;

  const res = await checkUrlWithApi(urlStr);
  if (!res.allow && res.warningUrl) {
    chrome.tabs.update(details.tabId, { url: res.warningUrl });
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message.type === "CHECK_URL") {
    checkUrlWithApi(message.url).then(sendResponse);
    return true;
  }

  if (message.type === "BYPASS_URL") {
    if (message.url) {
      temporaryBypass.set(message.url, Date.now() + 60_000);
    }
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === "SUBMIT_REPORT") {
    (async () => {
      const settings = await getSettings();
      try {
        const resp = await fetch(`${settings.apiBaseUrl}/api/v1/reports`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": settings.apiKey
          },
          body: JSON.stringify({
            verdict_id: message.verdictId || null,
            url: message.url,
            reported_by: settings.staffUser,
            report_type: message.reportType || "false_positive",
            comment: message.comment || ""
          })
        });
        if (!resp.ok) {
          sendResponse({ ok: false, error: `HTTP ${resp.status}` });
          return;
        }
        const report = await resp.json();
        sendResponse({ ok: true, report });
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Network error" });
      }
    })();
    return true;
  }

  if (message.type === "HEALTH_CHECK") {
    (async () => {
      const settings = await getSettings();
      try {
        const resp = await fetch(`${settings.apiBaseUrl}/health`);
        if (!resp.ok) {
          sendResponse({ ok: false, error: `HTTP ${resp.status}` });
          return;
        }
        sendResponse({ ok: true, health: await resp.json() });
      } catch (err) {
        sendResponse({ ok: false, error: err?.message || "Offline" });
      }
    })();
    return true;
  }

  return false;
});
