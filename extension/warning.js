(async () => {
  const params = new URLSearchParams(window.location.search);
  const token = params.get("id");

  const card = document.getElementById("card");
  const badge = document.getElementById("verdictBadge");
  const headline = document.getElementById("headline");
  const metaLine = document.getElementById("metaLine");
  const targetUrlEl = document.getElementById("targetUrl");
  const reasonsList = document.getElementById("reasonsList");
  const goBackBtn = document.getElementById("goBackBtn");
  const toggleReportBtn = document.getElementById("toggleReportBtn");
  const proceedBtn = document.getElementById("proceedBtn");
  const reportPanel = document.getElementById("reportPanel");
  const submitReportBtn = document.getElementById("submitReportBtn");
  const reportComment = document.getElementById("reportComment");
  const reportStatus = document.getElementById("reportStatus");

  let verdictData = null;
  if (token) {
    const key = `warning_${token}`;
    const stored = await chrome.storage.local.get(key);
    verdictData = stored[key] || null;
  }

  if (!verdictData) {
    headline.textContent = "No warning details found";
    metaLine.textContent = "This warning entry may have expired.";
    targetUrlEl.textContent = "-";
    reasonsList.innerHTML = "<li>Return to the previous page or check the Admin Console.</li>";
    return;
  }

  const isSuspicious = verdictData.verdict === "suspicious";
  if (isSuspicious) {
    card.classList.add("suspicious");
    badge.textContent = "Suspicious Link Warning";
    headline.textContent = "This link looks suspicious — review before continuing";
  } else {
    badge.textContent = "Phishing Blocked";
    headline.textContent = "PhishGuard blocked a suspected phishing page";
  }

  const scorePct = Math.round((verdictData.score || 0) * 100);
  metaLine.textContent = `Domain: ${verdictData.domain} • Risk score: ${scorePct}% • Source: ${verdictData.decision_source}`;
  targetUrlEl.textContent = verdictData.url;

  reasonsList.innerHTML = "";
  const reasons = Array.isArray(verdictData.reasons) && verdictData.reasons.length
    ? verdictData.reasons
    : ["This destination matched phishing risk indicators."];

  for (const reason of reasons) {
    const li = document.createElement("li");
    li.textContent = reason;
    reasonsList.appendChild(li);
  }

  goBackBtn.addEventListener("click", () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.close();
    }
  });

  toggleReportBtn.addEventListener("click", () => {
    reportPanel.style.display = reportPanel.style.display === "none" ? "block" : "none";
  });

  submitReportBtn.addEventListener("click", () => {
    submitReportBtn.disabled = true;
    submitReportBtn.textContent = "Sending...";
    chrome.runtime.sendMessage(
      {
        type: "SUBMIT_REPORT",
        verdictId: verdictData.verdict_id,
        url: verdictData.url,
        reportType: "false_positive",
        comment: reportComment.value.trim()
      },
      (resp) => {
        submitReportBtn.disabled = false;
        submitReportBtn.textContent = "Submit False-Positive Report";
        reportStatus.style.display = "block";
        if (resp && resp.ok) {
          reportStatus.className = "status-msg";
          reportStatus.textContent = `Report #${resp.report.id} sent to your IT admin for review.`;
        } else {
          reportStatus.className = "status-msg err";
          reportStatus.textContent = `Could not submit report: ${(resp && resp.error) || "Unknown error"}`;
        }
      }
    );
  });

  proceedBtn.addEventListener("click", () => {
    chrome.runtime.sendMessage({ type: "BYPASS_URL", url: verdictData.url }, () => {
      window.location.assign(verdictData.url);
    });
  });
})();
