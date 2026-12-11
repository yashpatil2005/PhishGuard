(() => {
  document.addEventListener(
    "click",
    (event) => {
      if (event.defaultPrevented || event.button !== 0) return;

      const anchor = event.target && event.target.closest ? event.target.closest("a[href]") : null;
      if (!anchor) return;

      const href = anchor.href;
      if (!href || (!href.startsWith("http://") && !href.startsWith("https://"))) return;
      if (anchor.hasAttribute("download")) return;

      // Skip same-page hash navigation
      if (
        anchor.origin === window.location.origin &&
        anchor.pathname === window.location.pathname &&
        anchor.search === window.location.search &&
        anchor.hash
      ) {
        return;
      }

      event.preventDefault();
      event.stopPropagation();

      const openInNewTab =
        anchor.target === "_blank" || event.ctrlKey || event.metaKey || event.shiftKey;

      try {
        chrome.runtime.sendMessage({ type: "CHECK_URL", url: href }, (response) => {
          if (chrome.runtime.lastError || !response || response.allow) {
            if (openInNewTab) {
              window.open(href, "_blank", "noopener");
            } else {
              window.location.assign(href);
            }
            return;
          }

          if (openInNewTab) {
            window.open(response.warningUrl, "_blank");
          } else {
            window.location.assign(response.warningUrl);
          }
        });
      } catch {
        window.location.assign(href);
      }
    },
    true
  );
})();
