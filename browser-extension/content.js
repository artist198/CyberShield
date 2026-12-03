
(() => {
  const detector = globalThis.CyberShieldDetector;
  if (!detector) return;

  let warned = false;

  function isLoginPage() {
    const text = document.body?.innerText?.slice(0, 30000).toLowerCase() || "";
    const passwordField = !!document.querySelector('input[type="password"]');
    const loginTerms = /(sign in|log in|login|authenticate|account password|username)/i.test(text);
    return passwordField || loginTerms;
  }

  function makeBanner(result) {
    if (document.getElementById("cybershield-warning")) return;

    const banner = document.createElement("div");
    banner.id = "cybershield-warning";
    banner.style.cssText = `
      position:fixed;z-index:2147483647;top:12px;right:12px;width:360px;
      background:#101722;color:#fff;border:2px solid ${result.level==="HIGH"?"#ef4444":"#f59e0b"};
      border-radius:12px;padding:16px;box-shadow:0 10px 30px rgba(0,0,0,.35);
      font:14px/1.45 Arial,sans-serif
    `;
    const title = result.level === "HIGH"
      ? "⚠ CyberShield: High-Risk Link"
      : "⚠ CyberShield: Suspicious Link";
    banner.innerHTML = `
      <div style="font-size:17px;font-weight:700;margin-bottom:7px">${title}</div>
      <div style="margin-bottom:8px">Risk score: <b>${result.score}/100</b></div>
      <div style="margin-bottom:10px">${result.reasons.slice(0,4).map(r => "• "+escapeHtml(r)).join("<br>")}</div>
      <button id="cs-close" style="background:#fff;color:#111;border:0;border-radius:7px;padding:7px 12px;cursor:pointer">Dismiss</button>
    `;
    document.documentElement.appendChild(banner);
    document.getElementById("cs-close")?.addEventListener("click", () => banner.remove());
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>'"]/g, c => ({
      "&":"&amp;","<":"&lt;",">":"&gt;","'":"&#39;",'"':"&quot;"
    }[c]));
  }

  function scanLinks() {
    document.querySelectorAll("a[href]").forEach(a => {
      if (a.dataset.csChecked) return;
      a.dataset.csChecked = "1";

      let href;
      try { href = new URL(a.href, location.href).href; } catch (_) { return; }
      const result = detector.analyze(href);

      if (result.score >= 40) {
        a.dataset.cybershieldRisk = result.level;
        a.title = `CyberShield ${result.level} risk (${result.score}/100): ${result.reasons.join("; ")}`;
        a.style.outline = result.level === "HIGH"
          ? "2px solid #ef4444"
          : "2px solid #f59e0b";

        a.addEventListener("click", e => {
          if (result.score >= 70 && isLoginPage()) {
            e.preventDefault();
            e.stopPropagation();
            makeBanner(result);
            alert("CyberShield blocked this high-risk link on a login page. Verify the destination before continuing.");
          }
        }, true);
      }
    });
  }

  function checkCurrentPage() {
    const result = detector.analyze(location.href);
    if (result.score >= 70 && isLoginPage()) {
      makeBanner(result);
      warned = true;
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      scanLinks();
      checkCurrentPage();
    });
  } else {
    scanLinks();
    checkCurrentPage();
  }

  const observer = new MutationObserver(() => scanLinks());
  observer.observe(document.documentElement, {childList:true, subtree:true});

  setTimeout(() => {
    const result = detector.analyze(location.href);
    if (result.score >= 40 && isLoginPage() && !warned) makeBanner(result);
  }, 1200);
})();
