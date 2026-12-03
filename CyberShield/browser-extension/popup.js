
chrome.tabs.query({active:true,currentWindow:true}, tabs => {
  const tab = tabs[0];
  const el = document.getElementById("result");
  if (!tab?.url || !/^https?:\/\//i.test(tab.url)) {
    el.textContent = "This page does not have an HTTP/HTTPS URL to analyze.";
    return;
  }
  const r = CyberShieldDetector.analyze(tab.url);
  const cls = r.level.toLowerCase();
  el.innerHTML = `
    <div class="${cls}"><b>${r.level} RISK</b></div>
    <div class="score ${cls}">${r.score}/100</div>
    <div class="url">${escapeHtml(tab.url)}</div>
    <ul>${r.reasons.length ? r.reasons.slice(0,6).map(x=>`<li>${escapeHtml(x)}</li>`).join("") : "<li>No major structural phishing indicators detected.</li>"}</ul>
  `;
});
function escapeHtml(s){
  return String(s).replace(/[&<>'"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","'":"&#39;",'"':"&quot;"}[c]));
}
