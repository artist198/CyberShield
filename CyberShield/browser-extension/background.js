
importScripts("detector.js");

const HIGH_THRESHOLD = 70;
const MEDIUM_THRESHOLD = 40;

function saveLast(result, tabId) {
  chrome.storage.local.set({
    lastResult: result,
    lastTabId: tabId,
    lastCheckedAt: Date.now()
  });
}

function checkTab(tabId, url) {
  if (!url || !/^https?:\/\//i.test(url)) return;
  const result = CyberShieldDetector.analyze(url);
  saveLast(result, tabId);

  if (result.score >= MEDIUM_THRESHOLD) {
    chrome.action.setBadgeText({ tabId, text: result.level === "HIGH" ? "!" : "?" });
    chrome.action.setBadgeBackgroundColor({
      tabId,
      color: result.level === "HIGH" ? "#dc2626" : "#d97706"
    });
  } else {
    chrome.action.setBadgeText({ tabId, text: "" });
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url) checkTab(tabId, changeInfo.url);
  else if (changeInfo.status === "complete" && tab.url) checkTab(tabId, tab.url);
});

chrome.tabs.onActivated.addListener(({tabId}) => {
  chrome.tabs.get(tabId, tab => {
    if (chrome.runtime.lastError || !tab) return;
    checkTab(tabId, tab.url);
  });
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "CHECK_URL") {
    sendResponse(CyberShieldDetector.analyze(msg.url || ""));
    return true;
  }
});
