# CyberShield Phishing Link Detector Extension

This extension is intentionally limited to phishing-link detection.

## What it does
- Checks every HTTP/HTTPS page when it opens or the tab URL changes.
- Checks the current URL on login pages.
- Scans links visible on webpages, including search-result pages.
- Highlights suspicious links.
- Shows a warning on suspicious login pages.
- Blocks a high-risk link click when the current page is a detected login page.
- Works locally with URL-structure analysis; no CyberShield dashboard login is required.

## Detection indicators
The detector looks for patterns such as:
- raw IP-address hosts
- `@` credential-style URLs
- punycode (`xn--`) domains
- URL shorteners
- excessive subdomains
- login/verification/payment/password/urgent keywords
- very long URLs
- HTTP instead of HTTPS
- heavy URL encoding
- unusually complex domains

This is a heuristic detector. A low-risk result does not prove a website is safe, and a warning does not prove malicious intent.

## Install in Chrome / Edge
1. Open `chrome://extensions` or `edge://extensions`.
2. Enable **Developer mode**.
3. Choose **Load unpacked**.
4. Select the `browser-extension` folder from this project.
5. Open a webpage and click the CyberShield extension icon to see its risk score.

## Important browser limitation
An extension cannot normally inspect arbitrary text typed into the browser's address bar before navigation. The extension therefore analyzes the URL immediately after the browser navigates to it, and it scans links displayed on search-result pages.
