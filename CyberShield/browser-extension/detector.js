
(() => {
  const SUSPICIOUS_WORDS = [
    "login","verify","verification","secure","account","password","wallet",
    "payment","prize","gift","urgent","update","signin","sign-in","confirm",
    "banking","webscr","recover","unlock","suspend","suspended","claim"
  ];
  const SHORTENERS = [
    "bit.ly","tinyurl.com","t.co","goo.gl","is.gd","cutt.ly","ow.ly",
    "shorturl.at","rebrand.ly","buff.ly","lnkd.in"
  ];

  function analyze(raw) {
    const result = {
      url: raw,
      score: 0,
      level: "LOW",
      reasons: []
    };
    if (!raw || !/^https?:\/\//i.test(raw)) return result;

    let u;
    try { u = new URL(raw); } catch (_) {
      result.score = 90;
      result.level = "HIGH";
      result.reasons.push("Invalid or malformed URL");
      return result;
    }

    const host = u.hostname.toLowerCase();
    const full = (host + u.pathname + u.search).toLowerCase();

    if (u.username || u.password) {
      result.score += 40;
      result.reasons.push("Credential-style URL");
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      result.score += 25;
      result.reasons.push("Raw IP address used as the host");
    }

    if (host.includes("xn--")) {
      result.score += 25;
      result.reasons.push("Punycode/look-alike domain pattern");
    }

    if (host.split(".").length >= 4) {
      result.score += 10;
      result.reasons.push("Many subdomain levels");
    }

    if (SHORTENERS.includes(host)) {
      result.score += 25;
      result.reasons.push("URL-shortening service hides the final destination");
    }

    const words = SUSPICIOUS_WORDS.filter(w => full.includes(w));
    if (words.length) {
      result.score += Math.min(30, words.length * 8);
      result.reasons.push("Sensitive-action keywords: " + words.slice(0, 5).join(", "));
    }

    if (raw.length > 180) {
      result.score += 10;
      result.reasons.push("Unusually long URL");
    }

    if (u.protocol === "http:") {
      result.score += 15;
      result.reasons.push("Uses HTTP instead of HTTPS");
    }

    if ((u.pathname.match(/%[0-9a-f]{2}/gi) || []).length >= 5) {
      result.score += 10;
      result.reasons.push("Heavy URL encoding");
    }

    if (host.includes("-") && host.split("-").length >= 4) {
      result.score += 10;
      result.reasons.push("Unusually complex domain name");
    }

    result.score = Math.min(100, result.score);
    result.level = result.score >= 70 ? "HIGH" : result.score >= 40 ? "MEDIUM" : "LOW";
    return result;
  }

  globalThis.CyberShieldDetector = { analyze };
})();
