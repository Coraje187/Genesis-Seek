// Genesis Seek Browser Guard — Real-Time DOM, Adblock & Credential Guard

(function () {
  const COSMETIC_STYLE_ID = "genesis-seek-adblock-cosmetic";
  const COSMETIC_AD_CSS = [
    "ins.adsbygoogle,",
    ".adsbygoogle,",
    "[id^='google_ads_iframe'],",
    "[id^='div-gpt-ad-'],",
    "[data-ad-slot],",
    "[data-google-query-id],",
    ".taboola,",
    "#taboola-below-article-thumbnails,",
    ".OUTBRAIN,",
    ".ob-widget,",
    "iframe[src*='doubleclick.net'],",
    "iframe[src*='googlesyndication.com'],",
    "iframe[src*='adnxs.com'],",
    "iframe[src*='taboola.com'],",
    "iframe[src*='outbrain.com']",
    "{ display: none !important; visibility: hidden !important; height: 0 !important; min-height: 0 !important; }",
  ].join("\n");

  function applyCosmeticAdblock(enabled, pausedSites) {
    const host = (window.location.hostname || "").toLowerCase();
    const isPaused = Array.isArray(pausedSites) && pausedSites.includes(host);
    const shouldHide = Boolean(enabled) && !isPaused;
    const existing = document.getElementById(COSMETIC_STYLE_ID);

    if (shouldHide) {
      if (!existing) {
        const style = document.createElement("style");
        style.id = COSMETIC_STYLE_ID;
        style.textContent = COSMETIC_AD_CSS;
        (document.head || document.documentElement).appendChild(style);
      }
    } else if (existing) {
      existing.remove();
    }
  }

  // Initialize cosmetic ad hiding from stored settings
  if (chrome && chrome.storage && chrome.storage.local) {
    chrome.storage.local
      .get(["adblock_enabled", "adblock_paused_sites"])
      .then((data) => {
        const enabled = typeof data.adblock_enabled === "boolean" ? data.adblock_enabled : true;
        const pausedSites = Array.isArray(data.adblock_paused_sites) ? data.adblock_paused_sites : [];
        applyCosmeticAdblock(enabled, pausedSites);
      })
      .catch(() => {});
  }

  // 1. Listen for block warnings & live adblock toggle updates from background worker
  chrome.runtime.onMessage.addListener((msg) => {
    if (!msg) return;
    if (msg.type === "GENESIS_SEEK_BLOCK_WARNING" && msg.verdict) {
      renderWarningBanner(msg.verdict);
    } else if (msg.type === "GENESIS_SEEK_ADBLOCK_UPDATE") {
      applyCosmeticAdblock(msg.enabled, msg.pausedSites);
    }
  });

  // 2. Block dangerous search-ms: and remote file://\\ UNC protocol links
  document.addEventListener(
    "click",
    (e) => {
      const link = e.target && e.target.closest ? e.target.closest("a[href]") : null;
      if (!link) return;
      const href = (link.getAttribute("href") || "").trim().toLowerCase();
      if (href.startsWith("search-ms:") || href.startsWith("file://\\\\") || href.startsWith("file:////")) {
        e.preventDefault();
        e.stopPropagation();
        const v = {
          domain: window.location.hostname || "local page",
          category: "Exploit.ProtocolHandler.RemoteSearchOrUNC",
          risk_score: 95,
          reason: "Blocked dangerous search-ms: or remote UNC file:// protocol link.",
        };
        renderWarningBanner(v);
        try { chrome.runtime.sendMessage({ action: "LOG_BLOCKED_EVENT", entry: v }); } catch {}
      }
    },
    true
  );

  // 2b. ClickFix / Paste-Jacking Guard: normalize zero-width chars, decode inline Base64,
  // and warn if a webpage copies a shell one-liner to clipboard
  const CLICKFIX_PATTERNS = [
    /powershell(?:\.exe)?\s+[^\n]*(?:-enc(?:odedcommand)?|-e\s|iex\b|invoke-expression|downloadstring|irm\s+http|frombase64string)/i,
    /mshta(?:\.exe)?\s+https?:\/\//i,
    /(?:curl|wget)\s+[^\n]*https?:\/\/[^\n]*\|\s*(?:ba)?sh\b/i,
    /(?:echo|printf)\s+[^\n]*\|\s*base64\s+(?:-d|--decode)\s*\|\s*(?:ba)?sh\b/i,
    /(?:ba)?sh\s+-c\s+[^\n]*(?:curl|wget|\/dev\/tcp|base64)/i,
    /\/dev\/tcp\/[0-9a-z.-]+\/\d+/i,
    /cmd(?:\.exe)?\s+\/c\s+[^\n]*(?:powershell|mshta|certutil|bitsadmin|http)/i,
    /certutil(?:\.exe)?\s+[^\n]*-urlcache/i,
  ];
  function normalizeAndExpandClickFix(raw) {
    const cleaned = String(raw || "").replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "");
    const parts = [cleaned];
    const b64Matches = cleaned.match(/[A-Za-z0-9+/]{24,}={0,2}/g) || [];
    for (const token of b64Matches.slice(0, 4)) {
      try {
        const decoded = atob(token);
        if (decoded) {
          // Handle both UTF-8 and UTF-16LE (PowerShell -EncodedCommand)
          parts.push(decoded.replace(/\x00/g, ""));
        }
      } catch {}
    }
    return parts.join("\n");
  }
  function checkClickFixText(copiedText) {
    if (!copiedText || copiedText.length < 12) return;
    const expanded = normalizeAndExpandClickFix(copiedText);
    if (CLICKFIX_PATTERNS.some((re) => re.test(expanded))) {
      const v = {
        domain: window.location.hostname || "this page",
        category: "SocialEngineering.ClickFix.PasteJacking",
        risk_score: 94,
        reason: "This site copied a suspicious (or Base64-obfuscated) shell command to your clipboard. Do NOT paste it into Run (Win+R) or a terminal!",
      };
      renderWarningBanner(v);
      try { chrome.runtime.sendMessage({ action: "LOG_BLOCKED_EVENT", entry: v }); } catch {}
    }
  }
  document.addEventListener("copy", (e) => {
    try {
      const clipText =
        (e.clipboardData && e.clipboardData.getData && e.clipboardData.getData("text/plain")) ||
        (window.getSelection ? window.getSelection().toString() : "");
      checkClickFixText(clipText);
    } catch {}
  });

  // 3. Inspect page for insecure password forms submitting over plain HTTP
  const forms = document.querySelectorAll("form");
  forms.forEach((form) => {
    const hasPassword = form.querySelector('input[type="password"]');
    const action = (form.getAttribute("action") || window.location.href).toLowerCase();
    if (hasPassword && action.startsWith("http://") && !action.includes("127.0.0.1") && !action.includes("localhost")) {
      renderWarningBanner({
        domain: window.location.hostname,
        category: "Heur.CredentialHarvest.InsecureForm",
        risk_score: 85,
        reason: "This page contains a password field that transmits credentials over unencrypted HTTP.",
      });
    }
  });

  function renderWarningBanner(verdict) {
    if (document.getElementById("genesis-seek-shield-banner")) return;
    const banner = document.createElement("div");
    banner.id = "genesis-seek-shield-banner";
    banner.style.cssText = [
      "position:fixed",
      "top:0",
      "left:0",
      "right:0",
      "z-index:2147483647",
      "background:linear-gradient(90deg, #991b1b, #dc2626)",
      "color:#fff",
      "padding:12px 20px",
      "font-family:system-ui, sans-serif",
      "font-size:14px",
      "display:flex",
      "justify-content:space-between",
      "align-items:center",
      "box-shadow:0 4px 16px rgba(0,0,0,0.45)",
    ].join(";");

    const contentDiv = document.createElement("div");

    const strongTitle = document.createElement("strong");
    strongTitle.textContent = "🛡️ GENESIS SEEK BROWSER GUARD ALERT: ";
    contentDiv.appendChild(strongTitle);

    const spanText = document.createElement("span");
    const categoryText = document.createTextNode((verdict.category || "Threat") + " detected on ");
    const uDomain = document.createElement("u");
    uDomain.textContent = verdict.domain || "unknown domain";
    const riskScore = typeof verdict.risk_score === "number" ? verdict.risk_score : 80;
    const detailsText = document.createTextNode(" (Risk: " + riskScore + "/100) — " + (verdict.reason || "Potentially malicious website."));

    spanText.appendChild(categoryText);
    spanText.appendChild(uDomain);
    spanText.appendChild(detailsText);
    contentDiv.appendChild(spanText);

    const dismissBtn = document.createElement("button");
    dismissBtn.id = "gs-dismiss-btn";
    dismissBtn.textContent = "Dismiss";
    dismissBtn.style.cssText = "background:#fff;color:#991b1b;border:none;padding:5px 12px;border-radius:5px;font-weight:700;cursor:pointer;";
    dismissBtn.addEventListener("click", () => banner.remove());

    banner.appendChild(contentDiv);
    banner.appendChild(dismissBtn);

    if (document.body) {
      document.body.prepend(banner);
    } else {
      document.documentElement.appendChild(banner);
    }
  }
})();
