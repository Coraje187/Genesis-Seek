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

  // 1b. Listen for MAIN-world clipboard_hook.js ClickFix block notifications
  window.addEventListener("message", (event) => {
    if (event.source !== window || !event.data) return;
    if (event.data.type === "__GENESIS_SEEK_CLICKFIX_BLOCKED__") {
      const v = {
        domain: window.location.hostname || "this page",
        category: "SocialEngineering.ClickFix.ClipboardAPI",
        risk_score: 96,
        reason: "Blocked this site from silently writing a malicious shell command to your clipboard via navigator.clipboard.",
      };
      renderWarningBanner(v);
      try { chrome.runtime.sendMessage({ action: "LOG_BLOCKED_EVENT", entry: v }); } catch {}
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

  // 2b. ClickFix / Paste-Jacking Guard for DOM copy events: normalize zero-width chars,
  // decode inline Base64, and warn if a webpage copies a shell one-liner to clipboard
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

  // 3. Inspect static AND dynamically rendered (SPA) password forms submitting over plain HTTP
  // Uses strict URL hostname parsing so http://evil.com/?localhost cannot bypass localhost checks.
  function isInsecureFormAction(rawAction) {
    try {
      const resolved = new URL(rawAction || window.location.href, window.location.href);
      if (resolved.protocol !== "http:") return false;
      const host = resolved.hostname.toLowerCase();
      return host !== "localhost" && host !== "127.0.0.1" && host !== "[::1]";
    } catch {
      return false;
    }
  }

  function inspectFormElement(form) {
    if (!form || !form.querySelector) return false;
    const hasPassword = form.querySelector('input[type="password"]');
    if (!hasPassword) return false;
    const action = form.getAttribute("action") || window.location.href;
    if (isInsecureFormAction(action)) {
      const v = {
        domain: window.location.hostname || "this page",
        category: "Heur.CredentialHarvest.InsecureForm",
        risk_score: 85,
        reason: "This page contains a password field that transmits credentials over unencrypted HTTP.",
      };
      renderWarningBanner(v);
      try { chrome.runtime.sendMessage({ action: "LOG_BLOCKED_EVENT", entry: v }); } catch {}
      return true;
    }
    return false;
  }

  document.querySelectorAll("form").forEach((form) => inspectFormElement(form));
  document.addEventListener(
    "submit",
    (e) => {
      if (e.target && e.target.tagName === "FORM") {
        inspectFormElement(e.target);
      }
    },
    true
  );

  // 4. Tamper-resistant warning banner rendered inside a closed Shadow DOM
  // Page CSS cannot restyle it and page JS cannot query or tamper with its shadow contents.
  let activeBannerHost = null;
  function renderWarningBanner(verdict) {
    if (activeBannerHost && activeBannerHost.isConnected) return;

    const host = document.createElement("gs-guard-alert");
    host.style.cssText =
      "all:initial !important;position:fixed !important;top:0 !important;left:0 !important;right:0 !important;z-index:2147483647 !important;display:block !important;";
    const shadow = host.attachShadow({ mode: "closed" });

    const banner = document.createElement("div");
    banner.style.cssText = [
      "all:initial",
      "display:flex",
      "justify-content:space-between",
      "align-items:center",
      "gap:12px",
      "background:linear-gradient(90deg, #991b1b, #dc2626)",
      "color:#ffffff",
      "padding:12px 20px",
      "font-family:system-ui, -apple-system, sans-serif",
      "font-size:14px",
      "line-height:1.4",
      "box-shadow:0 4px 16px rgba(0,0,0,0.45)",
    ].join(";");

    const contentDiv = document.createElement("div");
    contentDiv.style.cssText = "color:#ffffff;font-family:inherit;font-size:14px;";

    const strongTitle = document.createElement("strong");
    strongTitle.textContent = "🛡️ GENESIS SEEK BROWSER GUARD ALERT: ";
    strongTitle.style.cssText = "font-weight:700;color:#ffffff;";
    contentDiv.appendChild(strongTitle);

    const spanText = document.createElement("span");
    const categoryText = document.createTextNode((verdict.category || "Threat") + " detected on ");
    const uDomain = document.createElement("u");
    uDomain.textContent = verdict.domain || "unknown domain";
    const riskScore = typeof verdict.risk_score === "number" ? verdict.risk_score : 80;
    const detailsText = document.createTextNode(
      " (Risk: " + riskScore + "/100) — " + (verdict.reason || "Potentially malicious website.")
    );

    spanText.appendChild(categoryText);
    spanText.appendChild(uDomain);
    spanText.appendChild(detailsText);
    contentDiv.appendChild(spanText);

    const dismissBtn = document.createElement("button");
    dismissBtn.textContent = "Dismiss";
    dismissBtn.style.cssText =
      "background:#ffffff;color:#991b1b;border:none;padding:6px 12px;border-radius:5px;font-weight:700;cursor:pointer;flex-shrink:0;font-family:inherit;font-size:13px;";
    dismissBtn.addEventListener("click", () => {
      host.remove();
      activeBannerHost = null;
    });

    banner.appendChild(contentDiv);
    banner.appendChild(dismissBtn);
    shadow.appendChild(banner);

    (document.documentElement || document.body).appendChild(host);
    activeBannerHost = host;
  }
})();
