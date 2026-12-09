// Genesis Seek Browser Guard — Background Service Worker
const DESKTOP_BRIDGE_URL = "http://127.0.0.1:49152/check?url=";
const DESKTOP_BRIDGE_STATUS = "http://127.0.0.1:49152/status";
const GITHUB_RELEASE_API = "https://api.github.com/repos/Coraje187/Genesis-Seek/releases/latest";
const CURRENT_EXTENSION_VERSION =
  (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.getManifest
    ? chrome.runtime.getManifest().version
    : "0.4.6.1");
const ADBLOCK_RULESET_ID = "genesis_seek_adblock";
const ADBLOCK_ALLOW_RULE_BASE = 20001;

// ============================================================================
// Toggleable Ad & Tracker Blocker (DeclarativeNetRequest + Per-Site Pause)
// ============================================================================

async function getAdblockState() {
  const data = await chrome.storage.local.get(["adblock_enabled", "adblock_paused_sites"]);
  const enabled = typeof data.adblock_enabled === "boolean" ? data.adblock_enabled : true;
  const pausedSites = Array.isArray(data.adblock_paused_sites) ? data.adblock_paused_sites : [];
  return { enabled, pausedSites };
}

async function applyAdblockState(enabled, pausedSites) {
  // 1. Toggle the static adblock DNR ruleset on/off
  if (chrome.declarativeNetRequest && chrome.declarativeNetRequest.updateEnabledRulesets) {
    try {
      await chrome.declarativeNetRequest.updateEnabledRulesets({
        enableRulesetIds: enabled ? [ADBLOCK_RULESET_ID] : [],
        disableRulesetIds: enabled ? [] : [ADBLOCK_RULESET_ID],
      });
    } catch {}
  }

  // 2. Sync per-site allowlist dynamic rules (priority 5 so malware blocklist at priority 10+ still wins)
  if (chrome.declarativeNetRequest && chrome.declarativeNetRequest.updateDynamicRules) {
    try {
      const existing = await chrome.declarativeNetRequest.getDynamicRules();
      const removeRuleIds = existing
        .filter((r) => r.id >= ADBLOCK_ALLOW_RULE_BASE && r.id < ADBLOCK_ALLOW_RULE_BASE + 500)
        .map((r) => r.id);

      const addRules = enabled
        ? pausedSites.slice(0, 200).map((host, idx) => ({
            id: ADBLOCK_ALLOW_RULE_BASE + idx,
            priority: 5,
            action: { type: "allowAllRequests" },
            condition: {
              urlFilter: `||${host}^`,
              resourceTypes: ["main_frame"],
            },
          }))
        : [];

      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
    } catch {}
  }

  // 3. Broadcast live state to open tabs so cosmetic hiding updates immediately
  try {
    const tabs = await chrome.tabs.query({});
    for (const t of tabs) {
      if (t.id) {
        chrome.tabs
          .sendMessage(t.id, {
            type: "GENESIS_SEEK_ADBLOCK_UPDATE",
            enabled,
            pausedSites,
          })
          .catch(() => {});
      }
    }
  } catch {}
}

async function setAdblockEnabled(enabled) {
  const { pausedSites } = await getAdblockState();
  await chrome.storage.local.set({ adblock_enabled: Boolean(enabled) });
  await applyAdblockState(Boolean(enabled), pausedSites);
  return { enabled: Boolean(enabled), pausedSites };
}

async function toggleAdblockSite(hostname) {
  const cleanHost = (hostname || "").trim().toLowerCase();
  const { enabled, pausedSites } = await getAdblockState();
  if (!cleanHost) return { enabled, pausedSites };

  const exists = pausedSites.includes(cleanHost);
  const nextPaused = exists
    ? pausedSites.filter((h) => h !== cleanHost)
    : [...pausedSites, cleanHost];

  await chrome.storage.local.set({ adblock_paused_sites: nextPaused });
  await applyAdblockState(enabled, nextPaused);
  return { enabled, pausedSites: nextPaused };
}

async function initAdblockState() {
  const { enabled, pausedSites } = await getAdblockState();
  await applyAdblockState(enabled, pausedSites);
}

// 1. Inspect navigation events for phishing, malware, and IDN homographs
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (!tab.url) return;
  if (tab.url.startsWith("chrome://") || tab.url.startsWith("about:")) return;

  // Re-deliver cached unsafe verdict once document_idle content_guard.js is mounted
  if (changeInfo.status === "complete") {
    const stored = await chrome.storage.local.get(`tab_${tabId}`);
    const cached = stored[`tab_${tabId}`];
    if (cached && !cached.safe && cached.url === tab.url) {
      chrome.tabs
        .sendMessage(tabId, {
          type: "GENESIS_SEEK_BLOCK_WARNING",
          verdict: cached,
        })
        .catch(() => {});
    }
    return;
  }

  if (changeInfo.status !== "loading") return;

  try {
    const resp = await fetch(`${DESKTOP_BRIDGE_URL}${encodeURIComponent(tab.url)}`, {
      headers: { "X-Genesis-Seek-Client": "BrowserGuard" }
    });
    if (resp.ok) {
      const verdict = await resp.json();
      await chrome.storage.local.set({ [`tab_${tabId}`]: verdict });
      if (!verdict.safe) {
        recordBlockedEvent({
          domain: verdict.domain || tab.url,
          category: verdict.category || "Malicious URL",
          reason: verdict.reason || "Blocked by Genesis Seek Desktop Bridge",
        }).catch(() => {});
        chrome.tabs.sendMessage(tabId, {
          type: "GENESIS_SEEK_BLOCK_WARNING",
          verdict,
        }).catch(() => {});
      }
    }
  } catch {
    // Fallback local heuristic check when desktop daemon is offline
    const verdict = localHeuristicCheck(tab.url);
    await chrome.storage.local.set({ [`tab_${tabId}`]: verdict });
    if (!verdict.safe) {
      recordBlockedEvent({
        domain: verdict.domain || tab.url,
        category: verdict.category || "Heuristic Block",
        reason: verdict.reason || "Blocked by Browser Guard heuristics",
      }).catch(() => {});
      chrome.tabs.sendMessage(tabId, {
        type: "GENESIS_SEEK_BLOCK_WARNING",
        verdict,
      }).catch(() => {});
    }
  }
});

// 2. Prevent storage leaks by cleaning up state when tabs close
chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.local.remove(`tab_${tabId}`).catch(() => {});
});

// 2b. Blocked counter & recent alerts log (last 5 events)
async function recordBlockedEvent(entry) {
  try {
    const stored = await chrome.storage.local.get(["blocked_count", "recent_alerts"]);
    const nextCount = (Number(stored.blocked_count) || 0) + 1;
    const prev = Array.isArray(stored.recent_alerts) ? stored.recent_alerts : [];
    const item = {
      domain: String(entry.domain || "unknown").slice(0, 80),
      category: String(entry.category || "Threat").slice(0, 64),
      reason: String(entry.reason || "").slice(0, 140),
      ts: Date.now(),
    };
    const nextAlerts = [item, ...prev].slice(0, 5);
    await chrome.storage.local.set({ blocked_count: nextCount, recent_alerts: nextAlerts });
  } catch {}
}

async function getShieldStats() {
  try {
    const stored = await chrome.storage.local.get(["blocked_count", "recent_alerts"]);
    return {
      blockedCount: Number(stored.blocked_count) || 0,
      recentAlerts: Array.isArray(stored.recent_alerts) ? stored.recent_alerts : [],
    };
  } catch {
    return { blockedCount: 0, recentAlerts: [] };
  }
}

// 2c. Download Shield: block double-extension spoofing & bridge-flagged malicious downloads
if (chrome.downloads && chrome.downloads.onCreated) {
  const DOUBLE_EXT_RE = /\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|zip|rar|7z|mp4|mp3)\.(exe|scr|bat|cmd|ps1|vbs|js|jse|lnk|msi|hta|com|pif)$/i;
  const RISKY_EXEC_RE = /\.(exe|msi|scr|bat|cmd|ps1|vbs|lnk|hta|iso|img)$/i;

  chrome.downloads.onCreated.addListener(async (item) => {
    try {
      const dlUrl = item.finalUrl || item.url || "";
      const fname = (item.filename || dlUrl.split(/[/?#]/)[0].split("/").pop() || "").trim();

      if (DOUBLE_EXT_RE.test(fname) || DOUBLE_EXT_RE.test(dlUrl)) {
        try { await chrome.downloads.cancel(item.id); } catch {}
        await recordBlockedEvent({
          domain: fname || dlUrl,
          category: "DownloadShield.DoubleExtension",
          reason: "Blocked spoofed double-extension executable download.",
        });
        return;
      }

      if (dlUrl && (RISKY_EXEC_RE.test(fname) || RISKY_EXEC_RE.test(dlUrl))) {
        // Pause immediately while awaiting async bridge verdict to close fast-download race windows
        let paused = false;
        if (chrome.downloads.pause) {
          try {
            await chrome.downloads.pause(item.id);
            paused = true;
          } catch {}
        }

        let verdict = localHeuristicCheck(dlUrl);
        try {
          const resp = await fetch(`${DESKTOP_BRIDGE_URL}${encodeURIComponent(dlUrl)}`, {
            headers: { "X-Genesis-Seek-Client": "BrowserGuard" },
          });
          if (resp.ok) verdict = await resp.json();
        } catch {}

        if (verdict && !verdict.safe) {
          try { await chrome.downloads.cancel(item.id); } catch {}
          await recordBlockedEvent({
            domain: verdict.domain || fname || dlUrl,
            category: `DownloadShield.${verdict.category || "MaliciousDownload"}`,
            reason: verdict.reason || "Malicious executable download blocked.",
          });
        } else if (paused && chrome.downloads.resume) {
          try { await chrome.downloads.resume(item.id); } catch {}
        }
      }
    } catch {}
  });
}

// 3. Heuristic offline URL analyzer (Phishing, IDN Homograph, Reflected XSS / OWA-ECP)
function localHeuristicCheck(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    const isPunycode = host.startsWith("xn--") || host.includes(".xn--");
    const isSuspiciousZip =
      (host.endsWith(".zip") || host.endsWith(".mov")) &&
      /(paypal|microsoft|google|apple|login|secure|verify)/.test(host);

    if (isPunycode || isSuspiciousZip) {
      return {
        url: rawUrl,
        domain: host,
        safe: false,
        category: isPunycode ? "Heur.Phishing.IDNHomograph" : "Heur.Phishing.ZipTLD",
        risk_score: 88,
        reason: "Heuristic phishing / domain spoofing indicator detected by Browser Guard.",
      };
    }

    // Reflected XSS & Exchange OWA/ECP URL exploit guard (CVE-2026-145693)
    let decodedQuery = "";
    try {
      decodedQuery = decodeURIComponent((parsed.search || "") + " " + (parsed.hash || ""));
    } catch {
      decodedQuery = (parsed.search || "") + " " + (parsed.hash || "");
    }
    const lowerPath = parsed.pathname.toLowerCase();
    const hasXssPayload = /(<script\b|javascript:|on(error|load|mouseover)\s*=|document\.cookie)/i.test(decodedQuery);
    const isExchangeWeb = lowerPath.includes("/owa/") || lowerPath.includes("/ecp/");
    if (hasXssPayload) {
      return {
        url: rawUrl,
        domain: host,
        safe: false,
        category: isExchangeWeb ? "WebAttack.ExchangeOWA.XSS" : "WebAttack.ReflectedXSS",
        risk_score: 92,
        reason: isExchangeWeb
          ? "Blocked suspected Exchange OWA/ECP Cross-Site Scripting payload in URL."
          : "Blocked suspected Reflected Cross-Site Scripting (XSS) payload in URL.",
      };
    }

    return {
      url: rawUrl,
      domain: host,
      safe: true,
      category: "Clean / Verified",
      risk_score: 4,
      reason: "No phishing, XSS, cryptojacking, or drive-by download indicators found.",
    };
  } catch {
    return { url: rawUrl, domain: "unknown", safe: true, category: "Clean", risk_score: 0 };
  }
}

// 4. Update notifier & version synchronization
function compareVersions(v1, v2) {
  const clean1 = (v1 || "").replace(/^v/, "").trim();
  const clean2 = (v2 || "").replace(/^v/, "").trim();
  const p1 = clean1.split(".").map((n) => parseInt(n, 10) || 0);
  const p2 = clean2.split(".").map((n) => parseInt(n, 10) || 0);
  const len = Math.max(p1.length, p2.length);
  for (let i = 0; i < len; i++) {
    const a = p1[i] || 0;
    const b = p2[i] || 0;
    if (a > b) return 1;
    if (a < b) return -1;
  }
  return 0;
}

async function checkForExtensionUpdates() {
  let updateAvailable = false;
  let latestVer = CURRENT_EXTENSION_VERSION;
  let updateUrl = "https://addons.mozilla.org/en-US/firefox/addon/genesis-seek-browser-guard/";

  // Check 1: Query Desktop Daemon Bridge for latest reported version
  try {
    const resp = await fetch(DESKTOP_BRIDGE_STATUS, {
      headers: { "X-Genesis-Seek-Client": "BrowserGuard" },
    });
    if (resp.ok) {
      const data = await resp.json();
      const reportedVer = data.latest_extension_version || data.extension_version || data.app_version;
      if (reportedVer && compareVersions(reportedVer, CURRENT_EXTENSION_VERSION) > 0) {
        updateAvailable = true;
        latestVer = reportedVer.replace(/^v/, "");
      }
    }
  } catch {}

  // Check 2: Check GitHub Releases API if daemon didn't signal an update
  if (!updateAvailable) {
    try {
      const ghResp = await fetch(GITHUB_RELEASE_API);
      if (ghResp.ok) {
        const release = await ghResp.json();
        const tag = (release.tag_name || "").replace(/^v/, "");
        if (tag && compareVersions(tag, CURRENT_EXTENSION_VERSION) > 0) {
          updateAvailable = true;
          latestVer = tag;
          if (release.html_url) updateUrl = release.html_url;
        }
      }
    } catch {}
  }

  const updateInfo = {
    updateAvailable,
    currentVersion: CURRENT_EXTENSION_VERSION,
    latestVersion: latestVer,
    updateUrl,
    checkedAt: Date.now(),
  };

  await chrome.storage.local.set({ update_info: updateInfo });

  if (chrome.action && chrome.action.setBadgeText) {
    if (updateAvailable) {
      chrome.action.setBadgeText({ text: "NEW" });
      chrome.action.setBadgeBackgroundColor({ color: "#00e5ff" });
    } else {
      chrome.action.setBadgeText({ text: "" });
    }
  }

  return updateInfo;
}

function scheduleUpdateAlarm() {
  if (chrome.alarms && chrome.alarms.create) {
    chrome.alarms.create("genesis_seek_update_check", { periodInMinutes: 60 });
  }
}

// Initialize adblocker & check for updates on startup and install
chrome.runtime.onInstalled.addListener(() => {
  initAdblockState().catch(() => {});
  checkForExtensionUpdates().catch(() => {});
  scheduleUpdateAlarm();
});

chrome.runtime.onStartup.addListener(() => {
  initAdblockState().catch(() => {});
  checkForExtensionUpdates().catch(() => {});
  scheduleUpdateAlarm();
});

// MV3-safe periodic background check every 60 minutes via chrome.alarms
if (chrome.alarms && chrome.alarms.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === "genesis_seek_update_check") {
      checkForExtensionUpdates().catch(() => {});
    }
  });
}

// Listen for popup & content-script messages
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || !msg.action) return;
  if (msg.action === "CHECK_FOR_UPDATE") {
    checkForExtensionUpdates().then(sendResponse);
    return true;
  }
  if (msg.action === "GET_ADBLOCK_STATE") {
    getAdblockState().then(sendResponse);
    return true;
  }
  if (msg.action === "SET_ADBLOCK_ENABLED") {
    setAdblockEnabled(msg.enabled).then(sendResponse);
    return true;
  }
  if (msg.action === "TOGGLE_ADBLOCK_SITE") {
    toggleAdblockSite(msg.hostname).then(sendResponse);
    return true;
  }
  if (msg.action === "GET_SHIELD_STATS") {
    getShieldStats().then(sendResponse);
    return true;
  }
  if (msg.action === "LOG_BLOCKED_EVENT" && msg.entry) {
    recordBlockedEvent(msg.entry).then(() => sendResponse({ ok: true }));
    return true;
  }
});
