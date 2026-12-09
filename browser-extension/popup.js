(async function () {
  const THEME_KEY = "genesis_seek_theme";
  const toggleBtn = document.getElementById("popup-theme-toggle");

  function setPopupTheme(theme) {
    const mode = theme === "cream" ? "cream" : "night";
    document.documentElement.setAttribute("data-theme", mode);
    toggleBtn.textContent = mode === "cream" ? "🌙 Night" : "☀️ Cream";
    try {
      localStorage.setItem(THEME_KEY, mode);
    } catch (e) {}
    if (chrome && chrome.storage && chrome.storage.local) {
      chrome.storage.local.set({ [THEME_KEY]: mode });
    }
  }

  // Restore saved theme from localStorage or chrome.storage.local
  const initialLocal = localStorage.getItem(THEME_KEY);
  if (initialLocal) {
    setPopupTheme(initialLocal);
  } else if (chrome && chrome.storage && chrome.storage.local) {
    const storedTheme = await chrome.storage.local.get(THEME_KEY);
    if (storedTheme[THEME_KEY]) setPopupTheme(storedTheme[THEME_KEY]);
  }

  toggleBtn.addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme") || "night";
    setPopupTheme(current === "night" ? "cream" : "night");
  });

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const domainEl = document.getElementById("current-domain");
  const badgeEl = document.getElementById("verdict-badge");
  const reasonEl = document.getElementById("verdict-reason");
  const bridgeEl = document.getElementById("bridge-status");

  let currentHost = "";
  if (tab && tab.url) {
    try {
      const u = new URL(tab.url);
      currentHost = (u.hostname || "").toLowerCase();
      domainEl.textContent = u.hostname || tab.url;
    } catch {
      domainEl.textContent = tab.url;
    }

    const stored = await chrome.storage.local.get(`tab_${tab.id}`);
    const verdict = stored[`tab_${tab.id}`];
    if (verdict) {
      badgeEl.textContent = verdict.safe
        ? `SAFE (${verdict.category})`
        : `BLOCKED: ${verdict.category}`;
      badgeEl.className = `badge ${verdict.safe ? "safe" : "danger"}`;
      reasonEl.textContent = verdict.reason;
    }
  }

  // Ad & Tracker Blocker controls
  const adblockToggle = document.getElementById("toggle-adblock");
  const adblockStatusEl = document.getElementById("adblock-status-text");
  const pauseSiteBtn = document.getElementById("btn-pause-site");

  function renderAdblockUi(state) {
    if (!state) return;
    const enabled = Boolean(state.enabled);
    const pausedSites = Array.isArray(state.pausedSites) ? state.pausedSites : [];
    const sitePaused = currentHost && pausedSites.includes(currentHost);

    if (adblockToggle) adblockToggle.checked = enabled;

    if (adblockStatusEl) {
      if (!enabled) {
        adblockStatusEl.textContent = "Disabled • Ads & trackers allowed";
        adblockStatusEl.style.color = "var(--warn)";
      } else if (sitePaused) {
        adblockStatusEl.textContent = `Paused on ${currentHost}`;
        adblockStatusEl.style.color = "var(--warn)";
      } else {
        adblockStatusEl.textContent = "Active • Blocking 40 ad/tracker networks + banners";
        adblockStatusEl.style.color = "var(--ok)";
      }
    }

    if (pauseSiteBtn) {
      if (currentHost && enabled) {
        pauseSiteBtn.style.display = "block";
        pauseSiteBtn.textContent = sitePaused
          ? `Resume Ad Blocker on ${currentHost}`
          : `Pause Ad Blocker on ${currentHost}`;
        pauseSiteBtn.className = sitePaused ? "site-pause-btn paused" : "site-pause-btn";
      } else {
        pauseSiteBtn.style.display = "none";
      }
    }
  }

  try {
    chrome.runtime.sendMessage({ action: "GET_ADBLOCK_STATE" }, (res) => {
      if (res) renderAdblockUi(res);
    });
  } catch {}

  if (adblockToggle) {
    adblockToggle.addEventListener("change", () => {
      chrome.runtime.sendMessage(
        { action: "SET_ADBLOCK_ENABLED", enabled: adblockToggle.checked },
        (res) => {
          if (res) renderAdblockUi(res);
        }
      );
    });
  }

  if (pauseSiteBtn) {
    pauseSiteBtn.addEventListener("click", () => {
      if (!currentHost) return;
      chrome.runtime.sendMessage(
        { action: "TOGGLE_ADBLOCK_SITE", hostname: currentHost },
        (res) => {
          if (res) renderAdblockUi(res);
        }
      );
    });
  }

  try {
    const r = await fetch("http://127.0.0.1:49152/status", {
      headers: { "X-Genesis-Seek-Client": "BrowserGuard" }
    });
    if (r.ok) {
      bridgeEl.textContent = "Connected (127.0.0.1:49152)";
      bridgeEl.style.color = "var(--ok)";
    }
  } catch {
    bridgeEl.textContent = "Standalone Heuristics Mode";
  }

  // Populate extension version dynamically from manifest.json
  const extVerEl = document.getElementById("ext-version");
  if (extVerEl && chrome.runtime && chrome.runtime.getManifest) {
    extVerEl.textContent = `v${chrome.runtime.getManifest().version}`;
  }

  // Populate blocked threat counter & recent alerts log (last 5 events)
  try {
    const blockedCountEl = document.getElementById("blocked-count");
    const alertsListEl = document.getElementById("recent-alerts-list");
    chrome.runtime.sendMessage({ action: "GET_SHIELD_STATS" }, (stats) => {
      if (!stats) return;
      if (blockedCountEl) {
        blockedCountEl.textContent = String(stats.blockedCount || 0);
      }
      if (alertsListEl && Array.isArray(stats.recentAlerts) && stats.recentAlerts.length > 0) {
        alertsListEl.textContent = "";
        stats.recentAlerts.slice(0, 5).forEach((item) => {
          const row = document.createElement("div");
          row.style.cssText = "margin-bottom:4px;line-height:1.3;";
          const cat = document.createElement("strong");
          cat.style.color = "var(--danger, #f87171)";
          cat.textContent = item.category || "Blocked";
          const dom = document.createElement("span");
          dom.textContent = ` • ${item.domain || ""}`;
          row.appendChild(cat);
          row.appendChild(dom);
          alertsListEl.appendChild(row);
        });
        alertsListEl.style.display = "block";
      }
    });
  } catch {}

  // Handle update banner
  const updateBanner = document.getElementById("update-banner");
  const updateVerLabel = document.getElementById("update-ver-label");
  const updateLink = document.getElementById("update-link");
  const updateDismiss = document.getElementById("dismiss-update-btn");
  const manualCheck = document.getElementById("manual-update-check");

  function applyUpdateInfo(info) {
    if (info && info.updateAvailable) {
      updateVerLabel.textContent = `v${info.latestVersion}`;
      if (info.updateUrl) {
        updateLink.href = info.updateUrl;
      }
      updateBanner.style.display = "block";
    } else {
      updateBanner.style.display = "none";
    }
  }

  // 1. Read stored update status
  try {
    const storedUpdate = await chrome.storage.local.get("update_info");
    if (storedUpdate && storedUpdate.update_info) {
      applyUpdateInfo(storedUpdate.update_info);
    }
  } catch {}

  // 2. Dismiss button
  if (updateDismiss) {
    updateDismiss.addEventListener("click", () => {
      updateBanner.style.display = "none";
    });
  }

  // 3. Manual update check link
  if (manualCheck) {
    manualCheck.addEventListener("click", (e) => {
      e.preventDefault();
      manualCheck.textContent = "Checking...";
      chrome.runtime.sendMessage({ action: "CHECK_FOR_UPDATE" }, (res) => {
        manualCheck.textContent = "Check Update";
        if (res) {
          applyUpdateInfo(res);
          if (!res.updateAvailable) {
            manualCheck.textContent = "Up to date ✓";
            setTimeout(() => { manualCheck.textContent = "Check Update"; }, 3000);
          }
        }
      });
    });
  }
})();
