// Genesis Seek — Frontend Controller (Tauri Native IPC + Persistent Theme Memory + Browser Fallback)

const THEME_STORAGE_KEY = "genesis_seek_theme";

function safeGetStorage(key) {
  try {
    return localStorage.getItem(key);
  } catch (e) {
    return null;
  }
}

function safeSetStorage(key, val) {
  try {
    localStorage.setItem(key, val);
  } catch (e) {}
}

// Local state for standalone preview mode if Tauri runtime isn't active
const fallbackState = {
  theme: safeGetStorage(THEME_STORAGE_KEY) || "night",
  shields: {
    real_time_file_guard: true,
    web_browser_guard: true,
    ransomware_canary_guard: true,
    exploit_process_guard: true,
    auto_quarantine_realtime: true,
    shield_mode: "Kernel Pre-Exec (fanotify)",
    last_intel_sync: new Date().toISOString(),
    encrypted_quarantine: true,
  },
  feedStatus: {
    version: "2026.10.25.01",
    total_hash_signatures: 148520,
    total_web_indicators: 64290,
    yara_heuristic_rules: 412,
    last_synced: new Date().toISOString(),
    last_intel_sync: new Date().toISOString(),
    shield_mode: "Kernel Pre-Exec (fanotify)",
    encrypted_quarantine: true,
    feed_sources: [
      "Genesis Seek Core Signatures (SQLite)",
      "Abuse.ch MalwareBazaar SHA-256 Stream",
      "Abuse.ch URLhaus & PhishStats Tracker",
      "Community YARA-X Rules (Hot-Reloaded)",
    ],
  },
  scannedTotal: 1420,
  threatsNeutralized: 0,
  webBlocks: 2,
  detections: [],
  quarantine: [],
  events: [
    {
      timestamp: new Date().toISOString(),
      module: "File Guard",
      severity: "Info",
      title: "Real-Time File System Watcher Armed",
      target: "Downloads, Desktop, Temp",
      action_taken: "Monitoring",
    },
    {
      timestamp: new Date().toISOString(),
      module: "Ransomware Shield",
      severity: "Info",
      title: "Canary Tripwire Decoys Active",
      target: "Volume Shadow & Canary Guard",
      action_taken: "Protected",
    },
    {
      timestamp: new Date().toISOString(),
      module: "Browser Guard",
      severity: "High",
      title: "Blocked Phishing Domain (Typosquat)",
      target: "https://paypa1-security-verify.com",
      action_taken: "Connection Blocked",
    },
  ],
  kernelAudit: {
    is_linux: true,
    kernel_release: "Linux Kernel",
    mptcp_supported: true,
    mptcp_enabled: true,
    vulnerability_status: "Exposed (KSPP Sysctl & MPTCP Surface Open)",
    severity: "Critical",
    advisory_title: "Linux Kernel KSPP & MPTCP Surface Exposed (CVE-2024-1086 / CVE-2023-4911)",
    advisory_details: "Multipath TCP or unprivileged eBPF/pointer sysctl settings are open (net.mptcp.enabled = 1). Enforce KSPP hardening to disable MPTCP, restrict kernel pointers (kptr_restrict=2), and lock unprivileged BPF.",
    mitigation_command: "sysctl -w net.mptcp.enabled=0",
    can_mitigate: true,
  },
};

function escapeHtml(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function invokeBackend(cmd, args = {}) {
  if (
    window.__TAURI__ &&
    window.__TAURI__.core &&
    typeof window.__TAURI__.core.invoke === "function"
  ) {
    return await window.__TAURI__.core.invoke(cmd, args);
  }
  return simulateBackend(cmd, args);
}

function simulateBackend(cmd, args) {
  switch (cmd) {
    case "get_user_preferences":
      return { theme: safeGetStorage(THEME_STORAGE_KEY) || fallbackState.theme || "night" };
    case "save_user_theme":
      fallbackState.theme = args.theme;
      safeSetStorage(THEME_STORAGE_KEY, args.theme);
      return { theme: args.theme };
    case "get_shield_state":
      return { ...fallbackState.shields };
    case "update_shield_state":
      fallbackState.shields = { ...args.newState };
      return fallbackState.shields;
    case "create_eicar_test_file": {
      const sample = {
        id: "det-" + Date.now(),
        file_path: "/home/user/Downloads/genesis_seek_eicar_test.txt",
        threat_name: "EICAR-Standard-AV-Test-Signature",
        category: "Test.Signature",
        severity: "High",
        sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        entropy: 5.18,
        detection_engine: "Signature Engine (SHA-256) + YARA",
        detected_at: new Date().toISOString(),
        description: "Standard EICAR antivirus verification test signature.",
      };
      fallbackState.detections.unshift(sample);
      fallbackState.events.unshift({
        timestamp: new Date().toISOString(),
        module: "File Guard",
        severity: "High",
        title: "EICAR Test Signature Created & Flagged",
        target: sample.file_path,
        action_taken: "Flagged for Quarantine",
      });
      return sample.file_path;
    }
    case "run_threat_scan": {
      const count = args.scanType === "quick" ? 642 : 2910;
      fallbackState.scannedTotal += count;
      fallbackState.events.unshift({
        timestamp: new Date().toISOString(),
        module: "File Guard",
        severity: fallbackState.detections.length ? "High" : "Info",
        title: `${args.scanType.toUpperCase()} Scan Completed (${count} files)`,
        target: `${fallbackState.detections.length} detection(s)`,
        action_taken: fallbackState.detections.length ? "Action Required" : "Clean",
      });
      return {
        scan_id: "scan-" + Date.now(),
        scan_type: args.scanType,
        scanned_files: count,
        skipped_files: 4,
        duration_ms: 380,
        detections: [...fallbackState.detections],
        completed_at: new Date().toISOString(),
      };
    }
    case "quarantine_threat": {
      fallbackState.detections = fallbackState.detections.filter(
        (d) => d.file_path !== args.filePath
      );
      const qItem = {
        id: "q-" + Date.now(),
        original_path: args.filePath,
        vault_file_name: `${Date.now()}.gsvault`,
        threat_name: args.threatName,
        severity: args.severity,
        sha256: args.sha256,
        file_size: 68,
        quarantined_at: new Date().toISOString(),
      };
      fallbackState.quarantine.unshift(qItem);
      fallbackState.threatsNeutralized += 1;
      fallbackState.events.unshift({
        timestamp: new Date().toISOString(),
        module: "Quarantine Vault",
        severity: args.severity,
        title: `Threat Isolated: ${args.threatName}`,
        target: args.filePath,
        action_taken: "XOR Encrypted in Vault",
      });
      return qItem;
    }
    case "get_quarantine_list":
      return [...fallbackState.quarantine];
    case "restore_from_quarantine": {
      const idx = fallbackState.quarantine.findIndex((q) => q.id === args.id);
      if (idx !== -1) {
        const item = fallbackState.quarantine.splice(idx, 1)[0];
        return item.original_path;
      }
      return "";
    }
    case "delete_from_quarantine": {
      fallbackState.quarantine = fallbackState.quarantine.filter((q) => q.id !== args.id);
      return null;
    }
    case "check_url_reputation": {
      const u = (args.url || "").toLowerCase();
      const bad =
        u.includes("paypa1") ||
        u.includes("coinhive") ||
        u.includes("urlhaus") ||
        u.includes("xn--") ||
        u.endsWith(".exe") ||
        u.endsWith(".zip");
      if (bad) {
        fallbackState.webBlocks += 1;
        fallbackState.events.unshift({
          timestamp: new Date().toISOString(),
          module: "Browser Guard",
          severity: "High",
          title: "Browser Guard Blocked Malicious URL",
          target: args.url,
          action_taken: "Blocked",
        });
      }
      return {
        url: args.url,
        domain: args.url.replace(/^https?:\/\//, "").split("/")[0],
        safe: !bad,
        category: bad ? "Heur.BrowserGuard.Threat" : "Clean / Verified",
        risk_score: bad ? 95 : 3,
        reason: bad
          ? "Phishing, homograph, URLhaus feed, cryptojacking, or raw-IP binary signature matched."
          : "Domain verified clean with no phishing or malware indicators.",
      };
    }
    case "get_feed_status":
      return { ...fallbackState.feedStatus };
    case "audit_linux_kernel_mptcp":
      return { ...fallbackState.kernelAudit };
    case "harden_linux_kernel_mptcp": {
      const disable = args.disableMptcp !== false;
      fallbackState.kernelAudit.mptcp_enabled = !disable;
      fallbackState.kernelAudit.severity = disable ? "Safe" : "Critical";
      fallbackState.kernelAudit.vulnerability_status = disable
        ? "Hardened & Protected (MPTCP & KSPP Sysctls Active)"
        : "Exposed (KSPP Sysctl & MPTCP Surface Open)";
      fallbackState.kernelAudit.advisory_title = disable
        ? "Linux Kernel Hardened: MPTCP & KSPP Shields Applied"
        : "Linux Kernel KSPP & MPTCP Surface Exposed (CVE-2024-1086 / CVE-2023-4911)";
      fallbackState.kernelAudit.advisory_details = disable
        ? "Multipath TCP is disabled (net.mptcp.enabled = 0) and KSPP sysctl shields are enforced."
        : "Multipath TCP or unprivileged eBPF sysctls are open (net.mptcp.enabled = 1).";
      return { ...fallbackState.kernelAudit };
    }
    case "sync_threat_feeds":
    case "sync_threat_intelligence": {
      fallbackState.feedStatus.total_hash_signatures += 184;
      fallbackState.feedStatus.total_web_indicators += 95;
      fallbackState.feedStatus.yara_heuristic_rules += 4;
      fallbackState.feedStatus.version =
        "2026.10.25." + Math.floor(10 + Math.random() * 89);
      const nowIso = new Date().toISOString();
      fallbackState.feedStatus.last_synced = nowIso;
      fallbackState.feedStatus.last_intel_sync = nowIso;
      fallbackState.events.unshift({
        timestamp: nowIso,
        module: "Threat Intel",
        severity: "Info",
        title: `Threat Feeds, SQLite DB & YARA Rules Synced (v${fallbackState.feedStatus.version})`,
        target: "Abuse.ch MalwareBazaar, URLhaus, PhishStats & Community YARA",
        action_taken: "Updated",
      });
      return { ...fallbackState.feedStatus };
    }
    case "get_network_connections":
      return [
        {
          protocol: "TCPv4",
          local_address: "127.0.0.1:49152",
          remote_address: "0.0.0.0:0",
          remote_port: 0,
          state: "LISTEN",
          risk_level: "Safe",
          reason: "Genesis Seek Browser Guard Local Loopback Bridge",
        },
        {
          protocol: "TCPv4",
          local_address: "192.168.1.24:51842",
          remote_address: "140.82.112.4:443",
          remote_port: 443,
          state: "ESTABLISHED",
          risk_level: "Safe",
          reason: "Standard HTTPS outbound socket",
        },
      ];
    case "get_processes_and_risks":
      return [
        {
          pid: 1042,
          name: "genesis-seek-engine",
          exe_path: "/usr/local/bin/genesis-seek",
          cmd_line: "genesis-seek --daemon",
          cpu_usage: 0.4,
          memory_mb: 14,
          risk_level: "Safe",
          risk_reason: "Signed Genesis Seek Core Service",
        },
        {
          pid: 2819,
          name: "browser-renderer",
          exe_path: "/usr/lib/chromium/chromium",
          cmd_line: "chromium --type=renderer",
          cpu_usage: 3.1,
          memory_mb: 245,
          risk_level: "Safe",
          risk_reason: "Normal process behavior",
        },
      ];
    case "get_persistence_items":
      return [
        {
          location_type: "Shell Profile Hook",
          name: ".bashrc",
          path: "~/.bashrc",
          command_or_detail: "No anomalous network or LD_PRELOAD hooks found",
          status: "Verified",
        },
        {
          location_type: "User Autostart (.desktop)",
          name: "genesis-seek-tray.desktop",
          path: "~/.config/autostart/genesis-seek-tray.desktop",
          command_or_detail: "Exec=/usr/bin/genesis-seek --minimized",
          status: "Verified",
        },
      ];
    case "get_detected_browsers":
      return [
        {
          id: "chrome",
          name: "Google Chrome",
          installed: true,
          binary_path: "/usr/bin/google-chrome",
          extension_dir: "~/.config/genesis-seek/browser-extension",
        },
        {
          id: "brave",
          name: "Brave Browser",
          installed: true,
          binary_path: "/usr/bin/brave-browser",
          extension_dir: "~/.config/genesis-seek/browser-extension",
        },
        {
          id: "edge",
          name: "Microsoft Edge",
          installed: false,
          binary_path: "",
          extension_dir: "~/.config/genesis-seek/browser-extension",
        },
        {
          id: "firefox",
          name: "Mozilla Firefox",
          installed: true,
          binary_path: "/usr/bin/firefox",
          extension_dir: "~/.config/genesis-seek/browser-extension",
        },
      ];
    case "install_browser_guard_extension": {
      const extDir = "~/.config/genesis-seek/browser-extension";
      fallbackState.events.unshift({
        timestamp: new Date().toISOString(),
        module: "Browser Guard",
        severity: "Info",
        title: `Browser Guard Extension Installed (${args.browserId.toUpperCase()})`,
        target: extDir,
        action_taken: "Extension Ready",
      });
      return {
        browser_name: args.browserId.toUpperCase(),
        success: true,
        extension_path: extDir,
        method_used: "Direct Browser Launch (--load-extension) & Staged Package",
        message: `Genesis Seek Browser Guard is ready for ${args.browserId.toUpperCase()}!\n\nExtension Path: ${extDir}`,
      };
    }
    case "open_browser_extension_folder":
      return "~/.config/genesis-seek/browser-extension";
    case "get_live_memory_usage":
      return { pid: 86151, rss_mb: 174.2, private_mb: 44.8 };
    case "get_virustotal_status":
      return {
        configured: Boolean(fallbackState.vtConfigured),
        masked_key: fallbackState.vtConfigured ? "vt••••demo" : "Not Configured",
        source: fallbackState.vtConfigured ? "Browser Preview" : "None",
        auto_check_suspicious: Boolean(fallbackState.vtAutoCheck),
      };
    case "save_virustotal_config":
      if (args.apiKey && args.apiKey.trim()) {
        fallbackState.vtConfigured = true;
      }
      fallbackState.vtAutoCheck = Boolean(args.autoCheckSuspicious);
      return simulateBackend("get_virustotal_status", {});
    case "clear_virustotal_key":
      fallbackState.vtConfigured = false;
      return simulateBackend("get_virustotal_status", {});
    case "virustotal_lookup": {
      const t = (args.target || "").toLowerCase();
      const isMal = t.startsWith("275a021b") || t.startsWith("ed01ebfb");
      return {
        query_type: t.includes(".") ? "domain" : "file_hash",
        target: args.target,
        indicator: args.target,
        found_in_vt: true,
        malicious: isMal ? 64 : 0,
        suspicious: isMal ? 2 : 0,
        undetected: isMal ? 4 : 68,
        harmless: isMal ? 0 : 2,
        total_engines: 70,
        verdict: isMal ? "Malicious" : "Clean",
        threat_label: isMal ? "EICAR / Known Malware Signature" : "Clean / Harmless",
        flagged_engines: isMal
          ? ["Microsoft: VirTool:Win32/EICAR_Test_File", "Kaspersky: EICAR-Test-File", "BitDefender: EICAR-Test-File (not a virus)"]
          : [],
        permalink: `https://www.virustotal.com/gui/search/${encodeURIComponent(args.target)}`,
      };
    }
    case "get_security_events":
      return [...fallbackState.events];
    default:
      return null;
  }
}

// Persistent Theme Application (Obsidian Night vs Warm Cream Light)
async function applyTheme(theme, persist = true) {
  const chosen = theme === "cream" ? "cream" : "night";
  document.documentElement.setAttribute("data-theme", chosen);

  // Swap vector crest logos to match Night or Cream Light palette
  const logoSrc = chosen === "cream" ? "assets/logo-mark-cream.svg" : "assets/logo-mark.svg";
  const sidebarLogo = document.getElementById("brand-logo-img");
  const heroLogo = document.getElementById("hero-crest-img");
  if (sidebarLogo) sidebarLogo.src = logoSrc;
  if (heroLogo) heroLogo.src = logoSrc;

  // Update active state on theme switcher buttons
  document.querySelectorAll(".theme-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.setTheme === chosen);
  });

  // Always save to localStorage for instant pre-paint restore AND to Rust disk preferences
  try {
    localStorage.setItem(THEME_STORAGE_KEY, chosen);
  } catch (e) {}

  if (persist) {
    try {
      await invokeBackend("save_user_theme", { theme: chosen });
    } catch (e) {}
  }
}

document.querySelectorAll(".theme-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    applyTheme(btn.dataset.setTheme, true);
  });
});

// Tab Navigation (supports inline onclick, delegated nav-menu clicks, and programmatic switchTab)
window.onTabActivated = function (tabName) {
  if (tabName === "network-intel") {
    refreshNetworkAndFeeds();
    refreshKernelAudit();
  }
  if (tabName === "processes") refreshProcessesAndPersistence();
  if (tabName === "quarantine") refreshQuarantine();
  if (tabName === "system-audit") refreshSystemAudit();
  if (tabName === "events" || tabName === "dashboard") refreshEvents();
  if (tabName === "browser-guard") renderBrowserExtensionInstaller();
};

window.switchTab = function (tabName) {
  if (!tabName) return;
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tabName}`);
  });
  if (typeof window.onTabActivated === "function") {
    try {
      window.onTabActivated(tabName);
    } catch (err) {
      console.warn("Tab activation refresh error:", err);
    }
  }
};

const navMenuEl = document.getElementById("sidebar-nav-menu") || document.querySelector(".nav-menu");
if (navMenuEl) {
  navMenuEl.addEventListener("click", (e) => {
    const btn = e.target.closest(".nav-item");
    if (btn && btn.dataset.tab) {
      window.switchTab(btn.dataset.tab);
    }
  });
}

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    if (btn.dataset.tab) {
      window.switchTab(btn.dataset.tab);
    }
  });
});

function formatTime(iso) {
  try {
    return new Date(iso).toLocaleTimeString();
  } catch {
    return iso;
  }
}

// Shield Integrity Calculation (Each of the 4 layers = 25% of total 100% protection)
function syncExtAutoloadBadge(enabled) {
  const badge = document.getElementById("status-ext-autoload");
  if (badge) {
    badge.textContent = enabled ? "AUTO-LOAD ON" : "MANUAL ONLY";
    badge.className = "sev-badge " + (enabled ? "sev-Safe" : "sev-Medium");
  }
}

async function syncShieldToggles() {
  const autoLoadEl = document.getElementById("toggle-ext-autoload");
  const autoLoadEnabled = autoLoadEl ? Boolean(autoLoadEl.checked) : true;
  syncExtAutoloadBadge(autoLoadEnabled);

  const newState = {
    real_time_file_guard: Boolean(document.getElementById("toggle-file-guard")?.checked),
    web_browser_guard: Boolean(document.getElementById("toggle-web-guard")?.checked),
    ransomware_canary_guard: Boolean(document.getElementById("toggle-ransomware-guard")?.checked),
    exploit_process_guard: Boolean(document.getElementById("toggle-process-guard")?.checked),
    auto_quarantine_realtime: true,
    browser_extension_autoload: autoLoadEnabled,
  };
  if (typeof window.recalculateProtectionNow === "function") {
    window.recalculateProtectionNow(true);
  }
  await invokeBackend("update_shield_state", { newState });
  await refreshEvents();
}
window.syncShieldToggles = syncShieldToggles;

function updateProtectionRing(state) {
  if (state) {
    const fg = document.getElementById("toggle-file-guard");
    const wg = document.getElementById("toggle-web-guard");
    const rg = document.getElementById("toggle-ransomware-guard");
    const pg = document.getElementById("toggle-process-guard");
    const al = document.getElementById("toggle-ext-autoload");
    if (fg) fg.checked = Boolean(state.real_time_file_guard);
    if (wg) wg.checked = Boolean(state.web_browser_guard);
    if (rg) rg.checked = Boolean(state.ransomware_canary_guard);
    if (pg) pg.checked = Boolean(state.exploit_process_guard);
    if (al && typeof state.browser_extension_autoload === "boolean") {
      al.checked = state.browser_extension_autoload;
      syncExtAutoloadBadge(state.browser_extension_autoload);
    }
    const modeEl = document.getElementById("sidebar-shield-mode");
    if (modeEl && state.shield_mode) {
      modeEl.textContent = state.shield_mode;
      modeEl.className =
        state.shield_mode.includes("fanotify") || state.shield_mode.includes("Suspend")
          ? "text-ok"
          : "text-accent";
    }
    const vaultEl = document.getElementById("sidebar-vault-crypto");
    if (vaultEl && state.encrypted_quarantine !== undefined) {
      vaultEl.textContent = state.encrypted_quarantine
        ? "ChaCha20-Poly1305 (.gvault)"
        : "Standard Vault";
    }
  }
  if (typeof window.recalculateProtectionNow === "function") {
    window.recalculateProtectionNow(true);
  }
}

const minBarBtn = document.getElementById("btn-minimize-bar");
if (minBarBtn) {
  minBarBtn.addEventListener("click", async () => {
    await invokeBackend("minimize_to_bar");
  });
}

// 1-Click GitHub Self-Updater
const updateBtn = document.getElementById("btn-app-update");

async function checkForUpdatesSilent() {
  if (!updateBtn) return;
  try {
    const info = await invokeBackend("check_app_update");
    if (info && info.update_available) {
      updateBtn.textContent = `⬆️ Update to ${info.latest_version}`;
      updateBtn.className = "btn btn-primary";
      updateBtn.title = `New GitHub Release ${info.latest_version} available! Click to auto-install.`;
    } else if (info && info.current_version) {
      updateBtn.textContent = `↻ Update (${info.current_version})`;
    }
  } catch (e) {}
}

if (updateBtn) {
  updateBtn.addEventListener("click", async () => {
    const origText = updateBtn.textContent;
    updateBtn.textContent = "↻ Checking GitHub...";
    updateBtn.disabled = true;
    try {
      const info = await invokeBackend("check_app_update");
      let shouldInstall = false;
      if (info.update_available) {
        // 1-click update: immediately download, verify SHA-256, install, and restart into the new version
        shouldInstall = true;
      } else {
        shouldInstall = confirm(
          `You are already on the latest Genesis Seek (${info.current_version}).\n\nRe-download and reinstall ${info.asset_name} from GitHub anyway?`
        );
      }

      if (shouldInstall) {
        updateBtn.textContent = `⬇️ Installing ${info.latest_version}...`;
        const res = await invokeBackend("install_app_update");
        if (res && res.restarted) {
          updateBtn.textContent = `✅ Restarting into ${res.installed_version}...`;
          return;
        } else if (res && res.message) {
          alert(res.message);
        }
      } else {
        updateBtn.textContent = `↻ Update (${info.current_version})`;
      }
    } catch (err) {
      alert("Update check / install notice:\n" + err);
      updateBtn.textContent = origText;
    } finally {
      updateBtn.disabled = false;
    }
  });
}

const syncRulesBtn = document.getElementById("btn-sync-rules");
if (syncRulesBtn) {
  syncRulesBtn.addEventListener("click", async () => {
    const origText = syncRulesBtn.textContent;
    syncRulesBtn.textContent = "↻ Syncing Rules...";
    syncRulesBtn.disabled = true;
    try {
      const res = await invokeBackend("sync_rule_pack");
      if (res && res.success) {
        syncRulesBtn.textContent = `✅ ${res.sentinel_signatures} CVEs Live`;
        setTimeout(() => { syncRulesBtn.textContent = origText; }, 4000);
      }
    } catch (err) {
      alert("Rule pack sync notice:\n" + err);
      syncRulesBtn.textContent = origText;
    } finally {
      syncRulesBtn.disabled = false;
    }
  });
}

const syncFullCorpusBtn = document.getElementById("btn-sync-full-corpus");
if (syncFullCorpusBtn) {
  syncFullCorpusBtn.addEventListener("click", async () => {
    const origText = syncFullCorpusBtn.textContent;
    syncFullCorpusBtn.textContent = "⬇️ Downloading 1M+ DB...";
    syncFullCorpusBtn.disabled = true;
    try {
      const res = await invokeBackend("sync_full_malware_corpus");
      if (res && res.success) {
        const kCount = Math.round((res.total_sqlite_hashes || 0) / 1000);
        syncFullCorpusBtn.textContent = `✅ ${kCount}k Hashes Offline`;
        alert(res.message);
        setTimeout(() => { syncFullCorpusBtn.textContent = origText; }, 5000);
      }
    } catch (err) {
      alert("Full corpus sync notice:\n" + err);
      syncFullCorpusBtn.textContent = origText;
    } finally {
      syncFullCorpusBtn.disabled = false;
    }
  });
}

// Threat Scanner Actions
async function triggerScan(scanType, customPath = null) {
  window.switchTab("scanner");
  const heading = document.getElementById("scan-status-heading");
  const sub = document.getElementById("scan-summary-sub");
  const pill = document.getElementById("scan-metrics-pill");

  heading.textContent = `Running ${scanType.toUpperCase()} Scan...`;
  sub.textContent = "Inspecting files with SHA-256 signatures, YARA heuristics, and Shannon entropy analysis...";
  pill.textContent = "Scanning...";

  const report = await invokeBackend("run_threat_scan", {
    scanType,
    customPath,
  });

  heading.textContent = `Scan Complete — ${report.detections.length} Threat(s) Found`;
  sub.textContent = `Inspected ${report.scanned_files} files in ${report.duration_ms} ms (${report.skipped_files} skipped)`;
  pill.textContent = `${report.duration_ms} ms`;

  const statScanned = document.getElementById("stat-scanned");
  statScanned.textContent =
    parseInt(statScanned.textContent || "0", 10) + report.scanned_files;

  renderDetections(report.detections);
  refreshEvents();
}

function renderDetections(detections) {
  const tbody = document.getElementById("scan-detections-tbody");
  if (!detections || detections.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No active threats detected. Your system is clean!</td></tr>`;
    return;
  }

  tbody.innerHTML = detections
    .map(
      (d, idx) => `
    <tr>
      <td><strong>${escapeHtml(d.threat_name)}</strong><div class="muted small">${escapeHtml(d.description)}</div></td>
      <td>${escapeHtml(d.category)}</td>
      <td><span class="sev-badge sev-${escapeHtml(d.severity)}">${escapeHtml(d.severity)}</span></td>
      <td>${escapeHtml(d.detection_engine)}<div class="muted small">Entropy: ${escapeHtml(d.entropy)} bits/B</div></td>
      <td><code>${escapeHtml(d.file_path)}</code></td>
      <td style="display:flex;gap:6px;">
        <button class="btn btn-outline js-vt-check-btn" data-idx="${idx}" style="padding:5px 9px;font-size:0.75rem;" title="Check SHA-256 across 70+ engines on VirusTotal">
          VT Check
        </button>
        <button class="btn btn-danger js-quarantine-btn" data-idx="${idx}">
          Quarantine
        </button>
      </td>
    </tr>
  `
    )
    .join("");

  tbody.querySelectorAll(".js-vt-check-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const d = detections[Number(btn.dataset.idx)];
      if (d) window.checkHashOnVt(d.sha256);
    });
  });
  tbody.querySelectorAll(".js-quarantine-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const d = detections[Number(btn.dataset.idx)];
      if (d) window.quarantineFile(d.file_path, d.threat_name, d.severity, d.sha256);
    });
  });
}

window.quarantineFile = async function (filePath, threatName, severity, sha256) {
  await invokeBackend("quarantine_threat", {
    filePath,
    threatName,
    severity,
    sha256,
  });
  const statThreats = document.getElementById("stat-threats");
  statThreats.textContent = parseInt(statThreats.textContent || "0", 10) + 1;
  await triggerScan("quick");
  await refreshQuarantine();
};

document.querySelectorAll("[data-scan]").forEach((btn) => {
  btn.addEventListener("click", () => triggerScan(btn.dataset.scan));
});

document.getElementById("btn-quick-scan-top").addEventListener("click", () => {
  triggerScan("quick");
});

document.getElementById("btn-custom-scan").addEventListener("click", () => {
  const path = document.getElementById("custom-scan-path").value.trim();
  triggerScan("custom", path || null);
});

document.getElementById("btn-generate-eicar").addEventListener("click", async () => {
  const path = await invokeBackend("create_eicar_test_file");
  alert(`Safe EICAR verification file created at:\n${path}\n\nNow running Quick Scan to demonstrate detection!`);
  await triggerScan("quick");
});

// Browser Guard URL Checker
async function inspectUrl(url) {
  if (!url) return;
  const res = await invokeBackend("check_url_reputation", { url });
  const card = document.getElementById("url-result-card");
  card.classList.remove("hidden");

  if (!res.safe) {
    const statWeb = document.getElementById("stat-web-blocks");
    statWeb.textContent = parseInt(statWeb.textContent || "0", 10) + 1;
  }

  card.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;">
      <div>
        <span class="sev-badge ${res.safe ? "sev-Safe" : "sev-Critical"}">
          ${res.safe ? "SAFE DOMAIN" : "BLOCKED BY BROWSER GUARD"}
        </span>
        <strong style="margin-left:10px;font-size:1rem;">${escapeHtml(res.domain)}</strong>
      </div>
      <div class="pill-tag">Risk Score: ${escapeHtml(res.risk_score)}/100</div>
    </div>
    <p style="margin-top:10px;font-size:0.88rem;"><strong>Classification:</strong> ${escapeHtml(res.category)}</p>
    <p class="muted small" style="margin-top:4px;">${escapeHtml(res.reason)}</p>
  `;
  refreshEvents();
}

document.getElementById("btn-check-url").addEventListener("click", () => {
  inspectUrl(document.getElementById("url-check-input").value.trim());
});

document.querySelectorAll(".chip[data-url]").forEach((chip) => {
  chip.addEventListener("click", () => {
    const u = chip.dataset.url;
    document.getElementById("url-check-input").value = u;
    inspectUrl(u);
  });
});

// Network Sockets & Cloud Threat Intelligence Feeds
async function refreshNetworkAndFeeds() {
  const feed = await invokeBackend("get_feed_status");
  renderFeedStatus(feed);
  await refreshVtStatus();
  await refreshGatewayStatus();

  const sockets = await invokeBackend("get_network_connections");
  const tbody = document.getElementById("network-tbody");
  if (!sockets || !sockets.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No active external sockets found.</td></tr>`;
    return;
  }
  tbody.innerHTML = sockets
    .map(
      (s) => `
    <tr>
      <td><strong>${s.protocol}</strong></td>
      <td><code>${s.local_address}</code></td>
      <td><code>${s.remote_address}</code></td>
      <td>${s.state}</td>
      <td><span class="sev-badge sev-${s.risk_level}">${s.risk_level}</span></td>
      <td class="muted small">${s.reason}</td>
    </tr>
  `
    )
    .join("");
}

function renderFeedStatus(feed) {
  if (!feed) return;
  document.getElementById("feed-hashes-count").textContent =
    feed.total_hash_signatures.toLocaleString();
  document.getElementById("feed-web-count").textContent =
    feed.total_web_indicators.toLocaleString();
  document.getElementById("feed-yara-count").textContent =
    feed.yara_heuristic_rules.toLocaleString();
  document.getElementById("sidebar-feed-ver").textContent = `v${feed.version}`;

  const sourcesEl = document.getElementById("feed-sources-list");
  sourcesEl.innerHTML =
    `<span class="muted small">Active Threat Intelligence Feeds:</span>` +
    (feed.feed_sources || [])
      .map((src) => {
        if (typeof src === "string") {
          return `<span class="chip">${src}</span>`;
        }
        const label = `${src.name} (${(src.entries || 0).toLocaleString()} IOCs)`;
        return `<span class="chip" title="${src.error || src.url || ""}">${label}</span>`;
      })
      .join("");
}

document.getElementById("btn-sync-feeds").addEventListener("click", async () => {
  const btn = document.getElementById("btn-sync-feeds");
  const origText = btn.textContent;
  btn.textContent = "↻ Syncing Live Abuse.ch Feeds...";
  btn.disabled = true;
  try {
    const updated = await invokeBackend("sync_threat_feeds");
    renderFeedStatus(updated);
    await refreshEvents();
  } finally {
    btn.textContent = origText;
    btn.disabled = false;
  }
});

document
  .getElementById("btn-refresh-network")
  .addEventListener("click", refreshNetworkAndFeeds);

// Linux Kernel KSPP & Host Attack-Surface Defense
let currentKernelAudit = null;

async function refreshKernelAudit() {
  try {
    const audit = await invokeBackend("audit_linux_kernel_mptcp");
    if (!audit) return;
    currentKernelAudit = audit;

    const banner = document.getElementById("kernel-vulnerability-banner");
    const statusBadge = document.getElementById("kernel-status-badge");
    const releaseVal = document.getElementById("kernel-release-val");
    const mptcpStateVal = document.getElementById("kernel-mptcp-state-val");
    const advisoryTitle = document.getElementById("kernel-advisory-title");
    const advisoryDesc = document.getElementById("kernel-advisory-desc");
    const toggleBtn = document.getElementById("btn-toggle-kernel-hardening");

    if (releaseVal) releaseVal.textContent = audit.kernel_release || "Linux Kernel";
    if (mptcpStateVal) {
      mptcpStateVal.textContent = audit.mptcp_enabled ? "Exposed (1)" : "Hardened (0)";
      mptcpStateVal.style.color = audit.mptcp_enabled ? "var(--sev-high, #ef4444)" : "var(--sev-safe, #10b981)";
    }
    if (advisoryTitle) advisoryTitle.textContent = audit.advisory_title;
    if (advisoryDesc) advisoryDesc.textContent = audit.advisory_details;

    if (statusBadge) {
      statusBadge.textContent = audit.mptcp_enabled ? "EXPOSED • ACTION NEEDED" : "HARDENED • PROTECTED";
      statusBadge.className = `sev-badge sev-${audit.severity}`;
    }

    if (toggleBtn) {
      if (!audit.mptcp_supported) {
        toggleBtn.style.display = "none";
      } else {
        toggleBtn.style.display = "inline-flex";
        toggleBtn.textContent = audit.mptcp_enabled ? "🛡️ 1-Click Harden Kernel / Host" : "✓ Kernel & Host Hardened";
        toggleBtn.style.background = audit.mptcp_enabled ? "#ef4444" : "";
        toggleBtn.style.borderColor = audit.mptcp_enabled ? "#ef4444" : "";
        toggleBtn.className = audit.mptcp_enabled ? "btn btn-primary" : "btn btn-outline";
      }
    }

    if (banner) {
      if (audit.is_linux && audit.mptcp_enabled && localStorage.getItem("gs_kernel_banner_dismissed") !== "true") {
        banner.style.display = "flex";
      } else {
        banner.style.display = "none";
      }
    }
  } catch (err) {
    console.warn("Failed to audit Linux kernel:", err);
  }
}

async function handleKernelHardening(disableMptcp) {
  const feedback = document.getElementById("kernel-hardening-feedback");
  const toggleBtn = document.getElementById("btn-toggle-kernel-hardening");
  const bannerBtn = document.getElementById("btn-kernel-harden-banner");
  if (feedback) feedback.textContent = "Applying kernel sysctl hardening...";
  if (toggleBtn) toggleBtn.disabled = true;
  if (bannerBtn) bannerBtn.disabled = true;

  try {
    const updated = await invokeBackend("harden_linux_kernel_mptcp", { disableMptcp });
    if (feedback) {
      feedback.textContent = disableMptcp ? "✅ Kernel hardened: MPTCP disabled!" : "MPTCP re-enabled.";
      setTimeout(() => { if (feedback) feedback.textContent = ""; }, 5000);
    }
    await refreshKernelAudit();
    await refreshEvents();
  } catch (err) {
    if (feedback) {
      feedback.textContent = `⚠️ Error: ${err}`;
      feedback.style.color = "#ef4444";
    }
    alert(`Kernel Hardening Error: ${err}`);
  } finally {
    if (toggleBtn) toggleBtn.disabled = false;
    if (bannerBtn) bannerBtn.disabled = false;
  }
}

const recheckKernelBtn = document.getElementById("btn-recheck-kernel");
if (recheckKernelBtn) {
  recheckKernelBtn.addEventListener("click", refreshKernelAudit);
}

const toggleKernelBtn = document.getElementById("btn-toggle-kernel-hardening");
if (toggleKernelBtn) {
  toggleKernelBtn.addEventListener("click", () => {
    const shouldDisable = currentKernelAudit ? currentKernelAudit.mptcp_enabled : true;
    handleKernelHardening(shouldDisable);
  });
}

const bannerHardenBtn = document.getElementById("btn-kernel-harden-banner");
if (bannerHardenBtn) {
  bannerHardenBtn.addEventListener("click", () => {
    handleKernelHardening(true);
  });
}

// VirusTotal v3 Multi-Engine Cloud Integration (Windows & Linux)
async function refreshVtStatus() {
  try {
    const st = await invokeBackend("get_virustotal_status");
    if (!st) return;
    const badge = document.getElementById("vt-status-badge");
    const info = document.getElementById("vt-key-source-info");
    const sidebarVt = document.getElementById("sidebar-vt-status");
    const autoCheckEl = document.getElementById("toggle-vt-autocheck");

    if (autoCheckEl && typeof st.auto_check_suspicious === "boolean") {
      autoCheckEl.checked = st.auto_check_suspicious;
    }

    if (st.configured) {
      if (badge) {
        badge.textContent = `ACTIVE • ${st.masked_key}`;
        badge.className = "sev-badge sev-Safe";
      }
      if (info) {
        info.textContent = `Key Source: ${st.source} (${st.masked_key}) • 70+ Engine SHA-256 & Domain Lookups Ready`;
      }
      if (sidebarVt) {
        sidebarVt.textContent = "Active • 70+ Engines";
        sidebarVt.className = "text-ok";
      }
    } else {
      if (badge) {
        badge.textContent = "OPTIONAL • NO KEY SET";
        badge.className = "sev-badge sev-Medium";
      }
      if (info) {
        info.textContent =
          "Key Status: Not configured (Genesis Seek local engines & Abuse.ch feeds remain 100% active without a key).";
      }
      if (sidebarVt) {
        sidebarVt.textContent = "Optional • Standby";
        sidebarVt.className = "text-warn";
      }
    }
  } catch (e) {
    console.warn("VT status error:", e);
  }
}

window.saveVtSettings = async function (includeKeyInput = true) {
  const keyInput = document.getElementById("vt-api-key-input");
  const autoCheckEl = document.getElementById("toggle-vt-autocheck");
  const rawKey = includeKeyInput && keyInput ? keyInput.value.trim() : null;
  const autoCheck = autoCheckEl ? Boolean(autoCheckEl.checked) : false;

  try {
    await invokeBackend("save_virustotal_config", {
      apiKey: rawKey || null,
      autoCheckSuspicious: autoCheck,
    });
    if (includeKeyInput && keyInput) {
      keyInput.value = "";
    }
    await refreshVtStatus();
    await refreshEvents();
  } catch (err) {
    alert("Failed to save VirusTotal settings: " + err);
  }
};

async function runVtLookup(targetStr) {
  const target = (targetStr || "").trim();
  if (!target) return;
  const card = document.getElementById("vt-result-card");
  if (!card) return;
  card.classList.remove("hidden");
  card.innerHTML = `<span class="muted">Querying VirusTotal v3 (70+ engines) for <code>${escapeHtml(target)}</code>...</span>`;

  try {
    const res = await invokeBackend("virustotal_lookup", { target });
    const sevClass =
      res.verdict === "Malicious"
        ? "sev-Critical"
        : res.verdict === "Suspicious"
        ? "sev-High"
        : res.verdict === "Clean"
        ? "sev-Safe"
        : "sev-Medium";

    const enginesHtml =
      res.flagged_engines && res.flagged_engines.length
        ? `<div style="margin-top:8px;font-size:0.8rem;"><strong>Flagging Engines:</strong> <code>${escapeHtml(res.flagged_engines.join(" • "))}</code></div>`
        : "";

    card.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
        <div>
          <span class="sev-badge ${sevClass}">${escapeHtml(String(res.verdict || "").toUpperCase())}</span>
          <strong style="margin-left:8px;font-size:0.95rem;">${escapeHtml(res.threat_label)}</strong>
        </div>
        <div class="pill-tag">
          ${
            res.found_in_vt
              ? `${escapeHtml(res.malicious + res.suspicious)} / ${escapeHtml(res.total_engines)} Engines Flagged`
              : "Unseen Hash (0 Detections)"
          }
        </div>
      </div>
      <div class="muted small" style="margin-top:8px;word-break:break-all;">
        <strong>Indicator (${res.query_type === "file_hash" ? "SHA-256" : "Domain"}):</strong> <code>${escapeHtml(res.indicator)}</code>
      </div>
      ${
        res.found_in_vt
          ? `<div class="muted small" style="margin-top:4px;">
              Malicious: <strong>${escapeHtml(res.malicious)}</strong> • Suspicious: <strong>${escapeHtml(res.suspicious)}</strong> • Harmless: <strong>${escapeHtml(res.harmless)}</strong> • Undetected: <strong>${escapeHtml(res.undetected)}</strong>
            </div>`
          : ""
      }
      ${enginesHtml}
    `;
    await refreshEvents();
  } catch (err) {
    card.innerHTML = `
      <span class="sev-badge sev-Critical">VIRUSTOTAL LOOKUP INFO</span>
      <span class="small" style="margin-left:8px;">${escapeHtml(err)}</span>
    `;
  }
}

window.checkHashOnVt = async function (sha256) {
  window.switchTab("network-intel");
  const input = document.getElementById("vt-lookup-input");
  if (input) input.value = sha256;
  await runVtLookup(sha256);
};

const btnSaveVt = document.getElementById("btn-save-vt-key");
if (btnSaveVt) {
  btnSaveVt.addEventListener("click", () => window.saveVtSettings(true));
}

const btnClearVt = document.getElementById("btn-clear-vt-key");
if (btnClearVt) {
  btnClearVt.addEventListener("click", async () => {
    await invokeBackend("clear_virustotal_key");
    await refreshVtStatus();
  });
}

const btnVtLookup = document.getElementById("btn-vt-lookup");
if (btnVtLookup) {
  btnVtLookup.addEventListener("click", () => {
    const val = document.getElementById("vt-lookup-input")?.value || "";
    runVtLookup(val);
  });
}

document.querySelectorAll(".chip[data-vt]").forEach((chip) => {
  chip.addEventListener("click", () => {
    const val = chip.getAttribute("data-vt") || "";
    const input = document.getElementById("vt-lookup-input");
    if (input) input.value = val;
    runVtLookup(val);
  });
});

// Mail Gateway (RFC 5322 MIME) & OS DNS Sinkhole Gateway
let currentGatewayState = null;

async function refreshGatewayStatus() {
  try {
    const st = await invokeBackend("get_network_gateway_status");
    if (!st) return;
    currentGatewayState = st;
    const badge = document.getElementById("gateway-sinkhole-badge");
    const statusText = document.getElementById("gateway-status-text");
    const btn = document.getElementById("btn-toggle-gateway-sinkhole");
    const btnHttp = document.getElementById("btn-toggle-http-gateway");

    if (badge) {
      if (st.sinkhole_enabled && st.http_gateway_enabled) {
        badge.textContent = `SINKHOLE (${st.sinkholed_domains_count}) + HTTP GATEWAY ON`;
      } else if (st.sinkhole_enabled) {
        badge.textContent = `SINKHOLE ARMED (${st.sinkholed_domains_count})`;
      } else if (st.http_gateway_enabled) {
        badge.textContent = "HTTP GATEWAY ENABLED";
      } else {
        badge.textContent = "OPT-IN STANDBY";
      }
      badge.className = "sev-badge sev-Safe";
    }
    if (statusText && st.status_message) {
      statusText.innerHTML = `${st.status_message} • Mail API: <code>${st.mail_gateway_endpoint}</code> • Stream API: <code>${st.stream_gateway_endpoint}</code>`;
    }
    if (btn) {
      btn.textContent = st.sinkhole_enabled
        ? "✓ Disable OS DNS Sinkhole"
        : "🛡️ Enable OS DNS Sinkhole";
      btn.className = st.sinkhole_enabled ? "btn btn-outline" : "btn btn-primary";
    }
    if (btnHttp) {
      btnHttp.textContent = st.http_gateway_enabled
        ? "✓ Disable HTTP Gateway (:49152)"
        : "🔌 Enable HTTP Gateway (:49152)";
      btnHttp.className = st.http_gateway_enabled ? "btn btn-primary" : "btn btn-outline";
    }
  } catch (e) {}
}

const btnToggleSinkhole = document.getElementById("btn-toggle-gateway-sinkhole");
if (btnToggleSinkhole) {
  btnToggleSinkhole.addEventListener("click", async () => {
    const nextState = currentGatewayState ? !currentGatewayState.sinkhole_enabled : true;
    await invokeBackend("toggle_network_gateway_sinkhole", { enable: nextState });
    await refreshGatewayStatus();
    await refreshEvents();
  });
}

const btnToggleHttpGateway = document.getElementById("btn-toggle-http-gateway");
if (btnToggleHttpGateway) {
  btnToggleHttpGateway.addEventListener("click", async () => {
    const nextState = currentGatewayState ? !currentGatewayState.http_gateway_enabled : true;
    await invokeBackend("toggle_http_gateway_api", { enable: nextState });
    await refreshGatewayStatus();
    await refreshEvents();
  });
}

const MAIL_SAMPLES = {
  phish:
    'From: "PayPal Security <security@paypal.com>" <alert@offshore-drop.ru>\r\n' +
    "Reply-To: harvest@evil-collector.ru\r\n" +
    "Authentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail\r\n" +
    "Subject: Urgent: Verify your account immediately\r\n" +
    "MIME-Version: 1.0\r\n" +
    "Content-Type: text/plain\r\n\r\n" +
    "Please verify your account immediately as your payment suspended.\r\n",
  smuggle:
    "From: alert@cdn-drop.org\r\n" +
    "Subject: Shared Invoice Document\r\n" +
    "MIME-Version: 1.0\r\n" +
    "Content-Type: text/html; charset=utf-8\r\n" +
    "Content-Transfer-Encoding: quoted-printable\r\n\r\n" +
    "<html><body><script>\r\n" +
    "var data =3D window.atob('TVqQAAMAAAAEAAAA');\r\n" +
    "var b =3D new Blob([new Uint8Array(16)], {type: 'application/octet-stream'});\r\n" +
    "var u =3D URL.createObjectURL(b);\r\n" +
    "</script></body></html>\r\n",
  clean:
    'From: "GitHub Notifications" <notifications@github.com>\r\n' +
    "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n" +
    "Subject: Release v0.4.0 published\r\n" +
    "MIME-Version: 1.0\r\n" +
    "Content-Type: text/plain\r\n\r\n" +
    "All security checks passed on https://github.com/Coraje187/Genesis-Seek.\r\n",
};

async function runMailGatewayInspection(rawEmail) {
  if (!rawEmail || !rawEmail.trim()) return;
  const card = document.getElementById("mail-gateway-result-card");
  if (!card) return;
  card.classList.remove("hidden");
  const res = await invokeBackend("inspect_email_gateway_sample", { rawEmail });
  if (!res) return;
  const sevClass = res.safe ? "sev-Safe" : res.severity === "Critical" ? "sev-Critical" : "sev-High";
  const findingsHtml =
    res.findings && res.findings.length
      ? `<div class="small" style="margin-top:6px;"><strong>Gateway Findings:</strong> <code>${escapeHtml(res.findings.join(" • "))}</code></div>`
      : "";
  card.innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
      <div>
        <span class="sev-badge ${sevClass}">${escapeHtml(res.verdict)}</span>
        <strong style="margin-left:8px;font-size:0.95rem;">${escapeHtml(res.threat_name || "Clean / Verified RFC 5322 Message")}</strong>
      </div>
      <div class="pill-tag">Risk Score: ${escapeHtml(res.risk_score)}/100</div>
    </div>
    <div class="muted small" style="margin-top:8px;">
      <strong>From:</strong> <code>${escapeHtml(res.sender_from || "N/A")}</code> • <strong>SPF:</strong> <code>${escapeHtml(res.spf_status)}</code> • <strong>DKIM:</strong> <code>${escapeHtml(res.dkim_status)}</code> • <strong>DMARC:</strong> <code>${escapeHtml(res.dmarc_status)}</code> • <strong>Attachments:</strong> ${escapeHtml(res.attachments_inspected)}
    </div>
    ${findingsHtml}
  `;
  await refreshEvents();
}

const btnScanMail = document.getElementById("btn-scan-mail-gateway");
if (btnScanMail) {
  btnScanMail.addEventListener("click", () => {
    const val = document.getElementById("mail-gateway-input")?.value || "";
    runMailGatewayInspection(val);
  });
}

document.querySelectorAll(".chip[data-mail-sample]").forEach((chip) => {
  chip.addEventListener("click", () => {
    const key = chip.getAttribute("data-mail-sample") || "";
    const sample = MAIL_SAMPLES[key] || "";
    const input = document.getElementById("mail-gateway-input");
    if (input) input.value = sample;
    runMailGatewayInspection(sample);
  });
});

// Process & Startup Guard
async function refreshProcessesAndPersistence() {
  const procs = await invokeBackend("get_processes_and_risks");
  const pTbody = document.getElementById("processes-tbody");
  pTbody.innerHTML = procs
    .map(
      (p) => `
    <tr>
      <td><code>${escapeHtml(p.pid)}</code></td>
      <td><strong>${escapeHtml(p.name)}</strong></td>
      <td>${escapeHtml(p.cpu_usage)}% CPU • ${escapeHtml(p.memory_mb)} MB</td>
      <td><span class="sev-badge sev-${escapeHtml(p.risk_level)}">${escapeHtml(p.risk_level)}</span></td>
      <td>
        <div class="small"><code>${escapeHtml(p.exe_path || p.cmd_line || "System Process")}</code></div>
        <div class="muted small">${escapeHtml(p.risk_reason)}</div>
      </td>
      <td>
        ${
          p.risk_level !== "Safe"
            ? `<button class="btn btn-danger js-kill-pid-btn" data-pid="${escapeHtml(p.pid)}">Kill Process</button>`
            : `<span class="muted small">Verified</span>`
        }
      </td>
    </tr>
  `
    )
    .join("");
  pTbody.querySelectorAll(".js-kill-pid-btn").forEach((btn) => {
    btn.addEventListener("click", () => window.terminatePid(Number(btn.dataset.pid)));
  });

  const hooks = await invokeBackend("get_persistence_items");
  const hTbody = document.getElementById("persistence-tbody");
  hTbody.innerHTML = hooks
    .map(
      (h) => `
    <tr>
      <td>${escapeHtml(h.location_type)}</td>
      <td><strong>${escapeHtml(h.name)}</strong></td>
      <td><code>${escapeHtml(h.command_or_detail)}</code></td>
      <td class="muted small">${escapeHtml(h.path)}</td>
      <td><span class="sev-badge sev-${escapeHtml(h.status)}">${escapeHtml(h.status)}</span></td>
    </tr>
  `
    )
    .join("");
}

window.terminatePid = async function (pid) {
  try {
    const msg = await invokeBackend("kill_suspicious_process", { pid });
    alert(msg);
    refreshProcessesAndPersistence();
  } catch (e) {
    alert("Error terminating process: " + e);
  }
};

document
  .getElementById("btn-refresh-processes")
  .addEventListener("click", refreshProcessesAndPersistence);

// Quarantine Vault
async function refreshQuarantine() {
  const list = await invokeBackend("get_quarantine_list");
  document.getElementById("quarantine-badge").textContent = list.length;
  const tbody = document.getElementById("quarantine-tbody");
  if (!list.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">Quarantine Vault is empty.</td></tr>`;
    return;
  }
  tbody.innerHTML = list
    .map(
      (item, idx) => `
    <tr>
      <td style="white-space:nowrap;">${escapeHtml(formatTime(item.quarantined_at))}</td>
      <td style="max-width:220px;word-break:break-word;"><strong>${escapeHtml(item.threat_name)}</strong></td>
      <td style="white-space:nowrap;"><span class="sev-badge sev-${escapeHtml(item.severity)}">${escapeHtml(item.severity)}</span></td>
      <td style="min-width:160px;max-width:260px;word-break:break-word;"><code style="white-space:normal;word-break:break-word;font-size:0.75rem;">${escapeHtml(item.original_path)}</code></td>
      <td class="muted small" style="white-space:nowrap;"><code>${escapeHtml(String(item.sha256 || "").slice(0, 10))}...</code></td>
      <td style="white-space:nowrap;">
        <div style="display:flex;gap:6px;flex-wrap:nowrap;">
          <button class="btn btn-outline js-restore-q-btn" data-idx="${idx}" style="padding:4px 8px;font-size:0.74rem;">Restore</button>
          <button class="btn btn-danger js-delete-q-btn" data-idx="${idx}" style="padding:4px 8px;font-size:0.74rem;">Shred</button>
        </div>
      </td>
    </tr>
  `
    )
    .join("");

  tbody.querySelectorAll(".js-restore-q-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = list[Number(btn.dataset.idx)];
      if (item) window.restoreQuarantine(item.id);
    });
  });
  tbody.querySelectorAll(".js-delete-q-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const item = list[Number(btn.dataset.idx)];
      if (item) window.deleteQuarantine(item.id);
    });
  });
}

window.restoreQuarantine = async function (id) {
  try {
    await invokeBackend("restore_from_quarantine", { id });
    await refreshQuarantine();
    await refreshEvents();
  } catch (err) {
    alert(`Could not restore item: ${err}\n\nIf this item was encrypted with an older ephemeral key, click Shred to remove it cleanly.`);
    await refreshQuarantine();
  }
};

window.deleteQuarantine = async function (id) {
  try {
    await invokeBackend("delete_from_quarantine", { id });
    await refreshQuarantine();
    await refreshEvents();
  } catch (err) {
    alert(`Could not shred item: ${err}`);
  }
};

document
  .getElementById("btn-refresh-quarantine")
  .addEventListener("click", refreshQuarantine);

// Real-Time Events Log
async function refreshEvents() {
  const events = await invokeBackend("get_security_events");
  const renderRows = (items) =>
    items
      .map(
        (ev) => `
      <tr>
        <td class="muted small">${escapeHtml(formatTime(ev.timestamp))}</td>
        <td><strong>${escapeHtml(ev.module)}</strong></td>
        <td><span class="sev-badge sev-${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)}</span></td>
        <td>${escapeHtml(ev.title)}</td>
        <td><code>${escapeHtml(ev.target)}</code></td>
        <td>${escapeHtml(ev.action_taken)}</td>
      </tr>
    `
      )
      .join("");

  document.getElementById("dashboard-events-tbody").innerHTML = renderRows(
    events.slice(0, 6)
  );
  document.getElementById("full-events-tbody").innerHTML = renderRows(events);
}

// One-Click Browser Extension Installer
async function renderBrowserExtensionInstaller() {
  const browsers = await invokeBackend("get_detected_browsers");
  const grid = document.getElementById("browser-installer-grid");
  if (!grid || !browsers) return;

  grid.innerHTML = browsers
    .map(
      (b) => `
    <div class="scan-mode-card">
      <div class="mode-badge ${b.installed ? "accent" : ""}">
        ${b.installed ? "DETECTED ON SYSTEM" : "MANUAL / UNPACKED"}
      </div>
      <h3>${b.name}</h3>
      <p class="muted small">
        ${
          b.id === "firefox"
            ? "Stages the extension package and opens the directory for Firefox Temporary Add-on or XPI load."
            : "Launches browser with Genesis Seek Browser Guard pre-loaded or stages unpacked extension."
        }
      </p>
      <button class="btn btn-primary full-width" onclick="installForBrowser('${b.id}')">
        + Install to ${b.name}
      </button>
    </div>
  `
    )
    .join("");
}

window.installForBrowser = async function (browserId) {
  const feedback = document.getElementById("ext-install-feedback");
  if (feedback) {
    feedback.classList.remove("hidden");
    feedback.innerHTML = `<span class="muted">Launching installer for ${browserId.toUpperCase()}...</span>`;
  }

  // Hide reminder banner once user initiates install
  const banner = document.getElementById("browser-extension-reminder-banner");
  if (banner) {
    banner.style.display = "none";
    localStorage.setItem("gs_ext_banner_dismissed", "true");
  }

  try {
    const res = await invokeBackend("install_browser_guard_extension", { browserId });

    const tipHtml =
      browserId === "firefox"
        ? `<strong>Official Mozilla Add-on:</strong> In the Firefox tab that just opened, simply click <strong>Add to Firefox</strong> to permanently enable and auto-update Genesis Seek Browser Guard.`
        : `<strong>Microsoft Edge & Chromium:</strong> A ready-to-upload package (<code>genesis-seek-edge.zip</code>) is prepared in your Downloads folder for the Microsoft Edge Add-ons store (Free).`;

    if (feedback) {
      feedback.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <div>
            <span class="sev-badge sev-Safe">EXTENSION READY</span>
            <strong style="margin-left:8px;">${res.browser_name}</strong>
          </div>
          <span class="pill-tag">${res.method_used}</span>
        </div>
        <p class="small" style="margin-top:10px;white-space:pre-line;">${res.message}</p>
        <p class="muted small" style="margin-top:8px;">
          ${tipHtml}
        </p>
      `;
    }
    await refreshEvents();
  } catch (err) {
    if (feedback) {
      feedback.innerHTML = `<span class="sev-badge sev-Critical">Install Error</span> <span class="small">${err}</span>`;
    }
  }
};

document.getElementById("btn-copy-ext-path").addEventListener("click", async () => {
  const path = await invokeBackend("open_browser_extension_folder");
  if (navigator.clipboard && path) {
    await navigator.clipboard.writeText(path).catch(() => {});
  }
  const feedback = document.getElementById("ext-install-feedback");
  feedback.classList.remove("hidden");
  feedback.innerHTML = `
    <span class="sev-badge sev-Info">PATH COPIED</span>
    <span class="small" style="margin-left:8px;">Copied extension path to clipboard: <code>${path}</code></span>
  `;
});

document.getElementById("btn-open-ext-folder").addEventListener("click", async () => {
  const path = await invokeBackend("open_browser_extension_folder");
  const feedback = document.getElementById("ext-install-feedback");
  feedback.classList.remove("hidden");
  feedback.innerHTML = `
    <span class="sev-badge sev-Safe">FOLDER OPENED</span>
    <span class="small" style="margin-left:8px;">Opened extension directory in system file manager: <code>${path}</code></span>
  `;
});

async function refreshLiveMemory() {
  try {
    const mem = await invokeBackend("get_live_memory_usage");
    const ramEl = document.getElementById("sidebar-ram-usage");
    if (ramEl && mem && typeof mem.rss_mb === "number") {
      ramEl.textContent = `${mem.rss_mb.toFixed(1)} MB RAM`;
      ramEl.title = `PID ${mem.pid} • Total Resident RSS: ${mem.rss_mb.toFixed(1)} MB • Private Core: ${(mem.private_mb || mem.rss_mb).toFixed(1)} MB`;
    }
  } catch (e) {}
}

// Initial Boot: Restore saved theme from localStorage AND native disk preferences
(async function init() {
  try {
    const localSaved = safeGetStorage(THEME_STORAGE_KEY);
    if (localSaved === "cream" || localSaved === "night") {
      await applyTheme(localSaved, false);
    } else {
      const prefs = await invokeBackend("get_user_preferences");
      await applyTheme((prefs && prefs.theme) || "night", false);
    }
  } catch (e) {
    console.warn("Theme init fallback:", e);
  }

  try {
    const st = await invokeBackend("get_shield_state");
    if (st) updateProtectionRing(st);
  } catch (e) {}

  await refreshLiveMemory();
  await refreshVtStatus();
  await refreshKernelAudit();
  checkForUpdatesSilent();

  try {
    await renderBrowserExtensionInstaller();
  } catch (e) {}

  // Check and display Browser Extension Reminder Banner
  try {
    const banner = document.getElementById("browser-extension-reminder-banner");
    if (banner && localStorage.getItem("gs_ext_banner_dismissed") !== "true") {
      banner.style.display = "flex";
    }
  } catch (e) {}

  try {
    await refreshEvents();
  } catch (e) {}

  try {
    await refreshQuarantine();
  } catch (e) {}

  let activeAlertPayload = null;
  const alertBannerEl = document.getElementById("interactive-threat-alert-banner");

  function showInAppThreatAlert(data) {
    if (!alertBannerEl || !data || !data.file_path) return;
    activeAlertPayload = data;
    const titleEl = document.getElementById("inapp-alert-title");
    const badgeEl = document.getElementById("inapp-alert-badge");
    const pathEl = document.getElementById("inapp-alert-path");
    const descEl = document.getElementById("inapp-alert-desc");
    if (titleEl) titleEl.textContent = data.threat_name || "Threat Notice";
    if (badgeEl) badgeEl.textContent = data.category || data.severity || "Notice";
    if (pathEl) {
      pathEl.textContent = data.file_path;
      pathEl.title = data.file_path;
    }
    if (descEl) descEl.textContent = data.description || "";
    alertBannerEl.style.display = "flex";
  }

  function hideInAppThreatAlert() {
    activeAlertPayload = null;
    if (alertBannerEl) alertBannerEl.style.display = "none";
  }

  document.getElementById("btn-inapp-alert-allow")?.addEventListener("click", async () => {
    if (activeAlertPayload && activeAlertPayload.file_path) {
      try {
        await invokeBackend("allowlist_and_trust_threat", {
          filePath: activeAlertPayload.file_path,
          sha256: activeAlertPayload.sha256 || "",
        });
      } catch (e) {}
    }
    hideInAppThreatAlert();
    await refreshEvents();
  });

  document.getElementById("btn-inapp-alert-quarantine")?.addEventListener("click", async () => {
    if (activeAlertPayload && activeAlertPayload.file_path) {
      try {
        await invokeBackend("quarantine_threat_file", {
          filePath: activeAlertPayload.file_path,
          threatName: activeAlertPayload.threat_name || "Detected Threat",
          severity: activeAlertPayload.severity || "High",
          sha256: activeAlertPayload.sha256 || "",
        });
      } catch (e) {}
    }
    hideInAppThreatAlert();
    await refreshQuarantine();
    await refreshEvents();
  });

  document.getElementById("btn-inapp-alert-dismiss")?.addEventListener("click", async () => {
    try {
      await invokeBackend("dismiss_threat_alert");
    } catch (e) {}
    hideInAppThreatAlert();
  });

  if (window.__TAURI__ && window.__TAURI__.event) {
    window.__TAURI__.event.listen("threat-alert-data", async (event) => {
      try {
        if (event && event.payload) {
          showInAppThreatAlert(event.payload);
        }
        await refreshEvents();
        await refreshQuarantine();
      } catch (e) {}
    });
    window.__TAURI__.event.listen("threat-alert-dismissed", () => {
      hideInAppThreatAlert();
    });
  }

  // Keep UI synchronized with Desktop Bar tray menu and live RAM usage
  setInterval(async () => {
    try {
      const st = await invokeBackend("get_shield_state");
      if (st) updateProtectionRing(st);
      await refreshLiveMemory();
    } catch (e) {}
  }, 2500);

  // Initial background system posture check for sidebar badge
  refreshSystemAudit().catch(() => {});

  document.getElementById("btn-run-system-audit")?.addEventListener("click", async () => {
    await refreshSystemAudit();
  });

  document.getElementById("btn-auto-harden-all")?.addEventListener("click", async () => {
    await runAutoHardening(["ALL"]);
  });
})();

function renderSystemAuditReport(report) {
  if (!report) return;
  const scoreEl = document.getElementById("audit-score-val");
  const passedEl = document.getElementById("audit-passed-val");
  const warnEl = document.getElementById("audit-warnings-val");
  const osEl = document.getElementById("audit-os-val");
  const kernelEl = document.getElementById("audit-kernel-val");
  const badgeEl = document.getElementById("audit-score-badge");
  const timePill = document.getElementById("audit-timestamp-pill");
  const suidAlert = document.getElementById("audit-suid-alert");
  const suidList = document.getElementById("audit-suid-list");
  const tbody = document.getElementById("system-audit-tbody");

  if (scoreEl) {
    scoreEl.textContent = `${report.hardening_score}/100`;
    scoreEl.style.color =
      report.hardening_score >= 85
        ? "var(--accent-emerald)"
        : report.hardening_score >= 60
        ? "var(--accent-primary)"
        : "#ef4444";
  }
  if (badgeEl) {
    badgeEl.textContent = `${report.hardening_score}%`;
    if (report.hardening_score >= 85) {
      badgeEl.style.background = "rgba(16, 185, 129, 0.16)";
      badgeEl.style.color = "var(--accent-emerald)";
      badgeEl.style.borderColor = "rgba(16, 185, 129, 0.38)";
    } else if (report.hardening_score >= 60) {
      badgeEl.style.background = "rgba(245, 158, 11, 0.16)";
      badgeEl.style.color = "var(--accent-amber)";
      badgeEl.style.borderColor = "rgba(245, 158, 11, 0.38)";
    }
  }
  if (passedEl) passedEl.textContent = `${report.passed_checks}/${report.total_checks}`;
  if (warnEl) warnEl.textContent = `${report.warnings_count + report.critical_count}`;
  if (osEl) osEl.textContent = report.os_name || "Linux";
  if (kernelEl) kernelEl.textContent = `Kernel ${report.kernel_release || "--"}`;
  if (timePill) timePill.textContent = `Audited: ${report.last_audited}`;

  if (suidAlert && suidList) {
    if (report.suid_flagged && report.suid_flagged.length > 0) {
      suidAlert.style.display = "block";
      suidList.textContent = report.suid_flagged.join(" • ");
    } else {
      suidAlert.style.display = "none";
    }
  }

  if (!tbody) return;
  tbody.innerHTML = "";
  (report.findings || []).forEach((item) => {
    const tr = document.createElement("tr");

    const tdCat = document.createElement("td");
    tdCat.style.fontWeight = "600";
    tdCat.textContent = item.category;

    const tdTitle = document.createElement("td");
    const divTitle = document.createElement("div");
    divTitle.style.fontWeight = "700";
    divTitle.textContent = item.title;
    const divDesc = document.createElement("div");
    divDesc.className = "muted small";
    divDesc.textContent = item.description;
    tdTitle.appendChild(divTitle);
    tdTitle.appendChild(divDesc);

    const tdStatus = document.createElement("td");
    tdStatus.style.whiteSpace = "nowrap";
    const spanBadge = document.createElement("span");
    spanBadge.className = "pill-tag";
    if (item.status === "PASS") {
      spanBadge.style.borderColor = "var(--accent-emerald)";
      spanBadge.style.color = "var(--accent-emerald)";
      spanBadge.textContent = "✓ PASS";
    } else if (item.status === "FAIL") {
      spanBadge.style.borderColor = "#ef4444";
      spanBadge.style.color = "#ef4444";
      spanBadge.textContent = "✕ CRITICAL";
    } else {
      spanBadge.style.borderColor = "#f59e0b";
      spanBadge.style.color = "#f59e0b";
      spanBadge.textContent = "⚠ WARN";
    }
    tdStatus.appendChild(spanBadge);

    const tdCur = document.createElement("td");
    const codeCur = document.createElement("code");
    codeCur.style.whiteSpace = "normal";
    codeCur.style.wordBreak = "break-word";
    codeCur.textContent = item.current_value;
    tdCur.appendChild(codeCur);

    const tdExp = document.createElement("td");
    const codeExp = document.createElement("code");
    codeExp.style.whiteSpace = "normal";
    codeExp.style.wordBreak = "break-word";
    codeExp.textContent = item.expected_value;
    tdExp.appendChild(codeExp);

    const tdAction = document.createElement("td");
    tdAction.style.whiteSpace = "nowrap";
    if (item.status === "PASS") {
      const spanOk = document.createElement("span");
      spanOk.className = "text-ok small";
      spanOk.textContent = "Hardened";
      tdAction.appendChild(spanOk);
    } else if (item.can_auto_fix) {
      const btn = document.createElement("button");
      btn.className = "btn btn-primary btn-sm";
      btn.textContent = "Auto-Fix";
      btn.title = item.fix_description;
      btn.addEventListener("click", () => runAutoHardening([item.id]));
      tdAction.appendChild(btn);
    } else {
      const spanInfo = document.createElement("span");
      spanInfo.className = "muted small";
      spanInfo.textContent = "Advisory";
      tdAction.appendChild(spanInfo);
    }

    tr.appendChild(tdCat);
    tr.appendChild(tdTitle);
    tr.appendChild(tdStatus);
    tr.appendChild(tdCur);
    tr.appendChild(tdExp);
    tr.appendChild(tdAction);
    tbody.appendChild(tr);
  });
}

async function refreshSystemAudit() {
  const btn = document.getElementById("btn-run-system-audit");
  if (btn) btn.disabled = true;
  try {
    const report = await invokeBackend("get_system_audit_report");
    renderSystemAuditReport(report);
  } catch (err) {
    console.warn("System audit failed:", err);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function runAutoHardening(fixIds) {
  const btn = document.getElementById("btn-auto-harden-all");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "⏳ Applying Hardening...";
  }
  try {
    const updated = await invokeBackend("apply_auto_hardening", { fixIds });
    renderSystemAuditReport(updated);
    await refreshEvents();
  } catch (err) {
    alert(`Hardening note: ${err}`);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "⚡ 1-Click Auto-Harden All";
    }
  }
}
