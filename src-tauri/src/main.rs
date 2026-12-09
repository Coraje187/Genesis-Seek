#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod crypto_verify;
mod extension_installer;
mod kernel_defense;
mod pkg_trust;
mod process_guard;
mod quarantine;
mod realtime_shield;
mod scanner;
mod system_audit;
mod threat_alert;
mod threat_intel_and_net;
mod tray_indicator;

use extension_installer::{DetectedBrowser, ExtensionInstallResult};
use process_guard::{PersistenceEntry, ProcessRiskItem};
use quarantine::QuarantinedItem;
use realtime_shield::{SecurityEvent, ShieldState, UrlCheckResult, SECURITY_EVENTS};
use scanner::ScanReport;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use tauri::Manager;
use threat_intel_and_net::{
    AppUpdateInfo, AppUpdateInstallResult, NetworkConnectionItem, ThreatFeedStatus, VtConfigStatus,
    VtScanReport,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPreferences {
    pub theme: String, // "night" or "cream"
}

impl Default for UserPreferences {
    fn default() -> Self {
        Self {
            theme: "night".to_string(),
        }
    }
}

fn get_preferences_file() -> PathBuf {
    realtime_shield::app_config_dir().join("user_preferences.json")
}

#[tauri::command]
fn get_user_preferences() -> UserPreferences {
    let path = get_preferences_file();
    if path.exists() {
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(prefs) = serde_json::from_str::<UserPreferences>(&raw) {
                return prefs;
            }
        }
    }
    UserPreferences::default()
}

#[tauri::command]
fn save_user_theme(theme: String) -> Result<UserPreferences, String> {
    let normalized = if theme == "cream" { "cream" } else { "night" }.to_string();
    let prefs = UserPreferences { theme: normalized };
    let json = serde_json::to_string_pretty(&prefs).map_err(|e| e.to_string())?;
    fs::write(get_preferences_file(), json).map_err(|e| e.to_string())?;
    Ok(prefs)
}

#[tauri::command]
fn get_shield_state() -> ShieldState {
    realtime_shield::current_shields()
}

#[tauri::command]
fn update_shield_state(new_state: ShieldState) -> ShieldState {
    realtime_shield::save_shield_state(&new_state);
    let _ = extension_installer::set_browser_autoload_enabled(new_state.browser_extension_autoload);
    tray_indicator::notify_tray_updated();

    let enabled_count = [
        new_state.real_time_file_guard,
        new_state.web_browser_guard,
        new_state.ransomware_canary_guard,
        new_state.exploit_process_guard,
    ]
    .iter()
    .filter(|&&b| b)
    .count();
    let pct = enabled_count * 25;

    realtime_shield::log_security_event(
        "System",
        if pct == 100 {
            "Info"
        } else if pct >= 50 {
            "Medium"
        } else {
            "High"
        },
        &format!("Protection Level Now {}% ({}/4 Shields Active)", pct, enabled_count),
        "Endpoint & Browser Shields",
        if pct == 100 {
            "100% Protected"
        } else {
            "Reduced Protection"
        },
    );
    new_state
}

#[tauri::command]
async fn run_threat_scan(scan_type: String, custom_path: Option<String>) -> Result<ScanReport, String> {
    let max_files = match scan_type.as_str() {
        "quick" => 2500,
        "threat" => 8000,
        _ => 15000,
    };

    let st = scan_type.clone();
    let report = tauri::async_runtime::spawn_blocking(move || {
        scanner::execute_scan(&st, custom_path, max_files)
    })
    .await
    .map_err(|e| e.to_string())??;

    realtime_shield::log_security_event(
        "File Guard",
        if report.detections.is_empty() {
            "Info"
        } else {
            "High"
        },
        &format!(
            "{} Scan Completed ({} files inspected)",
            scan_type.to_uppercase(),
            report.scanned_files
        ),
        &format!("{} threat(s) detected", report.detections.len()),
        if report.detections.is_empty() {
            "System Clean"
        } else {
            "Action Required"
        },
    );

    Ok(report)
}

#[tauri::command]
fn create_eicar_test_file() -> Result<String, String> {
    let target_dir = dirs::download_dir().unwrap_or_else(std::env::temp_dir);
    let test_file = target_dir.join("genesis_seek_eicar_test.txt");
    let eicar_str = scanner::eicar_test_string();
    fs::write(&test_file, eicar_str).map_err(|e| e.to_string())?;
    let path_str = test_file.to_string_lossy().to_string();

    realtime_shield::log_security_event(
        "File Guard",
        "Medium",
        "Safe EICAR Verification File Created",
        &path_str,
        "Ready for Scan / Real-Time Intercept",
    );

    Ok(path_str)
}

#[tauri::command]
fn quarantine_threat(
    file_path: String,
    threat_name: String,
    severity: String,
    sha256: String,
) -> Result<QuarantinedItem, String> {
    let item = quarantine::quarantine_file(&file_path, &threat_name, &severity, &sha256)?;
    realtime_shield::log_security_event(
        "Quarantine Vault",
        &severity,
        &format!("Threat Isolated: {}", threat_name),
        &file_path,
        "ChaCha20-Poly1305 Encrypted (.gvault)",
    );
    Ok(item)
}

#[tauri::command]
fn get_quarantine_list() -> Vec<QuarantinedItem> {
    quarantine::list_quarantined_items()
}

#[tauri::command]
fn restore_from_quarantine(id: String) -> Result<String, String> {
    let path = quarantine::restore_quarantined_file(&id)?;
    realtime_shield::log_security_event(
        "Quarantine Vault",
        "Info",
        "File Restored & Allowlisted",
        &path,
        "Restored",
    );
    Ok(path)
}

#[tauri::command]
fn delete_from_quarantine(id: String) -> Result<(), String> {
    quarantine::delete_quarantined_file(&id)?;
    realtime_shield::log_security_event(
        "Quarantine Vault",
        "Info",
        "Threat Permanently Shredded",
        &id,
        "Zero-Filled & Deleted",
    );
    Ok(())
}

#[tauri::command]
async fn get_processes_and_risks() -> Result<Vec<ProcessRiskItem>, String> {
    tauri::async_runtime::spawn_blocking(process_guard::inspect_running_processes)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn kill_suspicious_process(pid: u32) -> Result<String, String> {
    let msg = process_guard::terminate_process(pid)?;
    realtime_shield::log_security_event(
        "Process Guard",
        "High",
        "Process Terminated by User",
        &format!("PID {}", pid),
        "Terminated",
    );
    Ok(msg)
}

#[tauri::command]
fn get_persistence_items() -> Vec<PersistenceEntry> {
    process_guard::inspect_persistence_hooks()
}

#[tauri::command]
fn check_url_reputation(url: String) -> UrlCheckResult {
    let res = realtime_shield::evaluate_url_safety(&url);
    if !res.safe {
        realtime_shield::log_security_event(
            "Browser Guard",
            "High",
            &format!("Blocked {}: {}", res.category, res.domain),
            &res.url,
            "Blocked",
        );
    }
    res
}

#[tauri::command]
fn get_security_events() -> Vec<SecurityEvent> {
    SECURITY_EVENTS
        .lock()
        .map(|e| e.clone())
        .unwrap_or_default()
}

#[tauri::command]
fn get_feed_status() -> ThreatFeedStatus {
    threat_intel_and_net::get_threat_feed_status()
}

#[tauri::command]
async fn sync_threat_feeds() -> Result<ThreatFeedStatus, String> {
    tauri::async_runtime::spawn_blocking(threat_intel_and_net::sync_threat_intelligence_feeds)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sync_threat_intelligence() -> Result<ThreatFeedStatus, String> {
    tauri::async_runtime::spawn_blocking(threat_intel_and_net::sync_threat_intelligence)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_network_connections() -> Vec<NetworkConnectionItem> {
    threat_intel_and_net::inspect_active_network_connections()
}

#[tauri::command]
fn get_virustotal_status() -> VtConfigStatus {
    threat_intel_and_net::get_vt_config_status()
}

#[tauri::command]
fn save_virustotal_config(
    api_key: Option<String>,
    auto_check_suspicious: bool,
) -> Result<VtConfigStatus, String> {
    threat_intel_and_net::update_vt_config(api_key, auto_check_suspicious)
}

#[tauri::command]
fn clear_virustotal_key() -> Result<VtConfigStatus, String> {
    threat_intel_and_net::clear_vt_api_key()
}

#[tauri::command]
async fn virustotal_lookup(target: String) -> Result<VtScanReport, String> {
    tauri::async_runtime::spawn_blocking(move || threat_intel_and_net::vt_check_target(&target))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn check_app_update() -> Result<AppUpdateInfo, String> {
    tauri::async_runtime::spawn_blocking(threat_intel_and_net::check_github_update)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn install_app_update() -> Result<AppUpdateInstallResult, String> {
    tauri::async_runtime::spawn_blocking(threat_intel_and_net::install_github_update)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn sync_rule_pack() -> Result<threat_intel_and_net::RulePackSyncResult, String> {
    tauri::async_runtime::spawn_blocking(threat_intel_and_net::sync_live_rule_pack)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn sync_full_malware_corpus() -> Result<threat_intel_and_net::FullCorpusSyncResult, String> {
    tauri::async_runtime::spawn_blocking(threat_intel_and_net::sync_full_malware_corpus)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn set_cloud_hash_lookup(enabled: bool) -> bool {
    threat_intel_and_net::set_cloud_hash_lookup_enabled(enabled);
    threat_intel_and_net::is_cloud_hash_lookup_enabled()
}

#[tauri::command]
fn get_detected_browsers() -> Vec<DetectedBrowser> {
    extension_installer::detect_installed_browsers()
}

#[tauri::command]
fn install_browser_guard_extension(browser_id: String) -> Result<ExtensionInstallResult, String> {
    extension_installer::install_extension_for_browser(&browser_id)
}

#[tauri::command]
fn open_browser_extension_folder() -> Result<String, String> {
    extension_installer::open_extension_directory()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryTelemetry {
    pub pid: u32,
    pub rss_mb: f64,
    pub private_mb: f64,
}

#[tauri::command]
fn get_live_memory_usage() -> MemoryTelemetry {
    let pid = std::process::id();

    #[cfg(target_os = "linux")]
    {
        let mut rss_kb: u64 = 0;
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(num_str) = rest.split_whitespace().next() {
                        rss_kb = num_str.parse::<u64>().unwrap_or(0);
                    }
                    break;
                }
            }
        }

        let mut priv_kb: u64 = 0;
        if let Ok(rollup) = fs::read_to_string("/proc/self/smaps_rollup") {
            for line in rollup.lines() {
                if line.starts_with("Private_Clean:") || line.starts_with("Private_Dirty:") {
                    if let Some(num_str) = line.split_whitespace().nth(1) {
                        priv_kb += num_str.parse::<u64>().unwrap_or(0);
                    }
                }
            }
        }

        let rss_mb = ((rss_kb as f64 / 1024.0) * 10.0).round() / 10.0;
        let private_mb = if priv_kb > 0 {
            ((priv_kb as f64 / 1024.0) * 10.0).round() / 10.0
        } else {
            rss_mb
        };

        return MemoryTelemetry {
            pid,
            rss_mb,
            private_mb,
        };
    }

    #[cfg(not(target_os = "linux"))]
    {
        use sysinfo::{Pid, System};
        let mut sys = System::new();
        let sys_pid = Pid::from_u32(pid);
        sys.refresh_process(sys_pid);
        let bytes = sys.process(sys_pid).map(|p| p.memory()).unwrap_or(0);
        let rss_mb = ((bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0;
        MemoryTelemetry {
            pid,
            rss_mb,
            private_mb: rss_mb,
        }
    }
}

#[tauri::command]
fn minimize_to_bar(app: tauri::AppHandle) -> Result<(), String> {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.hide();
    }
    Ok(())
}

#[tauri::command]
fn audit_linux_kernel_mptcp() -> kernel_defense::LinuxKernelAudit {
    kernel_defense::audit_linux_kernel_mptcp()
}

#[tauri::command]
fn harden_linux_kernel_mptcp(disable_mptcp: bool) -> Result<kernel_defense::LinuxKernelAudit, String> {
    kernel_defense::harden_linux_kernel_mptcp(disable_mptcp)
}

#[tauri::command]
fn get_system_audit_report() -> system_audit::SystemAuditReport {
    system_audit::run_system_audit()
}

#[tauri::command]
fn apply_auto_hardening(fix_ids: Vec<String>) -> Result<system_audit::SystemAuditReport, String> {
    system_audit::apply_auto_hardening(fix_ids)
}

#[tauri::command]
fn inspect_email_gateway_sample(raw_email: String) -> scanner::EmailGatewayReport {
    let report = scanner::inspect_raw_email_gateway("ui://mail-gateway.eml", raw_email.as_bytes(), 0);
    if !report.safe {
        realtime_shield::log_security_event(
            "Mail Gateway",
            &report.severity,
            &format!(
                "Mail Gateway Blocked {}: {}",
                report.verdict,
                report.threat_name.as_deref().unwrap_or("Heur.Mail.GatewayThreat")
            ),
            &format!("From: {} | Subject: {}", report.sender_from, report.subject),
            &report.verdict,
        );
    }
    report
}

#[tauri::command]
fn get_network_gateway_status() -> threat_intel_and_net::NetworkGatewayStatus {
    threat_intel_and_net::get_network_gateway_status()
}

#[tauri::command]
fn toggle_network_gateway_sinkhole(
    enable: bool,
) -> Result<threat_intel_and_net::NetworkGatewayStatus, String> {
    threat_intel_and_net::set_network_gateway_sinkhole(enable)
}

#[tauri::command]
fn toggle_http_gateway_api(
    enable: bool,
) -> Result<threat_intel_and_net::NetworkGatewayStatus, String> {
    threat_intel_and_net::set_http_gateway_enabled(enable)
}

#[cfg(target_os = "linux")]
fn ensure_linux_autostart_configured() {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return,
    };

    let local_bin_dir = home.join(".local/bin");
    let local_bin_path = local_bin_dir.join("genesis-seek");

    let raw_exe_path = if let Ok(appimage) = std::env::var("APPIMAGE") {
        let p = PathBuf::from(appimage);
        if p.to_string_lossy().starts_with("/tmp/") {
            std::env::current_exe().unwrap_or(p)
        } else {
            p
        }
    } else if let Ok(current) = std::env::current_exe() {
        current
    } else {
        local_bin_path.clone()
    };

    // Never allow a temporary /tmp/ extracted AppImage path to be written into .desktop or systemd!
    let exe_path = if raw_exe_path.to_string_lossy().starts_with("/tmp/") {
        let _ = fs::create_dir_all(&local_bin_dir);
        if let Ok(cur) = std::env::current_exe() {
            let staged = local_bin_path.with_extension("tmp");
            if fs::copy(&cur, &staged).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
                }
                let _ = fs::rename(&staged, &local_bin_path);
            }
        }
        local_bin_path
    } else {
        raw_exe_path
    };

    let exe_str = exe_path.to_string_lossy().to_string();

    // 1. Applications menu launcher (.desktop)
    let apps_dir = home.join(".local/share/applications");
    let _ = fs::create_dir_all(&apps_dir);
    let desktop_content = format!(
        "[Desktop Entry]\n\
        Type=Application\n\
        Name=Genesis Seek\n\
        Comment=Endpoint Threat Defense & Browser Guard\n\
        Exec=env APPIMAGE_EXTRACT_AND_RUN=1 \"{}\"\n\
        Icon=genesis-seek\n\
        Terminal=false\n\
        Categories=Utility;Security;System;\n\
        StartupWMClass=genesis-seek\n\
        StartupNotify=true\n",
        exe_str
    );
    let _ = fs::write(apps_dir.join("genesis-seek.desktop"), desktop_content);

    // 2. Configure autostart on boot (Systemd user service preferred, fallback to XDG Autostart)
    let systemd_dir = home.join(".config/systemd/user");
    let autostart_dir = home.join(".config/autostart");
    let autostart_file = autostart_dir.join("genesis-seek.desktop");

    let has_systemd = std::process::Command::new("systemctl")
        .args(["--user", "status"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if has_systemd && fs::create_dir_all(&systemd_dir).is_ok() {
        let service_content = format!(
            "[Unit]\n\
            Description=Genesis Seek Enterprise Real-Time Shield\n\
            After=graphical-session.target network.target\n\n\
            [Service]\n\
            Type=simple\n\
            ExecStart=\"{}\" --minimized\n\
            Restart=on-failure\n\
            RestartSec=5\n\
            Environment=\"WEBKIT_DISABLE_DMABUF_RENDERER=1\"\n\
            Environment=\"WEBKIT_DISABLE_COMPOSITING_MODE=1\"\n\
            Environment=\"APPIMAGE_EXTRACT_AND_RUN=1\"\n\n\
            [Install]\n\
            WantedBy=default.target\n",
            exe_str
        );
        let service_file = systemd_dir.join("genesis-seek.service");
        let existing = fs::read_to_string(&service_file).unwrap_or_default();
        if existing != service_content {
            let _ = fs::write(&service_file, service_content);
            let _ = std::process::Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .output();
            let _ = std::process::Command::new("systemctl")
                .args(["--user", "enable", "genesis-seek.service"])
                .output();
        }
        // Remove redundant XDG autostart entry so it doesn't launch two instances on boot
        if autostart_file.exists() {
            let _ = fs::remove_file(autostart_file);
        }
    } else {
        // Fallback for non-systemd distros: XDG Autostart
        let _ = fs::create_dir_all(&autostart_dir);
        let autostart_content = format!(
            "[Desktop Entry]\n\
            Type=Application\n\
            Name=Genesis Seek\n\
            Comment=Endpoint Threat Defense & Browser Guard (Background Shield)\n\
            Exec=env APPIMAGE_EXTRACT_AND_RUN=1 \"{}\" --minimized\n\
            Icon=genesis-seek\n\
            Terminal=false\n\
            Categories=Utility;Security;System;\n\
            StartupWMClass=genesis-seek\n\
            X-GNOME-Autostart-enabled=true\n\
            StartupNotify=false\n",
            exe_str
        );
        let _ = fs::write(autostart_file, autostart_content);
    }
}

#[cfg(target_os = "windows")]
fn ensure_windows_autostart_configured() {
    if let Some(roaming) = dirs::data_dir() {
        let startup_dir = roaming
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        if startup_dir.exists() {
            if let Ok(exe) = std::env::current_exe() {
                let cmd_file = startup_dir.join("GenesisSeek.cmd");
                if !cmd_file.exists() {
                    let cmd_content = format!("@echo off\r\nstart \"\" \"{}\" --minimized\r\n", exe.to_string_lossy());
                    let _ = fs::write(cmd_file, cmd_content);
                }
            }
        }
    }
}

fn main() {
    if std::env::args().any(|a| a == "--self-test" || a == "--version") {
        println!("genesis-seek {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    #[cfg(unix)]
    unsafe {
        extern "C" {
            fn signal(sig: std::ffi::c_int, handler: usize) -> usize;
        }
        signal(1, 1); // SIGHUP = 1, SIG_IGN = 1: Ignore terminal hangup so closing the terminal does not kill Genesis Seek
    }

    if std::env::args().any(|a| a == "--inject-firefox") {
        extension_installer::inject_firefox_cli_loop();
        return;
    }

    // When relaunched by the 1-Click Updater (--after-update), wait briefly before acquiring
    // the single-instance lock so the exiting parent process has completely released it.
    if std::env::args().any(|a| a == "--after-update") {
        std::thread::sleep(std::time::Duration::from_millis(1800));
    }

    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
            std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
        }
        if std::env::var_os("WEBKIT_DISABLE_COMPOSITING_MODE").is_none() {
            std::env::set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
        }
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            let is_minimized = args.iter().any(|a| a == "--minimized" || a == "--silent" || a == "--tray");
            if !is_minimized {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
            }
        }))
        .setup(|app| {
            tray_indicator::register_desktop_bar_indicator(app.handle().clone());
            threat_alert::set_alert_app_handle(app.handle().clone());

            let _ = extension_installer::setup_firefox_permanent_autoload();
            realtime_shield::spawn_realtime_file_watcher();
            realtime_shield::spawn_ransomware_canary();
            realtime_shield::spawn_process_monitor();
            realtime_shield::spawn_browser_guard_bridge();
            threat_intel_and_net::spawn_threat_feed_scheduler();

            #[cfg(target_os = "linux")]
            ensure_linux_autostart_configured();

            #[cfg(target_os = "windows")]
            ensure_windows_autostart_configured();

            let is_minimized = std::env::args().any(|a| a == "--minimized" || a == "--silent" || a == "--tray");
            if is_minimized {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }

            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_secs(12));
                let _ = threat_intel_and_net::sync_live_rule_pack();
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_user_preferences,
            save_user_theme,
            get_shield_state,
            update_shield_state,
            run_threat_scan,
            create_eicar_test_file,
            quarantine_threat,
            get_quarantine_list,
            restore_from_quarantine,
            delete_from_quarantine,
            get_processes_and_risks,
            kill_suspicious_process,
            get_persistence_items,
            check_url_reputation,
            get_security_events,
            get_feed_status,
            sync_threat_feeds,
            sync_threat_intelligence,
            get_network_connections,
            get_virustotal_status,
            save_virustotal_config,
            clear_virustotal_key,
            virustotal_lookup,
            check_app_update,
            install_app_update,
            sync_rule_pack,
            sync_full_malware_corpus,
            set_cloud_hash_lookup,
            get_detected_browsers,
            install_browser_guard_extension,
            open_browser_extension_folder,
            minimize_to_bar,
            get_live_memory_usage,
            audit_linux_kernel_mptcp,
            harden_linux_kernel_mptcp,
            get_system_audit_report,
            apply_auto_hardening,
            inspect_email_gateway_sample,
            get_network_gateway_status,
            toggle_network_gateway_sinkhole,
            toggle_http_gateway_api,
            threat_alert::get_pending_threat_alert,
            threat_alert::allowlist_and_trust_threat,
            threat_alert::quarantine_threat_file,
            threat_alert::dismiss_threat_alert,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Genesis Seek application");
}
