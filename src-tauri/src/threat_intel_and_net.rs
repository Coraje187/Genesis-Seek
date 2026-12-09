use crate::realtime_shield;
use crate::scanner;
use chrono::{DateTime, Utc};
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, RwLock};
use std::time::Duration;

const URLHAUS_HOSTFILE: &str = "https://urlhaus.abuse.ch/downloads/hostfile/";
const BAZAAR_RECENT_SHA256: &str = "https://bazaar.abuse.ch/export/txt/sha256/recent/";
const PHISHSTATS_CSV_FEED: &str = "https://phishstats.info/phish_score.csv";
const COMMUNITY_YARA_FEED: &str =
    "https://raw.githubusercontent.com/Yara-Rules/rules/master/malware/MALW_Ransomware.yar";
const MAX_FEED_BYTES: u64 = 25 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedSourceStatus {
    pub name: String,
    pub url: String,
    pub ok: bool,
    pub entries: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFeedStatus {
    pub version: String,
    pub total_hash_signatures: usize,
    pub total_web_indicators: usize,
    pub yara_heuristic_rules: usize,
    pub last_synced: Option<DateTime<Utc>>,
    pub last_intel_sync: Option<String>,
    pub shield_mode: String,
    pub encrypted_quarantine: bool,
    pub feed_sources: Vec<FeedSourceStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConnectionItem {
    pub protocol: String,
    pub local_address: String,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
    pub risk_level: String, // "Safe", "Suspicious", "Critical"
    pub reason: String,
}

fn feeds_dir() -> PathBuf {
    let dir = realtime_shield::app_config_dir().join("feeds");
    let _ = fs::create_dir_all(&dir);
    dir
}

fn load_cached_set(file: &str) -> HashSet<String> {
    fs::read_to_string(feeds_dir().join(file))
        .map(|raw| raw.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default()
}

/// Malicious hosts downloaded from abuse.ch URLhaus & PhishStats (cached on disk between runs).
pub static DYNAMIC_BAD_DOMAINS: Lazy<RwLock<HashSet<String>>> =
    Lazy::new(|| RwLock::new(load_cached_set("urlhaus_hosts.txt")));

/// Recent malware SHA-256 hashes downloaded from abuse.ch MalwareBazaar.
pub static DYNAMIC_HASHES: Lazy<RwLock<HashSet<String>>> =
    Lazy::new(|| RwLock::new(load_cached_set("bazaar_sha256.txt")));

static LAST_SOURCES: Lazy<Mutex<(Option<DateTime<Utc>>, Vec<FeedSourceStatus>)>> = Lazy::new(|| {
    let last = fs::read_to_string(feeds_dir().join("last_sync.txt"))
        .ok()
        .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
        .map(|d| d.with_timezone(&Utc));
    Mutex::new((last, Vec::new()))
});

pub fn last_synced_rfc3339() -> Option<String> {
    LAST_SOURCES
        .lock()
        .ok()
        .and_then(|g| g.0.map(|d| d.to_rfc3339()))
}

pub fn is_known_malware_hash(sha256: &str) -> bool {
    DYNAMIC_HASHES.read().map(|s| s.contains(sha256)).unwrap_or(false)
}

pub fn is_feed_bad_domain(domain: &str) -> bool {
    DYNAMIC_BAD_DOMAINS.read().map(|s| s.contains(domain)).unwrap_or(false)
}

const EMPTY_FILE_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const PROTECTED_SAFE_DOMAINS: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "github.com",
    "githubusercontent.com",
    "raw.githubusercontent.com",
    "githubassets.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "cloudflare.com",
    "1.1.1.1",
    "microsoft.com",
    "windowsupdate.com",
    "live.com",
    "office.com",
    "apple.com",
    "mozilla.org",
    "firefox.com",
    "ubuntu.com",
    "debian.org",
    "archlinux.org",
    "fedoraproject.org",
    "crates.io",
    "rust-lang.org",
    "virustotal.com",
    "abuse.ch",
];

fn validate_feed_body(body: String) -> Result<String, String> {
    let prefix: String = body
        .trim_start()
        .chars()
        .take(20)
        .collect::<String>()
        .to_ascii_lowercase();
    if prefix.starts_with("<!doctype html") || prefix.starts_with("<html") {
        return Err(
            "Rejected HTML response (possible captive portal or gateway error page)".to_string(),
        );
    }
    Ok(body)
}

/// Validate domain label structure (`4..=253`, alphabetic TLD >= 2) and prevent blocking
/// essential infrastructure or repository domains if a feed is poisoned or corrupted.
pub fn is_valid_and_blockable_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.len() < 4 || d.len() > 253 || !d.contains('.') || d.contains("..") {
        return false;
    }
    if !d
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return false;
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2
        || labels
            .iter()
            .any(|lbl| lbl.is_empty() || lbl.len() > 63 || lbl.starts_with('-') || lbl.ends_with('-'))
    {
        return false;
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    if PROTECTED_SAFE_DOMAINS
        .iter()
        .any(|&safe| d == safe || d.ends_with(&format!(".{}", safe)))
    {
        return false;
    }
    true
}

fn fetch_text(url: &str) -> Result<String, String> {
    use std::io::Read;

    if let Ok(client) = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("GenesisSeek/0.3 (+zero-telemetry-threat-feed)")
        .build()
    {
        if let Ok(resp) = client.get(url).send() {
            if resp.status().is_success() {
                let mut body = String::new();
                if resp
                    .take(MAX_FEED_BYTES)
                    .read_to_string(&mut body)
                    .is_ok()
                    && !body.is_empty()
                {
                    return validate_feed_body(body);
                }
            }
        }
    }

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .user_agent("GenesisSeek/0.3 (+zero-telemetry-threat-feed)")
        .build();
    let resp = agent.get(url).call().map_err(|e| e.to_string())?;
    let mut body = String::new();
    resp.into_reader()
        .take(MAX_FEED_BYTES)
        .read_to_string(&mut body)
        .map_err(|e| e.to_string())?;
    validate_feed_body(body)
}

fn parse_urlhaus_hosts(body: &str) -> HashSet<String> {
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut parts = l.split_whitespace();
            let ip = parts.next()?;
            if ip != "127.0.0.1" && ip != "0.0.0.0" {
                return None;
            }
            let dom = parts.next()?.to_ascii_lowercase();
            is_valid_and_blockable_domain(&dom).then_some(dom)
        })
        .collect()
}

fn parse_phishstats_domains(body: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for line in body.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // PhishStats CSV format: "date","score","url","ip"
        for field in line.split(',') {
            let unquoted = field.trim().trim_matches('"');
            if unquoted.starts_with("http://") || unquoted.starts_with("https://") {
                let dom = extract_domain_simple(unquoted).to_ascii_lowercase();
                if is_valid_and_blockable_domain(&dom) {
                    out.insert(dom);
                }
            }
        }
    }
    out
}

fn parse_sha256_list(body: &str) -> HashSet<String> {
    body.lines()
        .map(str::trim)
        .filter(|l| l.len() == 64 && l.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|l| l.to_ascii_lowercase())
        .filter(|h| h != EMPTY_FILE_SHA256)
        .collect()
}

fn sync_one(
    name: &str,
    url: &str,
    cache_file: &str,
    parse: fn(&str) -> HashSet<String>,
    target: &RwLock<HashSet<String>>,
) -> FeedSourceStatus {
    match fetch_text(url).map(|body| parse(&body)) {
        Ok(set) if !set.is_empty() => {
            let mut sorted: Vec<&String> = set.iter().collect();
            sorted.sort();
            let joined = sorted.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n");
            let _ = fs::write(feeds_dir().join(cache_file), joined);
            let entries = set.len();
            if let Ok(mut t) = target.write() {
                *t = set;
            }
            FeedSourceStatus { name: name.into(), url: url.into(), ok: true, entries, error: None }
        }
        Ok(_) => FeedSourceStatus {
            name: name.into(),
            url: url.into(),
            ok: false,
            entries: target.read().map(|s| s.len()).unwrap_or(0),
            error: Some("Feed returned no entries; keeping cached copy".into()),
        },
        Err(e) => FeedSourceStatus {
            name: name.into(),
            url: url.into(),
            ok: false,
            entries: target.read().map(|s| s.len()).unwrap_or(0),
            error: Some(format!("{} (keeping cached copy)", e)),
        },
    }
}

/// Download Abuse.ch MalwareBazaar SHA-256 hashes (batch insert into SQLite `threat_hashes.db`),
/// Abuse.ch URLhaus & PhishStats malicious domains (syncing `browser-extension/rules.json`),
/// and community YARA rules (hot-reloading `ScannerEngine`).
/// Blocking — call from a background thread or `spawn_blocking`.
pub fn sync_threat_intelligence_feeds() -> ThreatFeedStatus {
    let mut sources = vec![
        sync_one(
            "abuse.ch URLhaus malicious hosts",
            URLHAUS_HOSTFILE,
            "urlhaus_hosts.txt",
            parse_urlhaus_hosts,
            &DYNAMIC_BAD_DOMAINS,
        ),
        sync_one(
            "abuse.ch MalwareBazaar recent SHA-256",
            BAZAAR_RECENT_SHA256,
            "bazaar_sha256.txt",
            parse_sha256_list,
            &DYNAMIC_HASHES,
        ),
    ];

    // 1. Batch-insert MalwareBazaar SHA-256 hashes into local SQLite `threat_hashes.db` for O(1) indexed queries
    if let Ok(hashes) = DYNAMIC_HASHES.read() {
        if !hashes.is_empty() {
            let batch: Vec<(String, String, String, String)> = hashes
                .iter()
                .map(|h| {
                    (
                        h.clone(),
                        "ThreatFeed.MalwareBazaar.SHA256".to_string(),
                        "ThreatFeed.Hash".to_string(),
                        "Critical".to_string(),
                    )
                })
                .collect();
            let _ = scanner::batch_insert_threat_hashes(&batch);
        }
    }

    // 2. Pull PhishStats active phishing URLs/domains and merge into DYNAMIC_BAD_DOMAINS
    match fetch_text(PHISHSTATS_CSV_FEED).map(|b| parse_phishstats_domains(&b)) {
        Ok(phish_set) if !phish_set.is_empty() => {
            let count = phish_set.len();
            if let Ok(mut doms) = DYNAMIC_BAD_DOMAINS.write() {
                doms.extend(phish_set);
            }
            sources.push(FeedSourceStatus {
                name: "PhishStats active phishing domains".into(),
                url: PHISHSTATS_CSV_FEED.into(),
                ok: true,
                entries: count,
                error: None,
            });
        }
        Ok(_) => sources.push(FeedSourceStatus {
            name: "PhishStats active phishing domains".into(),
            url: PHISHSTATS_CSV_FEED.into(),
            ok: false,
            entries: 0,
            error: Some("No new entries returned".into()),
        }),
        Err(e) => sources.push(FeedSourceStatus {
            name: "PhishStats active phishing domains".into(),
            url: PHISHSTATS_CSV_FEED.into(),
            ok: false,
            entries: 0,
            error: Some(format!("{} (keeping cached domains)", e)),
        }),
    }

    // 3. Dynamically compile top active malicious domains into Chromium/Firefox DeclarativeNetRequest `rules.json`
    if let Ok(doms) = DYNAMIC_BAD_DOMAINS.read() {
        let _ = crate::extension_installer::sync_dynamic_browser_rules(&doms);
    }

    // 4. Pull curated community YARA rules into `rules/community_threat_feed.yar` and hot-reload ScannerEngine
    let yara_target = scanner::rules_directory().join("community_threat_feed.yar");
    match fetch_text(COMMUNITY_YARA_FEED) {
        Ok(yara_body) if yara_body.contains("rule ") => {
            let _ = fs::write(&yara_target, &yara_body);
            let total_rules = scanner::reload_yara_rules();
            sources.push(FeedSourceStatus {
                name: "Community YARA Rules (Hot-Reloaded)".into(),
                url: COMMUNITY_YARA_FEED.into(),
                ok: true,
                entries: total_rules,
                error: None,
            });
        }
        Ok(_) => {
            let total_rules = scanner::reload_yara_rules();
            sources.push(FeedSourceStatus {
                name: "Community YARA Rules (Local Ruleset)".into(),
                url: COMMUNITY_YARA_FEED.into(),
                ok: true,
                entries: total_rules,
                error: None,
            });
        }
        Err(e) => {
            let total_rules = scanner::reload_yara_rules();
            sources.push(FeedSourceStatus {
                name: "Community YARA Rules (Cached)".into(),
                url: COMMUNITY_YARA_FEED.into(),
                ok: total_rules > 0,
                entries: total_rules,
                error: Some(format!("{} (using local rules/ directory)", e)),
            });
        }
    }

    let any_ok = sources.iter().any(|s| s.ok);
    if let Ok(mut last) = LAST_SOURCES.lock() {
        if any_ok {
            let now = Utc::now();
            last.0 = Some(now);
            let _ = fs::write(feeds_dir().join("last_sync.txt"), now.to_rfc3339());
        }
        last.1 = sources.clone();
    }

    let status = get_threat_feed_status();
    let failed: Vec<&str> = sources.iter().filter(|s| !s.ok).map(|s| s.name.as_str()).collect();
    realtime_shield::log_security_event(
        "Threat Intel",
        if failed.is_empty() { "Info" } else { "Medium" },
        &if failed.is_empty() {
            "Threat Feeds, SQLite DB & YARA Rules Synced".to_string()
        } else {
            format!("Threat Feed Sync Completed ({} partial)", failed.len())
        },
        &format!(
            "{} hashes • {} malicious hosts • {} YARA/heuristic rules",
            status.total_hash_signatures, status.total_web_indicators, status.yara_heuristic_rules
        ),
        if failed.is_empty() { "Updated" } else { "Partially Updated" },
    );
    status
}

/// Alias matching the enterprise upgrade specification `sync_threat_intelligence()`.
pub fn sync_threat_intelligence() -> ThreatFeedStatus {
    sync_threat_intelligence_feeds()
}

/// Background scheduler that syncs zero-telemetry community threat feeds on startup (if stale)
/// and every 6 hours thereafter.
pub fn spawn_threat_feed_scheduler() {
    std::thread::spawn(move || {
        // Hydrate SQLite DB with any cached MalwareBazaar hashes on startup
        if let Ok(hashes) = DYNAMIC_HASHES.read() {
            if !hashes.is_empty() && scanner::sqlite_hash_count() <= scanner::builtin_hash_count() {
                let batch: Vec<(String, String, String, String)> = hashes
                    .iter()
                    .map(|h| {
                        (
                            h.clone(),
                            "ThreatFeed.MalwareBazaar.SHA256".to_string(),
                            "ThreatFeed.Hash".to_string(),
                            "Critical".to_string(),
                        )
                    })
                    .collect();
                let _ = scanner::batch_insert_threat_hashes(&batch);
            }
        }
        if let Ok(doms) = DYNAMIC_BAD_DOMAINS.read() {
            if !doms.is_empty() {
                let _ = crate::extension_installer::sync_dynamic_browser_rules(&doms);
            }
        }

        // Initial background sync 20 seconds after launch if feeds haven't been synced in the last 6 hours
        std::thread::sleep(Duration::from_secs(20));
        let needs_initial_sync = LAST_SOURCES
            .lock()
            .ok()
            .and_then(|g| g.0)
            .map(|t| (Utc::now() - t).num_hours() >= 6)
            .unwrap_or(true);
        if needs_initial_sync {
            let _ = sync_threat_intelligence_feeds();
        }

        loop {
            std::thread::sleep(Duration::from_secs(6 * 3600));
            let _ = sync_threat_intelligence_feeds();
        }
    });
}

pub fn get_threat_feed_status() -> ThreatFeedStatus {
    let mem_hashes = DYNAMIC_HASHES.read().map(|s| s.len()).unwrap_or(0);
    let sqlite_hashes = scanner::sqlite_hash_count();
    let total_hashes = sqlite_hashes.max(scanner::builtin_hash_count() + mem_hashes);
    let hosts = DYNAMIC_BAD_DOMAINS.read().map(|s| s.len()).unwrap_or(0);
    let (last_synced, mut sources) = LAST_SOURCES
        .lock()
        .map(|g| g.clone())
        .unwrap_or((None, Vec::new()));

    if sources.is_empty() {
        sources = vec![
            FeedSourceStatus { name: "abuse.ch URLhaus malicious hosts".into(), url: URLHAUS_HOSTFILE.into(), ok: hosts > 0, entries: hosts, error: None },
            FeedSourceStatus { name: "abuse.ch MalwareBazaar recent SHA-256 (SQLite)".into(), url: BAZAAR_RECENT_SHA256.into(), ok: total_hashes > scanner::builtin_hash_count(), entries: total_hashes, error: None },
            FeedSourceStatus { name: "PhishStats active phishing domains".into(), url: PHISHSTATS_CSV_FEED.into(), ok: hosts > 0, entries: hosts, error: None },
            FeedSourceStatus { name: "YARA-X & Heuristic Pattern Engine (rules/)".into(), url: COMMUNITY_YARA_FEED.into(), ok: true, entries: scanner::heuristic_rule_count(), error: None },
        ];
    }

    ThreatFeedStatus {
        version: last_synced
            .map(|d| d.format("%Y.%m.%d-%H%M").to_string())
            .unwrap_or_else(|| "built-in + local SQLite".to_string()),
        total_hash_signatures: total_hashes,
        total_web_indicators: realtime_shield::builtin_bad_domain_count() + hosts,
        yara_heuristic_rules: scanner::heuristic_rule_count(),
        last_synced,
        last_intel_sync: last_synced.map(|d| d.to_rfc3339()),
        shield_mode: realtime_shield::get_active_shield_mode(),
        encrypted_quarantine: true,
        feed_sources: sources,
    }
}

/// Inspect active TCP sockets (Linux `/proc/net/tcp` + `/proc/net/tcp6`, Windows `netstat -ano`)
/// to flag reverse-shell ports, Stratum mining pools, IRC C2, Tor proxies, exposed NFS (`:2049`),
/// and WAN SMB/LDAP connections.
pub fn inspect_active_network_connections() -> Vec<NetworkConnectionItem> {
    #[allow(unused_mut)]
    let mut list = Vec::new();

    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = fs::read_to_string("/proc/net/tcp") {
            for line in content.lines().skip(1).take(100) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 4 {
                    continue;
                }
                let (local_ip, local_port) = parse_proc_hex_ip_port(parts[1]);
                let (remote_ip, remote_port) = parse_proc_hex_ip_port(parts[2]);
                let state = map_linux_tcp_state(parts[3]);
                let (risk_level, reason) =
                    evaluate_socket_risk(local_port, &local_ip, remote_port, &remote_ip, state);
                list.push(NetworkConnectionItem {
                    protocol: "TCPv4".to_string(),
                    local_address: format!("{}:{}", local_ip, local_port),
                    remote_address: format!("{}:{}", remote_ip, remote_port),
                    remote_port,
                    state: state.to_string(),
                    risk_level,
                    reason,
                });
            }
        }

        if let Ok(content) = fs::read_to_string("/proc/net/tcp6") {
            for line in content.lines().skip(1).take(100) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 4 {
                    continue;
                }
                let (local_ip, local_port) = parse_proc_hex_ipv6_port(parts[1]);
                let (remote_ip, remote_port) = parse_proc_hex_ipv6_port(parts[2]);
                let state = map_linux_tcp_state(parts[3]);
                let (risk_level, reason) =
                    evaluate_socket_risk(local_port, &local_ip, remote_port, &remote_ip, state);
                list.push(NetworkConnectionItem {
                    protocol: "TCPv6".to_string(),
                    local_address: format!("[{}]:{}", local_ip, local_port),
                    remote_address: format!("[{}]:{}", remote_ip, remote_port),
                    remote_port,
                    state: state.to_string(),
                    risk_level,
                    reason,
                });
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(output) = std::process::Command::new("netstat")
            .args(["-ano", "-p", "TCP"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 4 || !parts[0].eq_ignore_ascii_case("TCP") {
                    continue;
                }
                let local = parts[1].to_string();
                let local_port = local
                    .rsplit(':')
                    .next()
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap_or(0);
                let remote = parts[2].to_string();
                let remote_port = remote
                    .rsplit(':')
                    .next()
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap_or(0);
                let state = parts[3];
                let (risk_level, reason) =
                    evaluate_socket_risk(local_port, &local, remote_port, &remote, state);
                list.push(NetworkConnectionItem {
                    protocol: if local.starts_with('[') || remote.starts_with('[') {
                        "TCPv6".to_string()
                    } else {
                        "TCP".to_string()
                    },
                    local_address: local,
                    remote_address: remote,
                    remote_port,
                    state: state.to_string(),
                    risk_level,
                    reason,
                });
                if list.len() >= 120 {
                    break;
                }
            }
        }
    }

    // Risky sockets first.
    list.sort_by_key(|c| match c.risk_level.as_str() {
        "Critical" => 0,
        "Suspicious" => 1,
        _ => 2,
    });
    list
}

#[cfg(target_os = "linux")]
fn map_linux_tcp_state(hex_state: &str) -> &'static str {
    match hex_state {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "06" => "TIME_WAIT",
        "08" => "CLOSE_WAIT",
        "0A" => "LISTEN",
        _ => "OTHER",
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_hex_ip_port(hex_addr: &str) -> (String, u16) {
    let mut split = hex_addr.split(':');
    let ip_hex = split.next().unwrap_or("00000000");
    let port_hex = split.next().unwrap_or("0000");
    let port = u16::from_str_radix(port_hex, 16).unwrap_or(0);
    if let Ok(num) = u32::from_str_radix(ip_hex, 16) {
        // /proc/net/tcp stores IPv4 in host (little-endian) byte order.
        let b = num.to_le_bytes();
        return (format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]), port);
    }
    ("0.0.0.0".to_string(), port)
}

#[cfg(target_os = "linux")]
pub(crate) fn parse_proc_hex_ipv6_port(hex_addr: &str) -> (String, u16) {
    let mut split = hex_addr.split(':');
    let ip_hex = split.next().unwrap_or("");
    let port_hex = split.next().unwrap_or("0000");
    let port = u16::from_str_radix(port_hex, 16).unwrap_or(0);
    if ip_hex.len() == 32 {
        // /proc/net/tcp6 stores four 32-bit words in host (little-endian) byte order.
        let mut octets = [0u8; 16];
        let mut ok = true;
        for i in 0..4 {
            if let Ok(word) = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16) {
                let le = word.to_le_bytes();
                octets[i * 4..i * 4 + 4].copy_from_slice(&le);
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            let addr = std::net::Ipv6Addr::from(octets);
            return (addr.to_string(), port);
        }
    }
    ("::".to_string(), port)
}

fn is_private_or_loopback_ip(ip_or_addr: &str) -> bool {
    let trimmed = ip_or_addr.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(trimmed)
    } else if trimmed.matches(':').count() == 1 {
        // IPv4:port format
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        // Bare IPv4 or bare IPv6
        trimmed
    };
    let host = host.split('%').next().unwrap_or(host).trim();

    if host.is_empty() || host == "*" {
        return true;
    }

    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
            }
            std::net::IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return v4.is_loopback()
                        || v4.is_private()
                        || v4.is_link_local()
                        || v4.is_unspecified();
                }
                let seg0 = v6.segments()[0];
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
                    || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 unique local (ULA)
            }
        };
    }

    false
}

fn evaluate_socket_risk(
    local_port: u16,
    local: &str,
    remote_port: u16,
    remote: &str,
    state: &str,
) -> (String, String) {
    if state.eq_ignore_ascii_case("LISTEN") || state.eq_ignore_ascii_case("LISTENING") {
        let local_is_loopback = local.starts_with("127.")
            || local == "::1"
            || local.starts_with("[::1]");
        if local_port == 2049 && !local_is_loopback {
            return (
                "Critical".to_string(),
                "Exposed NFS server listener (Port 2049) — CVE-2026-99362 (NFS2ROOT) remote root risk"
                    .to_string(),
            );
        }
        if local_port == 389 && !local_is_loopback {
            return (
                "Suspicious".to_string(),
                "Unencrypted LDAP listener (Port 389) — CVE-2026-119958 / CVE-2026-70229 / CVE-2026-134624 exposure"
                    .to_string(),
            );
        }
        if local_port == 2000 && !local_is_loopback {
            return (
                "Critical".to_string(),
                "Exposed Bandwidth Test / btest listener (Port 2000) — CVE-2026-67277 (MikroTik RouterOS KEV) risk"
                    .to_string(),
            );
        }
        return ("Safe".to_string(), "Listening socket".to_string());
    }
    evaluate_port_risk(remote_port, remote)
}

fn evaluate_port_risk(port: u16, remote: &str) -> (String, String) {
    match port {
        4444 | 1337 | 31337 => (
            "Critical".to_string(),
            "Known Metasploit / reverse-shell default C2 port".to_string(),
        ),
        445 | 139 if !is_private_or_loopback_ip(remote) => (
            "Critical".to_string(),
            "Outbound WAN SMB connection (Port 445/139) — NTLM credential relay / CVE-2024-43451 risk"
                .to_string(),
        ),
        389 | 636 if !is_private_or_loopback_ip(remote) => (
            "Suspicious".to_string(),
            "Outbound WAN LDAP/LDAPS connection (Port 389/636) — CVE-2026-119958 / CVE-2026-134624 LDAP SSRF risk"
                .to_string(),
        ),
        2000 if !is_private_or_loopback_ip(remote) => (
            "Suspicious".to_string(),
            "WAN MikroTik btest / Bandwidth Test port (2000) — CVE-2026-67277 (CISA KEV) risk"
                .to_string(),
        ),
        3544 if !is_private_or_loopback_ip(remote) => (
            "Suspicious".to_string(),
            "WAN Teredo / Xbox Live Networking port (3544) — CVE-2026-112967 exposure"
                .to_string(),
        ),
        3333 | 14444 | 45700 => (
            "Suspicious".to_string(),
            "Common Stratum cryptocurrency mining pool port".to_string(),
        ),
        6667 | 6697 => (
            "Suspicious".to_string(),
            "IRC command & control communication port".to_string(),
        ),
        9050 | 9150 => (
            "Suspicious".to_string(),
            "Tor SOCKS proxy relay port".to_string(),
        ),
        0 => ("Safe".to_string(), "Listening socket".to_string()),
        _ => {
            if remote.starts_with("127.") || remote.starts_with("[::1]") || remote == "::1" {
                ("Safe".to_string(), "Localhost connection".to_string())
            } else {
                ("Safe".to_string(), "Standard outbound socket".to_string())
            }
        }
    }
}

// ============================================================================
// OS Network & DNS Sinkhole Gateway Protection
// ============================================================================

const SINKHOLE_START_MARKER: &str = "# >>> GENESIS SEEK NETWORK GATEWAY SINKHOLE START >>>";
const SINKHOLE_END_MARKER: &str = "# <<< GENESIS SEEK NETWORK GATEWAY SINKHOLE END <<<";
const MAX_SINKHOLE_HOSTS: usize = 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkGatewayStatus {
    pub sinkhole_enabled: bool,
    pub http_gateway_enabled: bool,
    pub os_hosts_synced: bool,
    pub sinkholed_domains_count: usize,
    pub local_sinkhole_path: String,
    pub os_hosts_path: String,
    pub mail_gateway_endpoint: String,
    pub stream_gateway_endpoint: String,
    pub status_message: String,
}

fn gateway_state_path() -> PathBuf {
    feeds_dir().join("gateway_sinkhole_enabled.txt")
}

fn http_gateway_state_path() -> PathBuf {
    feeds_dir().join("http_gateway_enabled.txt")
}

pub fn is_http_gateway_enabled() -> bool {
    fs::read_to_string(http_gateway_state_path())
        .map(|s| s.trim() == "1" || s.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn local_sinkhole_hosts_path() -> PathBuf {
    feeds_dir().join("genesis_gateway_sinkhole.hosts")
}

fn os_hosts_file_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(sys_root)
            .join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/etc/hosts")
    }
}

/// Pure, block-scoped OS `hosts` sinkhole builder that preserves all user entries outside the
/// Genesis Seek markers and enforces `is_valid_and_blockable_domain` on every sinkholed domain.
pub fn apply_sinkhole_hosts_block(
    existing_hosts: &str,
    domains: &[String],
    enable: bool,
) -> (String, usize) {
    let mut kept_lines: Vec<&str> = Vec::new();
    let mut inside_block = false;
    for line in existing_hosts.lines() {
        let trimmed = line.trim();
        if trimmed == SINKHOLE_START_MARKER {
            inside_block = true;
            continue;
        }
        if trimmed == SINKHOLE_END_MARKER {
            inside_block = false;
            continue;
        }
        if !inside_block {
            kept_lines.push(line);
        }
    }

    while kept_lines.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        kept_lines.pop();
    }

    let mut out = kept_lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }

    if !enable {
        return (out, 0);
    }

    let mut valid_domains: Vec<String> = domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| is_valid_and_blockable_domain(d))
        .collect();
    valid_domains.sort();
    valid_domains.dedup();
    valid_domains.truncate(MAX_SINKHOLE_HOSTS);

    if valid_domains.is_empty() {
        return (out, 0);
    }

    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(SINKHOLE_START_MARKER);
    out.push('\n');
    for dom in &valid_domains {
        out.push_str(&format!("0.0.0.0 {}\n", dom));
    }
    out.push_str(SINKHOLE_END_MARKER);
    out.push('\n');

    (out, valid_domains.len())
}

fn collect_gateway_sinkhole_domains() -> Vec<String> {
    let mut list: Vec<String> = vec![
        "paypa1-security-verify.com".to_string(),
        "coinhive.com".to_string(),
        "crypto-loot.com".to_string(),
        "authedmine.com".to_string(),
        "evil-c2-panel.top".to_string(),
        "phish-login.club".to_string(),
    ];
    if let Ok(dynamic) = DYNAMIC_BAD_DOMAINS.read() {
        for d in dynamic.iter().take(MAX_SINKHOLE_HOSTS) {
            list.push(d.clone());
        }
    }
    list
}

pub fn get_network_gateway_status() -> NetworkGatewayStatus {
    let enabled = fs::read_to_string(gateway_state_path())
        .map(|s| s.trim() == "1" || s.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let http_enabled = is_http_gateway_enabled();
    let os_path = os_hosts_file_path();
    let local_path = local_sinkhole_hosts_path();
    let os_synced = fs::read_to_string(&os_path)
        .map(|c| c.contains(SINKHOLE_START_MARKER))
        .unwrap_or(false);
    let count = fs::read_to_string(&local_path)
        .map(|c| c.lines().filter(|l| l.starts_with("0.0.0.0 ")).count())
        .unwrap_or(0);

    let http_label = if http_enabled {
        "HTTP Gateway (:49152/gateway/*) Enabled"
    } else {
        "HTTP Gateway Opt-In (Standby)"
    };

    NetworkGatewayStatus {
        sinkhole_enabled: enabled,
        http_gateway_enabled: http_enabled,
        os_hosts_synced: os_synced,
        sinkholed_domains_count: if enabled { count } else { 0 },
        local_sinkhole_path: local_path.to_string_lossy().to_string(),
        os_hosts_path: os_path.to_string_lossy().to_string(),
        mail_gateway_endpoint: "http://127.0.0.1:49152/gateway/scan-email".to_string(),
        stream_gateway_endpoint: "http://127.0.0.1:49152/gateway/scan-stream".to_string(),
        status_message: if enabled && os_synced {
            format!(
                "OS Hosts Sinkhole Active ({} domains) • {}",
                count, http_label
            )
        } else if enabled {
            format!(
                "Gateway Sinkhole Staged ({} domains in {}) • {}",
                count,
                local_path.display(),
                http_label
            )
        } else {
            format!("{} • OS Hosts Sinkhole Opt-In (Standby)", http_label)
        },
    }
}

pub fn set_http_gateway_enabled(enable: bool) -> Result<NetworkGatewayStatus, String> {
    fs::write(http_gateway_state_path(), if enable { "1" } else { "0" })
        .map_err(|e| format!("Failed to persist HTTP gateway state: {}", e))?;
    realtime_shield::log_security_event(
        "Network Gateway",
        "Info",
        if enable {
            "Local HTTP Mail/Stream Gateway Enabled (Opt-In)"
        } else {
            "Local HTTP Mail/Stream Gateway Disabled (Standby)"
        },
        "127.0.0.1:49152/gateway/*",
        if enable { "Listening" } else { "Standby" },
    );
    Ok(get_network_gateway_status())
}

pub fn set_network_gateway_sinkhole(enable: bool) -> Result<NetworkGatewayStatus, String> {
    let _ = fs::write(gateway_state_path(), if enable { "1" } else { "0" });
    let domains = collect_gateway_sinkhole_domains();
    let local_path = local_sinkhole_hosts_path();
    let (local_content, count) = apply_sinkhole_hosts_block("", &domains, enable);
    fs::write(&local_path, &local_content)
        .map_err(|e| format!("Failed to write local gateway sinkhole file: {}", e))?;

    let os_path = os_hosts_file_path();
    if let Ok(existing_os) = fs::read_to_string(&os_path) {
        let (updated_os, _) = apply_sinkhole_hosts_block(&existing_os, &domains, enable);
        let _ = fs::write(&os_path, updated_os);
    }

    realtime_shield::log_security_event(
        "Network Gateway",
        "Info",
        if enable {
            "Network Gateway DNS Sinkhole Enabled"
        } else {
            "Network Gateway DNS Sinkhole Disabled"
        },
        &format!("{} malicious domains managed", count),
        if enable { "Sinkhole Armed" } else { "Standby" },
    );

    Ok(get_network_gateway_status())
}

// ============================================================================
// Optional VirusTotal v3 API Integration (Windows & Linux, Zero-Upload Hash/Domain Check)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
struct VtDiskConfig {
    api_key: String,
    auto_check_suspicious: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VtConfigStatus {
    pub configured: bool,
    pub masked_key: String,
    pub source: String,
    pub auto_check_suspicious: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VtScanReport {
    pub query_type: String, // "file_hash" or "domain"
    pub target: String,
    pub indicator: String,  // SHA-256 or hostname
    pub found_in_vt: bool,
    pub malicious: u32,
    pub suspicious: u32,
    pub undetected: u32,
    pub harmless: u32,
    pub total_engines: u32,
    pub verdict: String, // "Clean", "Suspicious", "Malicious", "Not Found in VT"
    pub threat_label: String,
    pub flagged_engines: Vec<String>,
    pub permalink: String,
}

static VT_CACHE: Lazy<RwLock< std::collections::HashMap<String, VtScanReport> >> =
    Lazy::new(|| RwLock::new(std::collections::HashMap::new()));

fn vt_config_path() -> PathBuf {
    realtime_shield::app_config_dir().join("vt_config.json")
}

fn load_vt_disk_config() -> VtDiskConfig {
    fs::read_to_string(vt_config_path())
        .ok()
        .and_then(|raw| serde_json::from_str::<VtDiskConfig>(&raw).ok())
        .unwrap_or_default()
}

fn save_vt_disk_config(cfg: &VtDiskConfig) -> Result<(), String> {
    let path = vt_config_path();
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Resolve the active VirusTotal API key (Environment variable `VIRUSTOTAL_API_KEY` or local vault).
fn resolve_vt_key() -> Option<(String, &'static str, bool)> {
    let disk = load_vt_disk_config();
    if let Ok(env_key) = std::env::var("VIRUSTOTAL_API_KEY") {
        let trimmed = env_key.trim().to_string();
        if !trimmed.is_empty() {
            return Some((trimmed, "Environment (VIRUSTOTAL_API_KEY)", disk.auto_check_suspicious));
        }
    }
    let trimmed = disk.api_key.trim().to_string();
    if !trimmed.is_empty() {
        return Some((trimmed, "Local Vault (vt_config.json)", disk.auto_check_suspicious));
    }
    None
}

fn mask_key(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 8 {
        "••••••••".to_string()
    } else {
        let prefix: String = chars[..4].iter().collect();
        let suffix: String = chars[chars.len() - 4..].iter().collect();
        format!("{}••••••••{}", prefix, suffix)
    }
}

pub fn get_vt_config_status() -> VtConfigStatus {
    let disk = load_vt_disk_config();
    if let Some((key, source, auto_check)) = resolve_vt_key() {
        VtConfigStatus {
            configured: true,
            masked_key: mask_key(&key),
            source: source.to_string(),
            auto_check_suspicious: auto_check,
        }
    } else {
        VtConfigStatus {
            configured: false,
            masked_key: "Not Configured".to_string(),
            source: "None".to_string(),
            auto_check_suspicious: disk.auto_check_suspicious,
        }
    }
}

pub fn update_vt_config(api_key: Option<String>, auto_check_suspicious: bool) -> Result<VtConfigStatus, String> {
    let mut cfg = load_vt_disk_config();
    if let Some(k) = api_key {
        let trimmed = k.trim();
        if !trimmed.is_empty() {
            cfg.api_key = trimmed.to_string();
        }
    }
    cfg.auto_check_suspicious = auto_check_suspicious;
    save_vt_disk_config(&cfg)?;
    let status = get_vt_config_status();
    realtime_shield::log_security_event(
        "VirusTotal Cloud",
        "Info",
        "VirusTotal v3 Configuration Updated",
        &format!("Source: {} • Auto-Check: {}", status.source, status.auto_check_suspicious),
        if status.configured { "API Key Active" } else { "Standby" },
    );
    Ok(status)
}

pub fn clear_vt_api_key() -> Result<VtConfigStatus, String> {
    let mut cfg = load_vt_disk_config();
    cfg.api_key.clear();
    save_vt_disk_config(&cfg)?;
    Ok(get_vt_config_status())
}

pub fn should_auto_check_vt() -> bool {
    resolve_vt_key().map(|(_, _, auto)| auto).unwrap_or(false)
}

/// Query VirusTotal v3 API for a SHA-256 hash or local file path (computes SHA-256 locally; never uploads file bytes).
pub fn vt_check_target(input: &str) -> Result<VtScanReport, String> {
    let (api_key, _, _) = resolve_vt_key().ok_or_else(|| {
        "No VirusTotal API key configured. Enter your free VirusTotal API key or set VIRUSTOTAL_API_KEY.".to_string()
    })?;

    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Please provide a file path, SHA-256 hash, or URL/domain.".to_string());
    }

    // 1. Determine if input is a 64-char hex SHA-256, an existing local file path, or a URL/domain.
    let is_sha256 = trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit());
    let as_path = std::path::Path::new(trimmed);

    let (query_type, indicator, display_target) = if is_sha256 {
        ("file_hash".to_string(), trimmed.to_lowercase(), trimmed.to_lowercase())
    } else if as_path.exists() && as_path.is_file() {
        let sha = scanner::compute_file_sha256(as_path)
            .ok_or_else(|| format!("Failed to read and hash file: {}", trimmed))?;
        ("file_hash".to_string(), sha, trimmed.to_string())
    } else if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || (trimmed.contains('.') && !trimmed.contains('\\') && !trimmed.contains('/'))
    {
        let dom = extract_domain_simple(trimmed);
        if dom.is_empty() {
            return Err(format!("Could not extract valid domain from '{}'", trimmed));
        }
        ("domain".to_string(), dom, trimmed.to_string())
    } else {
        return Err(format!(
            "Target '{}' is neither a valid 64-character SHA-256 hash, an existing local file, nor a domain/URL.",
            trimmed
        ));
    };

    let cache_key = format!("{}:{}", query_type, indicator);
    if let Ok(cache) = VT_CACHE.read() {
        if let Some(cached) = cache.get(&cache_key) {
            return Ok(cached.clone());
        }
    }

    let endpoint = if query_type == "file_hash" {
        format!("https://www.virustotal.com/api/v3/files/{}", indicator)
    } else {
        format!("https://www.virustotal.com/api/v3/domains/{}", indicator)
    };

    let permalink = if query_type == "file_hash" {
        format!("https://www.virustotal.com/gui/file/{}", indicator)
    } else {
        format!("https://www.virustotal.com/gui/domain/{}", indicator)
    };

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .user_agent("GenesisSeek/0.2 (+virustotal-v3)")
        .build();

    let response = agent
        .get(&endpoint)
        .set("x-apikey", &api_key)
        .set("Accept", "application/json")
        .call();

    match response {
        Ok(resp) => {
            let body: serde_json::Value = serde_json::from_reader(resp.into_reader())
                .map_err(|e| format!("Failed to parse VirusTotal JSON response: {}", e))?;
            let attrs = &body["data"]["attributes"];
            let stats = &attrs["last_analysis_stats"];

            let malicious = stats["malicious"].as_u64().unwrap_or(0) as u32;
            let suspicious = stats["suspicious"].as_u64().unwrap_or(0) as u32;
            let undetected = stats["undetected"].as_u64().unwrap_or(0) as u32;
            let harmless = stats["harmless"].as_u64().unwrap_or(0) as u32;
            let total_engines = malicious + suspicious + undetected + harmless;

            let threat_label = attrs["popular_threat_classification"]["suggested_threat_label"]
                .as_str()
                .or_else(|| attrs["meaningful_name"].as_str())
                .unwrap_or(if malicious > 0 {
                    "Multi-Engine Malware Detection"
                } else {
                    "No Threat Label"
                })
                .to_string();

            let mut flagged_engines = Vec::new();
            if let Some(results) = attrs["last_analysis_results"].as_object() {
                for (engine_name, detail) in results {
                    let cat = detail["category"].as_str().unwrap_or("");
                    if cat == "malicious" || cat == "suspicious" {
                        let res_name = detail["result"].as_str().unwrap_or(cat);
                        flagged_engines.push(format!("{}: {}", engine_name, res_name));
                        if flagged_engines.len() >= 10 {
                            break;
                        }
                    }
                }
            }

            let verdict = if malicious >= 2 || (malicious == 1 && suspicious >= 1) {
                "Malicious"
            } else if malicious == 1 || suspicious >= 1 {
                "Suspicious"
            } else {
                "Clean"
            }
            .to_string();

            // Feed positive detections back into Genesis Seek's live in-memory & SQLite IOC sets!
            if verdict == "Malicious" {
                if query_type == "file_hash" {
                    if let Ok(mut set) = DYNAMIC_HASHES.write() {
                        set.insert(indicator.clone());
                    }
                    let _ = scanner::batch_insert_threat_hashes(&[(
                        indicator.clone(),
                        format!("VirusTotal.{}", threat_label),
                        "VirusTotal.Cloud".to_string(),
                        "Critical".to_string(),
                    )]);
                } else if let Ok(mut set) = DYNAMIC_BAD_DOMAINS.write() {
                    set.insert(indicator.clone());
                }
            }

            let report = VtScanReport {
                query_type: query_type.clone(),
                target: display_target.clone(),
                indicator: indicator.clone(),
                found_in_vt: true,
                malicious,
                suspicious,
                undetected,
                harmless,
                total_engines,
                verdict: verdict.clone(),
                threat_label: threat_label.clone(),
                flagged_engines,
                permalink,
            };

            if let Ok(mut cache) = VT_CACHE.write() {
                cache.insert(cache_key, report.clone());
            }

            realtime_shield::log_security_event(
                "VirusTotal Cloud",
                if verdict == "Malicious" {
                    "Critical"
                } else if verdict == "Suspicious" {
                    "Medium"
                } else {
                    "Info"
                },
                &format!(
                    "VirusTotal: {}/{} engines flagged ({})",
                    malicious + suspicious,
                    total_engines,
                    verdict
                ),
                &display_target,
                &threat_label,
            );

            Ok(report)
        }
        Err(ureq::Error::Status(404, _)) => {
            let report = VtScanReport {
                query_type,
                target: display_target.clone(),
                indicator,
                found_in_vt: false,
                malicious: 0,
                suspicious: 0,
                undetected: 0,
                harmless: 0,
                total_engines: 0,
                verdict: "Not Found in VT".to_string(),
                threat_label: "Hash/indicator not previously submitted to VirusTotal (Zero-upload privacy preserved)".to_string(),
                flagged_engines: Vec::new(),
                permalink,
            };
            if let Ok(mut cache) = VT_CACHE.write() {
                cache.insert(cache_key, report.clone());
            }
            Ok(report)
        }
        Err(ureq::Error::Status(401, _)) | Err(ureq::Error::Status(403, _)) => {
            Err("VirusTotal rejected the API key (HTTP 401/403). Please verify your VirusTotal API key.".to_string())
        }
        Err(ureq::Error::Status(429, _)) => {
            Err("VirusTotal rate limit reached (HTTP 429 — free tier allows 4 lookups/minute). Please wait a moment.".to_string())
        }
        Err(e) => Err(format!("VirusTotal request error: {}", e)),
    }
}

fn extract_domain_simple(raw_url: &str) -> String {
    let lower = raw_url.trim().to_lowercase();
    let without_scheme = lower.split_once("://").map(|(_, rest)| rest).unwrap_or(&lower);
    let authority = without_scheme
        .split(|c| c == '/' || c == '?' || c == '#')
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    host_port.split(':').next().unwrap_or("").trim_end_matches('.').to_string()
}

// ============================================================================
// 1-Click GitHub Release Self-Updater (Windows & Linux)
// ============================================================================

const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/Coraje187/Genesis-Seek/releases/latest";
const MAX_UPDATE_BYTES: u64 = 300 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub asset_name: String,
    pub download_url: String,
    pub release_url: String,
    pub published_at: String,
    pub release_notes: String,
    #[serde(default)]
    pub asset_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpdateInstallResult {
    pub success: bool,
    pub restarted: bool,
    pub installed_version: String,
    pub saved_path: String,
    pub message: String,
}

fn parse_version_tuple(ver: &str) -> (u32, u32, u32) {
    let clean = ver.trim().trim_start_matches(|c: char| !c.is_ascii_digit());
    let mut parts = clean.split('.').map(|p| {
        p.chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse::<u32>()
            .unwrap_or(0)
    });
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

/// Remove any leftover `.old` executable created by a previous update.
pub fn cleanup_old_update_backup() {
    if let Ok(exe) = std::env::current_exe() {
        let old_backup = exe.with_extension("exe.old");
        if old_backup.exists() {
            let _ = fs::remove_file(old_backup);
        }
        let old_linux = exe.with_extension("old");
        if old_linux.exists() {
            let _ = fs::remove_file(old_linux);
        }
    }
    if let Some(appimage) = std::env::var_os("APPIMAGE") {
        let old_backup = PathBuf::from(appimage).with_extension("old");
        if old_backup.exists() {
            let _ = fs::remove_file(old_backup);
        }
    }
}

/// Check `Coraje187/Genesis-Seek` GitHub Releases for a newer version.
pub fn check_github_update() -> Result<AppUpdateInfo, String> {
    cleanup_old_update_backup();
    let current_version = format!("v{}", env!("CARGO_PKG_VERSION"));

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .user_agent("GenesisSeek-Updater/0.3 (+https://github.com/Coraje187/Genesis-Seek)")
        .build();

    let resp = agent
        .get(GITHUB_LATEST_RELEASE_API)
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| format!("Failed to reach GitHub Releases API: {}", e))?;

    let body: serde_json::Value = serde_json::from_reader(resp.into_reader())
        .map_err(|e| format!("Invalid GitHub release JSON: {}", e))?;

    let raw_tag = body["tag_name"].as_str().unwrap_or("v0.3.4").trim();
    let latest_version = if raw_tag.starts_with('v') {
        raw_tag.to_string()
    } else {
        format!("v{}", raw_tag)
    };

    let release_url = body["html_url"]
        .as_str()
        .unwrap_or("https://github.com/Coraje187/Genesis-Seek/releases/latest")
        .to_string();
    let published_at = body["published_at"].as_str().unwrap_or("").to_string();
    let release_notes = body["body"]
        .as_str()
        .unwrap_or("Latest security engine and threat intelligence update.")
        .to_string();

    let cur_tuple = parse_version_tuple(&current_version);
    let lat_tuple = parse_version_tuple(&latest_version);
    let update_available = lat_tuple > cur_tuple;

    // Select best asset for current OS
    let mut asset_name = String::new();
    let mut download_url = String::new();
    let mut asset_size = 0u64;

    if let Some(assets) = body["assets"].as_array() {
        #[cfg(target_os = "windows")]
        {
            // Prefer standalone genesis-seek.exe for instant in-place self-replacement
            for a in assets {
                let name = a["name"].as_str().unwrap_or("");
                let url = a["browser_download_url"].as_str().unwrap_or("");
                let size = a["size"].as_u64().unwrap_or(0);
                if name.eq_ignore_ascii_case("genesis-seek.exe") {
                    asset_name = name.to_string();
                    download_url = url.to_string();
                    asset_size = size;
                    break;
                }
            }
            if download_url.is_empty() {
                for a in assets {
                    let name = a["name"].as_str().unwrap_or("");
                    let url = a["browser_download_url"].as_str().unwrap_or("");
                    let size = a["size"].as_u64().unwrap_or(0);
                    if name.ends_with(".exe") || (name.contains("windows") && name.ends_with(".zip")) {
                        asset_name = name.to_string();
                        download_url = url.to_string();
                        asset_size = size;
                        break;
                    }
                }
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
            // Prefer the self-contained standalone ELF binary (genesis-seek-linux-x86_64, ~12 MB)
            // because Tauri v2 embeds all UI/icons/YARA assets directly in the ELF and it runs
            // without requiring libfuse.so.2 or /tmp FUSE mounts even when saved to an .AppImage path.
            for a in assets {
                let name = a["name"].as_str().unwrap_or("");
                let url = a["browser_download_url"].as_str().unwrap_or("");
                let size = a["size"].as_u64().unwrap_or(0);
                if name == "genesis-seek" || name.starts_with("genesis-seek-linux") {
                    asset_name = name.to_string();
                    download_url = url.to_string();
                    asset_size = size;
                    break;
                }
            }
            if download_url.is_empty() {
                for a in assets {
                    let name = a["name"].as_str().unwrap_or("");
                    let url = a["browser_download_url"].as_str().unwrap_or("");
                    let size = a["size"].as_u64().unwrap_or(0);
                    if name.ends_with(".AppImage") {
                        asset_name = name.to_string();
                        download_url = url.to_string();
                        asset_size = size;
                        break;
                    }
                }
            }
            if download_url.is_empty() {
                for a in assets {
                    let name = a["name"].as_str().unwrap_or("");
                    let url = a["browser_download_url"].as_str().unwrap_or("");
                    let size = a["size"].as_u64().unwrap_or(0);
                    if name.ends_with(".deb") || (name.contains("linux") && name.ends_with(".tar.gz")) {
                        asset_name = name.to_string();
                        download_url = url.to_string();
                        asset_size = size;
                        break;
                    }
                }
            }
        }
    }

    if download_url.is_empty() {
        #[cfg(target_os = "windows")]
        {
            asset_name = "genesis-seek.exe".to_string();
            download_url =
                "https://github.com/Coraje187/Genesis-Seek/releases/latest/download/genesis-seek.exe"
                    .to_string();
        }
        #[cfg(not(target_os = "windows"))]
        {
            asset_name = "GitHub Release Page".to_string();
            download_url = release_url.clone();
        }
    }

    Ok(AppUpdateInfo {
        current_version,
        latest_version,
        update_available,
        asset_name,
        download_url,
        release_url,
        published_at,
        release_notes,
        asset_size,
    })
}

fn is_trusted_github_release_url(url: &str) -> bool {
    url.starts_with("https://github.com/Coraje187/Genesis-Seek/")
        && !url.chars().any(|c| {
            c.is_whitespace() || matches!(c, '&' | '|' | '<' | '>' | '^' | '%' | '"' | '\'' | '`')
        })
}

fn verify_github_release_sha256(
    agent: &ureq::Agent,
    download_url: &str,
    bytes: &[u8],
) -> Result<(), String> {
    use sha2::{Digest, Sha256};

    let (base_dir, asset_name) = download_url
        .rsplit_once('/')
        .ok_or_else(|| "Invalid GitHub release download URL".to_string())?;
    let sums_url = format!("{}/SHA256SUMS.txt", base_dir);
    if !is_trusted_github_release_url(&sums_url) {
        return Err("Refusing to fetch SHA256SUMS.txt from untrusted URL".to_string());
    }

    let sums_text = agent
        .get(&sums_url)
        .call()
        .map_err(|e| format!("Failed to fetch SHA256SUMS.txt for update verification: {}", e))?
        .into_string()
        .map_err(|e| format!("Failed to read SHA256SUMS.txt: {}", e))?;

    let expected_hash = sums_text
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let hash = parts.next()?.trim();
            let name = parts.next()?.trim().trim_start_matches('*');
            let base = name.rsplit('/').next().unwrap_or(name);
            if hash.len() == 64
                && hash.chars().all(|c| c.is_ascii_hexdigit())
                && base.eq_ignore_ascii_case(asset_name)
            {
                Some(hash.to_ascii_lowercase())
            } else {
                None
            }
        })
        .ok_or_else(|| {
            format!(
                "SHA256SUMS.txt did not contain a checksum entry for '{}'. Aborting unverified update.",
                asset_name
            )
        })?;

    let actual_hash = hex::encode(Sha256::digest(bytes));
    if actual_hash != expected_hash {
        return Err(format!(
            "SHA-256 checksum mismatch for {} (expected {}, got {}). Update aborted.",
            asset_name, expected_hash, actual_hash
        ));
    }
    Ok(())
}

/// Download the latest release binary from GitHub and apply the self-update on Windows or Linux.
pub fn install_github_update() -> Result<AppUpdateInstallResult, String> {
    let info = check_github_update()?;

    if !is_trusted_github_release_url(&info.release_url)
        || (!info.download_url.is_empty() && !is_trusted_github_release_url(&info.download_url))
    {
        return Err("Refusing update: release or asset URL is outside https://github.com/Coraje187/Genesis-Seek/".to_string());
    }

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(180))
        .user_agent("GenesisSeek-Updater/0.4 (+https://github.com/Coraje187/Genesis-Seek)")
        .build();

    #[cfg(target_os = "windows")]
    {
        if !info.download_url.ends_with(".exe") {
            let _ = std::process::Command::new("explorer.exe")
                .arg(&info.release_url)
                .spawn();
            return Ok(AppUpdateInstallResult {
                success: true,
                restarted: false,
                installed_version: info.latest_version,
                saved_path: info.release_url,
                message: "Opened GitHub Release page in your browser to download the latest package."
                    .to_string(),
            });
        }

        let resp = agent
            .get(&info.download_url)
            .call()
            .map_err(|e| format!("Failed to download update from GitHub: {}", e))?;

        let header_content_len = resp
            .header("Content-Length")
            .and_then(|s| s.parse::<u64>().ok());

        let expected_size = if info.asset_size > 0 {
            info.asset_size
        } else {
            header_content_len.unwrap_or(0)
        };

        let mut bytes = Vec::new();
        use std::io::Read;
        let mut reader = resp.into_reader();
        reader
            .by_ref()
            .take(MAX_UPDATE_BYTES)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("Error reading update stream: {}", e))?;

        // Guard against silent truncation
        let mut overflow_probe = [0u8; 1];
        if reader.read(&mut overflow_probe).unwrap_or(0) > 0 {
            return Err(format!(
                "Update download exceeded safety limit of {} MB.",
                MAX_UPDATE_BYTES / (1024 * 1024)
            ));
        }

        if expected_size > 0 && bytes.len() as u64 != expected_size {
            return Err(format!(
                "Download incomplete: received {} bytes, expected {} bytes.",
                bytes.len(),
                expected_size
            ));
        }

        if bytes.len() < 1024 * 100 || !bytes.starts_with(b"MZ") {
            return Err("Downloaded file is not a valid Windows PE executable.".to_string());
        }

        verify_github_release_sha256(&agent, &info.download_url, &bytes)?;

        let current_exe = std::env::current_exe()
            .map_err(|e| format!("Cannot resolve current executable path: {}", e))?;
        let old_backup = current_exe.with_extension("exe.old");
        let _ = fs::remove_file(&old_backup);

        // Windows allows renaming a running .exe and writing the new .exe in its place!
        if fs::rename(&current_exe, &old_backup).is_ok() {
            if let Err(e) = fs::write(&current_exe, &bytes) {
                // Roll back rename if writing failed
                let _ = fs::rename(&old_backup, &current_exe);
                return Err(format!("Failed to write new executable: {}", e));
            }

            realtime_shield::log_security_event(
                "System Updater",
                "Info",
                &format!("Updated Genesis Seek to {}", info.latest_version),
                &current_exe.to_string_lossy(),
                "Restarting into new build",
            );

            // Spawn the newly written executable with --after-update and exit current process immediately
            // so the single-instance lock is released before the new process initializes.
            let exe_clone = current_exe.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(400));
                let _ = std::process::Command::new(&exe_clone)
                    .arg("--after-update")
                    .spawn();
                std::process::exit(0);
            });

            return Ok(AppUpdateInstallResult {
                success: true,
                restarted: true,
                installed_version: info.latest_version.clone(),
                saved_path: current_exe.to_string_lossy().to_string(),
                message: format!(
                    "Genesis Seek {} downloaded and installed in-place! Restarting application now...",
                    info.latest_version
                ),
            });
        }

        // Fallback if running from a protected directory: stage in Downloads and launch
        let dl_target = dirs::download_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("genesis-seek-latest.exe");
        fs::write(&dl_target, &bytes)
            .map_err(|e| format!("Failed to save update to Downloads: {}", e))?;

        let dl_clone = dl_target.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            let _ = std::process::Command::new(&dl_clone)
                .arg("--after-update")
                .spawn();
            std::process::exit(0);
        });

        return Ok(AppUpdateInstallResult {
            success: true,
            restarted: true,
            installed_version: info.latest_version.clone(),
            saved_path: dl_target.to_string_lossy().to_string(),
            message: format!(
                "Downloaded Genesis Seek {} to {} and launched the updated version!",
                info.latest_version,
                dl_target.display()
            ),
        });
    }

    #[cfg(not(target_os = "windows"))]
    {
        let is_appimage = info.download_url.ends_with(".AppImage") || info.asset_name.ends_with(".AppImage");
        let is_elf = is_appimage || info.asset_name == "genesis-seek" || info.asset_name.starts_with("genesis-seek-linux");

        if is_elf {
            let resp = agent
                .get(&info.download_url)
                .call()
                .map_err(|e| format!("Failed to download Linux update from GitHub: {}", e))?;

            let header_content_len = resp
                .header("Content-Length")
                .and_then(|s| s.parse::<u64>().ok());

            let expected_size = if info.asset_size > 0 {
                info.asset_size
            } else {
                header_content_len.unwrap_or(0)
            };

            let mut bytes = Vec::new();
            use std::io::Read;
            let mut reader = resp.into_reader();
            reader
                .by_ref()
                .take(MAX_UPDATE_BYTES)
                .read_to_end(&mut bytes)
                .map_err(|e| format!("Error reading Linux update stream: {}", e))?;

            // Guard against silent truncation
            let mut overflow_probe = [0u8; 1];
            if reader.read(&mut overflow_probe).unwrap_or(0) > 0 {
                return Err(format!(
                    "Linux update download exceeded safety limit of {} MB.",
                    MAX_UPDATE_BYTES / (1024 * 1024)
                ));
            }

            if expected_size > 0 && bytes.len() as u64 != expected_size {
                return Err(format!(
                    "Download incomplete: received {} bytes, expected {} bytes.",
                    bytes.len(),
                    expected_size
                ));
            }

            if bytes.len() < 1024 * 100 || !bytes.starts_with(b"\x7fELF") {
                return Err("Downloaded file is not a valid Linux ELF/AppImage binary.".to_string());
            }

            verify_github_release_sha256(&agent, &info.download_url, &bytes)?;

            let raw_target = std::env::var_os("APPIMAGE")
                .map(PathBuf::from)
                .or_else(|| std::env::current_exe().ok())
                .ok_or_else(|| "Cannot determine current Linux binary path".to_string())?;

            // Never overwrite a temporary /tmp/ extracted AppImage path that disappears on exit!
            let target_bin = if raw_target.to_string_lossy().starts_with("/tmp/") {
                if let Some(home) = dirs::home_dir() {
                    let dl_appimage = home.join("Downloads/Genesis-Seek-x86_64.AppImage");
                    if is_appimage && dl_appimage.exists() {
                        dl_appimage
                    } else {
                        let local_bin_dir = home.join(".local/bin");
                        let _ = fs::create_dir_all(&local_bin_dir);
                        local_bin_dir.join("genesis-seek")
                    }
                } else {
                    raw_target
                }
            } else {
                raw_target
            };

            let staged = target_bin.with_extension("new");
            fs::write(&staged, &bytes)
                .map_err(|e| format!("Failed to stage update binary at {}: {}", staged.display(), e))?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
            }

            // Pre-flight verification: ensure the downloaded binary can execute on this host OS
            // before we touch the user's working installation.
            if let Ok(output) = std::process::Command::new(&staged)
                .arg("--self-test")
                .env("APPIMAGE_EXTRACT_AND_RUN", "1")
                .env_remove("LD_LIBRARY_PATH")
                .env_remove("APPDIR")
                .env_remove("APPIMAGE")
                .env_remove("ARGV0")
                .env_remove("OWD")
                .output()
            {
                if !output.status.success() {
                    let _ = fs::remove_file(&staged);
                    return Err(
                        "Downloaded update failed pre-flight verification (--self-test). Your current installation was kept intact."
                            .to_string(),
                    );
                }
            }

            let old_bak = target_bin.with_extension("old");
            let _ = fs::remove_file(&old_bak);
            let _ = fs::rename(&target_bin, &old_bak);

            if fs::rename(&staged, &target_bin).is_ok() {
                let _ = fs::remove_file(&old_bak);

                // Also keep ~/.local/bin/genesis-seek synced if it exists and differs from target_bin
                if let Some(home) = dirs::home_dir() {
                    let local_bin = home.join(".local/bin/genesis-seek");
                    if local_bin.exists() && local_bin != target_bin {
                        let local_staged = local_bin.with_extension("new");
                        if fs::copy(&target_bin, &local_staged).is_ok() {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                let _ = fs::set_permissions(&local_staged, fs::Permissions::from_mode(0o755));
                            }
                            let _ = fs::rename(&local_staged, &local_bin);
                        }
                    }
                }

                realtime_shield::log_security_event(
                    "System Updater",
                    "Info",
                    &format!("Updated Genesis Seek to {}", info.latest_version),
                    &target_bin.to_string_lossy(),
                    "Restarting into new build",
                );

                let bin_clone = target_bin.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(400));
                    // Launch via detached shell after a 1s delay and exit immediately so the
                    // single-instance socket is 100% released before the new binary starts.
                    let spawned = std::process::Command::new("sh")
                        .arg("-c")
                        .arg("sleep 1 && exec \"$1\" --after-update >/dev/null 2>&1 &")
                        .arg("sh")
                        .arg(&bin_clone)
                        .env("APPIMAGE_EXTRACT_AND_RUN", "1")
                        .env_remove("LD_LIBRARY_PATH")
                        .env_remove("APPDIR")
                        .env_remove("APPIMAGE")
                        .env_remove("ARGV0")
                        .env_remove("OWD")
                        .spawn();
                    if spawned.is_err() {
                        let _ = std::process::Command::new(&bin_clone)
                            .arg("--after-update")
                            .env("APPIMAGE_EXTRACT_AND_RUN", "1")
                            .env_remove("LD_LIBRARY_PATH")
                            .env_remove("APPDIR")
                            .env_remove("APPIMAGE")
                            .spawn();
                    }
                    std::process::exit(0);
                });

                return Ok(AppUpdateInstallResult {
                    success: true,
                    restarted: true,
                    installed_version: info.latest_version.clone(),
                    saved_path: target_bin.to_string_lossy().to_string(),
                    message: format!(
                        "Genesis Seek {} verified and installed! Restarting application now...",
                        info.latest_version
                    ),
                });
            } else {
                // Roll back if rename failed
                let _ = fs::rename(&old_bak, &target_bin);
                let _ = fs::remove_file(&staged);
                return Err("Failed to replace binary in-place; rolled back to previous executable.".to_string());
            }
        }

        let _ = std::process::Command::new("xdg-open")
            .arg(&info.release_url)
            .spawn();
        Ok(AppUpdateInstallResult {
            success: true,
            restarted: false,
            installed_version: info.latest_version,
            saved_path: info.release_url,
            message: "Opened GitHub Release page in your browser to download the Linux package."
                .to_string(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulePackSyncResult {
    pub success: bool,
    pub yara_rules_loaded: usize,
    pub sentinel_signatures: usize,
    pub message: String,
}

/// Download and hot-reload the latest CVE YARA rules and sentinel_profile.json from GitHub
/// into the user's rules directory without requiring a full binary rebuild.
pub fn sync_live_rule_pack() -> Result<RulePackSyncResult, String> {
    const YARA_URL: &str =
        "https://raw.githubusercontent.com/Coraje187/Genesis-Seek/main/rules/cve_sentinel_heuristics.yar";
    const YARA_SIG_URL: &str =
        "https://raw.githubusercontent.com/Coraje187/Genesis-Seek/main/rules/cve_sentinel_heuristics.yar.ed25519";
    const PROFILE_URL: &str =
        "https://raw.githubusercontent.com/Coraje187/Genesis-Seek/main/sentinel_profile.json";
    const PROFILE_SIG_URL: &str =
        "https://raw.githubusercontent.com/Coraje187/Genesis-Seek/main/sentinel_profile.json.ed25519";
    const MAX_RULE_BYTES: u64 = 2 * 1024 * 1024;

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(25))
        .user_agent("GenesisSeek-RuleSync/0.4 (+https://github.com/Coraje187/Genesis-Seek)")
        .build();

    let fetch_bounded = |url: &str| -> Result<String, String> {
        let resp = agent
            .get(url)
            .call()
            .map_err(|e| format!("Rule sync download failed ({}): {}", url, e))?;
        let mut buf = Vec::new();
        use std::io::Read;
        resp.into_reader()
            .take(MAX_RULE_BYTES)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Rule sync read failed: {}", e))?;
        String::from_utf8(buf).map_err(|e| format!("Rule file was not valid UTF-8: {}", e))
    };

    let yara_text = fetch_bounded(YARA_URL)?;
    let yara_sig = fetch_bounded(YARA_SIG_URL)?;
    crate::crypto_verify::verify_ed25519_text_signature(&yara_text, &yara_sig)
        .map_err(|e| format!("Refusing YARA rule pack: {}", e))?;
    if !yara_text.contains("rule ") || yara_text.len() < 128 {
        return Err("Downloaded YARA rule pack failed sanity validation.".to_string());
    }

    let profile_text = fetch_bounded(PROFILE_URL)?;
    let profile_sig = fetch_bounded(PROFILE_SIG_URL)?;
    crate::crypto_verify::verify_ed25519_text_signature(&profile_text, &profile_sig)
        .map_err(|e| format!("Refusing sentinel_profile.json: {}", e))?;
    let parsed_profile: serde_json::Value = serde_json::from_str(&profile_text)
        .map_err(|e| format!("Downloaded sentinel_profile.json is invalid JSON: {}", e))?;
    let sig_count = parsed_profile["signatures"]
        .as_array()
        .map(|a| a.len())
        .ok_or_else(|| "Downloaded sentinel_profile.json missing signatures array.".to_string())?;

    let rules_dir = crate::scanner::rules_directory();
    let _ = fs::create_dir_all(&rules_dir);

    let yara_tmp = rules_dir.join("cve_sentinel_heuristics_live.yar.tmp");
    let yara_dest = rules_dir.join("cve_sentinel_heuristics_live.yar");
    fs::write(&yara_tmp, &yara_text)
        .map_err(|e| format!("Failed writing live YARA rules: {}", e))?;
    fs::rename(&yara_tmp, &yara_dest)
        .map_err(|e| format!("Failed activating live YARA rules: {}", e))?;

    let prof_tmp = rules_dir.join("sentinel_profile_live.json.tmp");
    let prof_dest = rules_dir.join("sentinel_profile_live.json");
    fs::write(&prof_tmp, &profile_text)
        .map_err(|e| format!("Failed writing live sentinel profile: {}", e))?;
    fs::rename(&prof_tmp, &prof_dest)
        .map_err(|e| format!("Failed activating live sentinel profile: {}", e))?;

    let total_yara = crate::scanner::reload_yara_rules();
    realtime_shield::log_security_event(
        "Live Rule Sync",
        "Info",
        &format!(
            "Hot-reloaded {} YARA rules & {} CVE sentinel signatures",
            total_yara, sig_count
        ),
        &rules_dir.to_string_lossy(),
        "Synced",
    );

    Ok(RulePackSyncResult {
        success: true,
        yara_rules_loaded: total_yara,
        sentinel_signatures: sig_count,
        message: format!(
            "Synced {} active YARA rules and {} CVE signatures live (no restart needed).",
            total_yara, sig_count
        ),
    })
}

static CLOUD_HASH_LOOKUP_ENABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

pub fn is_cloud_hash_lookup_enabled() -> bool {
    CLOUD_HASH_LOOKUP_ENABLED.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_cloud_hash_lookup_enabled(enabled: bool) {
    CLOUD_HASH_LOOKUP_ENABLED.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Format a validated 64-char SHA-256 hex digest as a Team Cymru MHR DNS query host.
pub fn cymru_mhr_query_host(sha256_hex: &str) -> Option<String> {
    let clean = sha256_hex.trim().to_ascii_lowercase();
    if clean.len() == 64 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(format!("{}.malware.hash.cymru.com", clean))
    } else {
        None
    }
}

static CYMRU_NEGATIVE_CACHE: Lazy<std::sync::Mutex<lru::LruCache<String, ()>>> = Lazy::new(|| {
    std::sync::Mutex::new(lru::LruCache::new(
        std::num::NonZeroUsize::new(16_384).unwrap(),
    ))
});

/// Zero-upload, API-key-free lookup against Team Cymru's Malware Hash Registry (MHR)
/// covering tens of millions of historical and active malware samples.
/// Uses an in-memory LRU negative cache for clean hashes to avoid repeated DNS lookups.
/// Returns true if DNS resolves to 127.0.0.2 (confirmed malware hit).
pub fn query_cymru_mhr_sha256(sha256_hex: &str) -> bool {
    #[cfg(test)]
    {
        let _ = sha256_hex;
        return false;
    }
    #[cfg(not(test))]
    {
        if !is_cloud_hash_lookup_enabled() {
            return false;
        }
        let clean = sha256_hex.trim().to_ascii_lowercase();
        if let Ok(mut neg) = CYMRU_NEGATIVE_CACHE.lock() {
            if neg.get(&clean).is_some() {
                return false;
            }
        }
        let Some(host) = cymru_mhr_query_host(&clean) else {
            return false;
        };
        use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
        if let Ok(addrs) = (host.as_str(), 80).to_socket_addrs() {
            for addr in addrs {
                if addr.ip() == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)) {
                    // Cache hit into local SQLite DB so future scans are instant & offline
                    let _ = scanner::batch_insert_threat_hashes(&[(
                        clean,
                        "ThreatFeed.TeamCymru.MHR".to_string(),
                        "ThreatFeed.Hash".to_string(),
                        "Critical".to_string(),
                    )]);
                    return true;
                }
            }
        }
        if let Ok(mut neg) = CYMRU_NEGATIVE_CACHE.lock() {
            neg.put(clean, ());
        }
        false
    }
}

/// Extract the first file entry from a standard ZIP archive (Stored or Deflate) using flate2.
pub fn extract_first_zip_entry_text(zip_bytes: &[u8]) -> Result<String, String> {
    if zip_bytes.len() < 30 || &zip_bytes[0..4] != b"PK\x03\x04" {
        return Err("Archive is not a valid ZIP file.".to_string());
    }
    let flags = u16::from_le_bytes([zip_bytes[6], zip_bytes[7]]);
    let method = u16::from_le_bytes([zip_bytes[8], zip_bytes[9]]);
    let comp_size = u32::from_le_bytes([zip_bytes[18], zip_bytes[19], zip_bytes[20], zip_bytes[21]]) as usize;
    let name_len = u16::from_le_bytes([zip_bytes[26], zip_bytes[27]]) as usize;
    let extra_len = u16::from_le_bytes([zip_bytes[28], zip_bytes[29]]) as usize;
    let data_start = 30 + name_len + extra_len;
    if data_start >= zip_bytes.len() {
        return Err("ZIP header offsets out of bounds.".to_string());
    }
    let slice = if (flags & 0x0008) != 0 || comp_size == 0 || data_start + comp_size > zip_bytes.len() {
        &zip_bytes[data_start..]
    } else {
        &zip_bytes[data_start..data_start + comp_size]
    };

    let mut out = Vec::new();
    use std::io::Read;
    match method {
        0 => out.extend_from_slice(slice),
        8 => {
            let mut dec = flate2::read::DeflateDecoder::new(slice);
            dec.read_to_end(&mut out)
                .map_err(|e| format!("Failed to inflate ZIP entry: {}", e))?;
        }
        other => return Err(format!("Unsupported ZIP compression method: {}", other)),
    }
    String::from_utf8(out).map_err(|e| format!("Extracted ZIP entry is not UTF-8: {}", e))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullCorpusSyncResult {
    pub success: bool,
    pub hashes_imported: usize,
    pub total_sqlite_hashes: usize,
    pub message: String,
}

/// Download verified open-source SHA-256 malware hash corpora (zero API key required),
/// plus optional authenticated Abuse.ch MalwareBazaar v2 full export when `ABUSECH_AUTH_KEY`
/// is set, and batch-insert them into local SQLite `threat_hashes.db` for 100% offline O(1) scans.
pub fn sync_full_malware_corpus() -> Result<FullCorpusSyncResult, String> {
    const PUBLIC_SHA256_SHARDS: &[&str] = &[
        "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
        "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt",
    ];
    const MAX_SHARD_BYTES: u64 = 32 * 1024 * 1024;
    const MAX_CORPUS_ZIP_BYTES: u64 = 120 * 1024 * 1024;

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(120))
        .user_agent("GenesisSeek-CorpusSync/0.4.7 (+https://github.com/Coraje187/Genesis-Seek)")
        .build();

    let mut imported = 0usize;
    let mut batch: Vec<(String, String, String, String)> = Vec::with_capacity(50_000);
    let mut sources_ok = 0usize;

    let mut ingest_text = |text: &str, label: &str| {
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.len() == 64 && !trimmed.starts_with('#') && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                batch.push((
                    trimmed.to_ascii_lowercase(),
                    label.to_string(),
                    "ThreatFeed.Hash".to_string(),
                    "Critical".to_string(),
                ));
                if batch.len() >= 50_000 {
                    let _ = scanner::batch_insert_threat_hashes(&batch);
                    imported += batch.len();
                    batch.clear();
                }
            }
        }
    };

    // 1. Live zero-auth public SHA-256 malware hash shards
    for url in PUBLIC_SHA256_SHARDS {
        if let Ok(resp) = agent.get(url).call() {
            let mut buf = Vec::new();
            use std::io::Read;
            if resp.into_reader().take(MAX_SHARD_BYTES).read_to_end(&mut buf).is_ok() {
                if let Ok(text) = String::from_utf8(buf) {
                    ingest_text(&text, "ThreatFeed.MaliciousHash.Corpus");
                    sources_ok += 1;
                }
            }
        }
    }

    // 2. Optional Abuse.ch MalwareBazaar v2 full corpus (requires free Auth-Key from auth.abuse.ch)
    if let Ok(key) = std::env::var("ABUSECH_AUTH_KEY") {
        let key = key.trim();
        if !key.is_empty() {
            let mb_url = format!("https://mb-api.abuse.ch/v2/files/exports/{}/full_sha256.zip", key);
            if let Ok(resp) = agent.get(&mb_url).call() {
                let mut zip_bytes = Vec::new();
                use std::io::Read;
                if resp.into_reader().take(MAX_CORPUS_ZIP_BYTES).read_to_end(&mut zip_bytes).is_ok() {
                    if let Ok(text) = extract_first_zip_entry_text(&zip_bytes) {
                        ingest_text(&text, "ThreatFeed.MalwareBazaar.FullCorpus");
                        sources_ok += 1;
                    }
                }
            }
        }
    }

    if !batch.is_empty() {
        let _ = scanner::batch_insert_threat_hashes(&batch);
        imported += batch.len();
    }

    if sources_ok == 0 || imported == 0 {
        return Err("Unable to download offline malware hash corpus. Check internet connectivity or set ABUSECH_AUTH_KEY.".to_string());
    }

    let total_db = scanner::builtin_hash_count();
    realtime_shield::log_security_event(
        "Full Corpus Sync",
        "Info",
        &format!("Imported {} SHA-256 malware hashes from {} feed(s) (SQLite DB total: {})", imported, sources_ok, total_db),
        "https://github.com/romainmarcoux/malicious-hash",
        "Synced",
    );

    Ok(FullCorpusSyncResult {
        success: true,
        hashes_imported: imported,
        total_sqlite_hashes: total_db,
        message: format!(
            "Imported {} SHA-256 malware hashes! Local offline SQLite DB now holds {} signatures.",
            imported, total_db
        ),
    })
}

#[cfg(test)]
mod update_tests {
    use super::*;

    #[test]
    fn test_version_tuple_comparison() {
        assert!(parse_version_tuple("v0.3.4") > parse_version_tuple("v0.3.3"));
        assert!(parse_version_tuple("v1.0.0") > parse_version_tuple("v0.9.9"));
        assert_eq!(parse_version_tuple("v0.3.4"), parse_version_tuple("0.3.4"));
        assert!(parse_version_tuple("v0.3.4-alpha") >= parse_version_tuple("v0.3.4"));
    }

    #[test]
    fn test_max_update_bytes_covers_appimage() {
        // Ensure MAX_UPDATE_BYTES accommodates large multi-arch AppImages (>85MB)
        assert!(MAX_UPDATE_BYTES >= 200 * 1024 * 1024);
    }

    #[test]
    fn test_cymru_mhr_and_zip_corpus_extractor() {
        let valid_sha = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        assert_eq!(
            cymru_mhr_query_host(valid_sha).as_deref(),
            Some("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f.malware.hash.cymru.com")
        );
        assert!(cymru_mhr_query_host("not-a-hash").is_none());

        // Minimal Stored (method 0) ZIP containing one SHA-256 line
        let payload = format!("# comment\n{}\n", valid_sha);
        let name = b"full_sha256.txt";
        let mut zip = Vec::new();
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&20u16.to_le_bytes()); // version
        zip.extend_from_slice(&0u16.to_le_bytes());  // flags
        zip.extend_from_slice(&0u16.to_le_bytes());  // method: Stored
        zip.extend_from_slice(&0u16.to_le_bytes());  // mod time
        zip.extend_from_slice(&0u16.to_le_bytes());  // mod date
        zip.extend_from_slice(&0u32.to_le_bytes());  // crc32
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // comp size
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // uncomp size
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());    // name len
        zip.extend_from_slice(&0u16.to_le_bytes());                   // extra len
        zip.extend_from_slice(name);
        zip.extend_from_slice(payload.as_bytes());

        let extracted = extract_first_zip_entry_text(&zip).expect("ZIP extract should succeed");
        assert!(extracted.contains(valid_sha));
    }

    #[test]
    fn feed_hygiene_rejects_safe_domains_html_and_empty_hashes() {
        assert!(is_valid_and_blockable_domain("malware-c2-drop.example"));
        assert!(!is_valid_and_blockable_domain("github.com"));
        assert!(!is_valid_and_blockable_domain("raw.githubusercontent.com"));
        assert!(!is_valid_and_blockable_domain("accounts.google.com"));
        assert!(!is_valid_and_blockable_domain("localhost"));
        assert!(!is_valid_and_blockable_domain("bad_domain"));

        assert!(validate_feed_body("<!DOCTYPE html><html>captive portal</html>".into()).is_err());
        assert!(validate_feed_body("127.0.0.1 evil-drop.xyz".into()).is_ok());

        let urlhaus = "\
# comment
127.0.0.1 github.com
127.0.0.1 api.google.com
<html><body>portal</body></html>
127.0.0.1 evil-c2-panel.top
0.0.0.0 phish-login.club
8.8.8.8 dns.quad
";
        let hosts = parse_urlhaus_hosts(urlhaus);
        assert!(hosts.contains("evil-c2-panel.top"));
        assert!(hosts.contains("phish-login.club"));
        assert!(!hosts.contains("github.com"));
        assert!(!hosts.contains("api.google.com"));
        assert_eq!(hosts.len(), 2);

        let phish = "\
\"2026-11-14\",9.0,\"https://raw.githubusercontent.com/user/repo\",\"1.2.3.4\"
\"2026-11-14\",9.5,\"https://steal-creds-now.xyz/login\",\"5.6.7.8\"
";
        let phish_doms = parse_phishstats_domains(phish);
        assert!(phish_doms.contains("steal-creds-now.xyz"));
        assert!(!phish_doms.contains("raw.githubusercontent.com"));

        let hashes = parse_sha256_list(&format!(
            "{}\n{}\nshort_bad\n",
            EMPTY_FILE_SHA256,
            "b".repeat(64)
        ));
        assert!(!hashes.contains(EMPTY_FILE_SHA256));
        assert!(hashes.contains(&"b".repeat(64)));
    }

    #[test]
    fn network_gateway_sinkhole_and_wan_smb_port_detection() {
        let user_hosts = "127.0.0.1 localhost\n192.168.1.50 nas.local\n";
        let doms = vec![
            "evil-c2-panel.top".to_string(),
            "github.com".to_string(), // must be rejected by PROTECTED_SAFE_DOMAINS
            "phish-login.club".to_string(),
        ];

        let (armed, count) = apply_sinkhole_hosts_block(user_hosts, &doms, true);
        assert_eq!(count, 2);
        assert!(armed.contains("192.168.1.50 nas.local"));
        assert!(armed.contains("0.0.0.0 evil-c2-panel.top"));
        assert!(armed.contains("0.0.0.0 phish-login.club"));
        assert!(!armed.contains("github.com"));

        // Disabling cleanly removes only the Genesis Seek sinkhole block
        let (disarmed, count_off) = apply_sinkhole_hosts_block(&armed, &doms, false);
        assert_eq!(count_off, 0);
        assert!(disarmed.contains("127.0.0.1 localhost"));
        assert!(disarmed.contains("192.168.1.50 nas.local"));
        assert!(!disarmed.contains("evil-c2-panel.top"));
        assert!(!disarmed.contains(SINKHOLE_START_MARKER));

        // Outbound WAN SMB port 445 is Critical; LAN SMB port 445 is Safe
        let (wan_smb_risk, _) = evaluate_port_risk(445, "198.51.100.77:445");
        assert_eq!(wan_smb_risk, "Critical");
        let (lan_smb_risk, _) = evaluate_port_risk(445, "192.168.1.10:445");
        assert_eq!(lan_smb_risk, "Safe");
    }

    #[test]
    fn ipv6_socket_parsing_and_nfs_ldap_risk_detection() {
        // IPv6 private/loopback vs WAN classification (both bracketed and bare)
        assert!(is_private_or_loopback_ip("::1"));
        assert!(is_private_or_loopback_ip("[::1]:445"));
        assert!(is_private_or_loopback_ip("fe80::1234:abcd"));
        assert!(is_private_or_loopback_ip("fd12:3456:789a::1"));
        assert!(is_private_or_loopback_ip("::ffff:192.168.1.5"));
        assert!(!is_private_or_loopback_ip("2001:db8::42"));
        assert!(!is_private_or_loopback_ip("[2606:4700:4700::1111]:445"));
        assert!(!is_private_or_loopback_ip("::ffff:198.51.100.20"));

        // WAN IPv6 SMB (445) & LDAP (389) flagged; exposed NFS listener (2049) Critical
        let (wan_v6_smb, _) = evaluate_port_risk(445, "2606:4700:4700::1111");
        assert_eq!(wan_v6_smb, "Critical");
        let (wan_ldap, _) = evaluate_port_risk(389, "198.51.100.77:389");
        assert_eq!(wan_ldap, "Suspicious");
        let (nfs_listen, _) = evaluate_socket_risk(2049, "0.0.0.0", 0, "0.0.0.0", "LISTEN");
        assert_eq!(nfs_listen, "Critical");
        let (nfs_local, _) = evaluate_socket_risk(2049, "127.0.0.1", 0, "0.0.0.0", "LISTEN");
        assert_eq!(nfs_local, "Safe");

        #[cfg(target_os = "linux")]
        {
            // ::1 on port 2049 (0x0801) in /proc/net/tcp6 little-endian 32-bit word format
            let (ip, port) = parse_proc_hex_ipv6_port("00000000000000000000000001000000:0801");
            assert_eq!(ip, "::1");
            assert_eq!(port, 2049);
        }
    }
}

