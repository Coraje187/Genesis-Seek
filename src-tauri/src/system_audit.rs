#[cfg(target_os = "linux")]
use crate::realtime_shield;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub id: String,
    pub category: String,
    pub title: String,
    pub status: String, // "PASS", "WARN", "FAIL"
    pub current_value: String,
    pub expected_value: String,
    pub severity: String, // "Low", "Medium", "High", "Critical"
    pub description: String,
    pub can_auto_fix: bool,
    pub fix_description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemAuditReport {
    pub os_name: String,
    pub kernel_release: String,
    pub hardening_score: u32,
    pub total_checks: usize,
    pub passed_checks: usize,
    pub warnings_count: usize,
    pub critical_count: usize,
    pub findings: Vec<AuditFinding>,
    pub suid_flagged: Vec<String>,
    pub last_audited: String,
}

#[cfg(target_os = "linux")]
fn read_sysctl(proc_path: &str) -> Option<String> {
    fs::read_to_string(proc_path)
        .ok()
        .map(|s| s.trim().to_string())
}

/// Parse a Linux kernel release string (e.g. "6.12.117-1-lts" or "6.6.163+deb12")
/// into `(major, minor, patch)`.
#[cfg(any(target_os = "linux", test))]
pub fn parse_kernel_version(release: &str) -> Option<(u32, u32, u32)> {
    let base = release.split(['-', '+', ' ']).next()?;
    let mut parts = base.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next().and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

/// Returns true if the kernel version meets or exceeds known upstream patched LTS/mainline
/// thresholds for CVE-2026-99362 ("NFS2ROOT").
#[cfg(any(target_os = "linux", test))]
pub fn is_linux_kernel_patched_nfs2root(ver: (u32, u32, u32)) -> bool {
    match (ver.0, ver.1) {
        (5, 10) => ver.2 >= 275,
        (5, 15) => ver.2 >= 226,
        (6, 1) => ver.2 >= 193,
        (6, 6) => ver.2 >= 163,
        (6, 12) => ver.2 >= 117,
        (6, 18) => ver.2 >= 61,
        (maj, min) if maj > 6 || (maj == 6 && min >= 19) => true,
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn is_tcp_port_listening(port: u16) -> bool {
    let hex_port = format!(":{:04X}", port);
    for proc_file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(content) = fs::read_to_string(proc_file) {
            for line in content.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                // State "0A" is TCP_LISTEN
                if parts.len() >= 4 && parts[3] == "0A" && parts[1].ends_with(&hex_port) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn check_sysctl_param(
    findings: &mut Vec<AuditFinding>,
    id: &str,
    category: &str,
    title: &str,
    proc_path: &str,
    expected: &[&str],
    expected_label: &str,
    severity: &str,
    description: &str,
    fix_desc: &str,
) {
    if let Some(val) = read_sysctl(proc_path) {
        let passed = expected.iter().any(|e| *e == val);
        findings.push(AuditFinding {
            id: id.to_string(),
            category: category.to_string(),
            title: title.to_string(),
            status: if passed { "PASS".into() } else { "WARN".into() },
            current_value: val,
            expected_value: expected_label.to_string(),
            severity: if passed { "Low".into() } else { severity.to_string() },
            description: description.to_string(),
            can_auto_fix: !passed,
            fix_description: fix_desc.to_string(),
        });
    }
}

#[cfg(target_os = "linux")]
fn scan_suid_binaries() -> (Vec<String>, usize) {
    use std::os::unix::fs::PermissionsExt;

    // Curated baseline of standard, expected Linux SUID/SGID system utilities
    let baseline: HashSet<&str> = [
        "sudo",
        "su",
        "passwd",
        "mount",
        "umount",
        "pkexec",
        "chsh",
        "chfn",
        "newgrp",
        "gpasswd",
        "fusermount",
        "fusermount3",
        "unix_chkpwd",
        "ping",
        "ping6",
        "dbus-daemon-launch-helper",
        "polkit-agent-helper-1",
        "ssh-keysign",
        "chromium-sandbox",
        "chrome-sandbox",
        "bwrap",
        "ksu",
        "chage",
        "expiry",
        "wall",
        "write",
        "crontab",
        "at",
        "Xorg.wrap",
        "mount.nfs",
        "mount.cifs",
        "mount.ntfs-3g",
        "ntfs-3g",
        "pppd",
        "ssh-agent",
        "VBoxHeadless",
        "VBoxSDL",
        "VBoxNetAdpCtl",
        "VBoxNetDHCP",
        "locate",
        "mlocate",
        "postdrop",
        "postqueue",
        "pam_timestamp_check",
        "userhelper",
        "suexec",
    ]
    .into_iter()
    .collect();

    // Known dangerous GTFOBins if given SUID bit
    let high_risk_bins: HashSet<&str> = [
        "bash", "sh", "dash", "zsh", "fish", "python", "python3", "perl", "ruby", "php", "node",
        "vim", "vi", "nano", "less", "more", "find", "nmap", "nc", "ncat", "socat", "curl",
        "wget", "tar", "zip", "unzip", "awk", "sed", "cp", "mv", "chmod", "chown", "dd", "tee",
        "gcc", "g++", "make", "docker", "gdb", "strace", "env",
    ]
    .into_iter()
    .collect();

    let scan_dirs = ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"];
    let mut seen_dirs = HashSet::new();
    let mut flagged = Vec::new();
    let mut total_suid = 0usize;

    for dir in &scan_dirs {
        let canon = fs::canonicalize(dir).unwrap_or_else(|_| Path::new(dir).to_path_buf());
        if !seen_dirs.insert(canon) {
            continue;
        }
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_symlink() || !path.is_file() {
                    continue;
                }
                if let Ok(meta) = fs::metadata(&path) {
                    let mode = meta.permissions().mode();
                    // Check SUID (04000)
                    if mode & 0o4000 != 0 {
                        total_suid += 1;
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default();

                        if high_risk_bins.contains(name.as_str()) {
                            flagged.push(format!("CRITICAL SUID LPE VECTOR: {} (mode {:o})", path.display(), mode & 0o7777));
                        } else if !baseline.contains(name.as_str()) {
                            flagged.push(format!("Non-standard SUID binary: {} (mode {:o})", path.display(), mode & 0o7777));
                        }
                    }
                }
            }
        }
    }

    (flagged, total_suid)
}

#[cfg(target_os = "linux")]
fn check_mount_flags(mount_point: &str, required_flags: &[&str]) -> (bool, String) {
    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        for line in mounts.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 && parts[1] == mount_point {
                let opts: Vec<&str> = parts[3].split(',').collect();
                let missing: Vec<&str> = required_flags
                    .iter()
                    .copied()
                    .filter(|f| !opts.contains(f))
                    .collect();
                if missing.is_empty() {
                    return (true, parts[3].to_string());
                } else {
                    return (false, format!("{} (missing: {})", parts[3], missing.join(", ")));
                }
            }
        }
    }
    (false, "Not mounted separately".to_string())
}

#[cfg(target_os = "linux")]
pub fn run_system_audit() -> SystemAuditReport {
    let os_name = fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|c| {
            c.lines()
                .find(|l| l.starts_with("PRETTY_NAME="))
                .map(|l| l.trim_start_matches("PRETTY_NAME=").trim_matches('"').to_string())
        })
        .unwrap_or_else(|| "Linux".to_string());

    let kernel_release = read_sysctl("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|| "Unknown".to_string());

    let mut findings = Vec::new();

    // 1. Kernel & Memory Protections
    check_sysctl_param(
        &mut findings,
        "SYSCTL_ASLR",
        "Kernel & Memory",
        "Full Address Space Layout Randomization (ASLR)",
        "/proc/sys/kernel/randomize_va_space",
        &["2"],
        "2 (Full ASLR)",
        "Critical",
        "Randomizes memory layout of stack, heap, and libraries to defeat memory corruption exploits.",
        "Set kernel.randomize_va_space = 2",
    );

    check_sysctl_param(
        &mut findings,
        "SYSCTL_KPTR",
        "Kernel & Memory",
        "Kernel Pointer Address Restriction (kptr_restrict)",
        "/proc/sys/kernel/kptr_restrict",
        &["2"],
        "2 (Hidden from all users)",
        "High",
        "Hides exposed kernel memory addresses in /proc/kallsyms to prevent KASLR bypasses.",
        "Set kernel.kptr_restrict = 2",
    );

    check_sysctl_param(
        &mut findings,
        "SYSCTL_DMESG",
        "Kernel & Memory",
        "Kernel Ring Buffer Restriction (dmesg_restrict)",
        "/proc/sys/kernel/dmesg_restrict",
        &["1"],
        "1 (Root only)",
        "Medium",
        "Prevents unprivileged users from reading kernel dmesg logs that leak addresses or hardware state.",
        "Set kernel.dmesg_restrict = 1",
    );

    check_sysctl_param(
        &mut findings,
        "SYSCTL_BPF",
        "Kernel & Memory",
        "Unprivileged eBPF Disabled",
        "/proc/sys/kernel/unprivileged_bpf_disabled",
        &["1", "2"],
        "1 (Disabled)",
        "Critical",
        "Mitigates eBPF verifier privilege escalation exploits by blocking unprivileged BPF syscalls.",
        "Set kernel.unprivileged_bpf_disabled = 1",
    );

    check_sysctl_param(
        &mut findings,
        "SYSCTL_PTRACE",
        "Kernel & Memory",
        "Yama Ptrace Process Injection Scope",
        "/proc/sys/kernel/yama/ptrace_scope",
        &["1", "2", "3"],
        "1+ (Restricted)",
        "High",
        "Stops non-parent processes from injecting code or reading memory of running user apps.",
        "Set kernel.yama.ptrace_scope = 1",
    );

    check_sysctl_param(
        &mut findings,
        "SYSCTL_SUID_DUMP",
        "Kernel & Memory",
        "SUID Core Dump Restriction",
        "/proc/sys/fs/suid_dumpable",
        &["0"],
        "0 (Disabled)",
        "High",
        "Prevents privileged setuid binaries from dumping sensitive memory (keys, passwords) to disk.",
        "Set fs.suid_dumpable = 0",
    );

    // 2. Network Stack Hardening
    check_sysctl_param(
        &mut findings,
        "SYSCTL_SYNCOOKIES",
        "Network Stack",
        "TCP SYN Flood Protection (SYN Cookies)",
        "/proc/sys/net/ipv4/tcp_syncookies",
        &["1"],
        "1 (Enabled)",
        "High",
        "Defends against TCP SYN flood Denial-of-Service attacks exhausting connection tables.",
        "Set net.ipv4.tcp_syncookies = 1",
    );

    check_sysctl_param(
        &mut findings,
        "SYSCTL_RP_FILTER",
        "Network Stack",
        "Strict Reverse Path Filtering (Anti-IP Spoofing)",
        "/proc/sys/net/ipv4/conf/all/rp_filter",
        &["1", "2"],
        "1 (Strict)",
        "Medium",
        "Drops incoming packets with spoofed source IP addresses that fail routing verification.",
        "Set net.ipv4.conf.all.rp_filter = 1",
    );

    check_sysctl_param(
        &mut findings,
        "SYSCTL_ICMP_REDIRECT",
        "Network Stack",
        "Ignore ICMP Redirects (MITM Prevention)",
        "/proc/sys/net/ipv4/conf/all/accept_redirects",
        &["0"],
        "0 (Ignored)",
        "Medium",
        "Prevents malicious routers or LAN attackers from altering system routing tables via ICMP redirects.",
        "Set net.ipv4.conf.all.accept_redirects = 0",
    );

    check_sysctl_param(
        &mut findings,
        "SYSCTL_SEND_REDIRECTS",
        "Network Stack",
        "Disable ICMP Redirect Sending",
        "/proc/sys/net/ipv4/conf/all/send_redirects",
        &["0"],
        "0 (Disabled)",
        "Low",
        "Prevents the host from acting as a router and sending ICMP route redirects.",
        "Set net.ipv4.conf.all.send_redirects = 0",
    );

    check_sysctl_param(
        &mut findings,
        "SYSCTL_MPTCP",
        "Network Stack",
        "MPTCP Attack Surface Disabled (CVE-2026-98432)",
        "/proc/sys/net/mptcp/enabled",
        &["0"],
        "0 (Disabled)",
        "High",
        "Disables Multipath TCP socket stack when unused to prevent zero-click kernel memory corruption.",
        "Set net.mptcp.enabled = 0",
    );

    check_sysctl_param(
        &mut findings,
        "SYSCTL_IPV6_ICMP_REDIRECT",
        "Network Stack",
        "Ignore IPv6 ICMP Redirects (MITM Prevention)",
        "/proc/sys/net/ipv6/conf/all/accept_redirects",
        &["0"],
        "0 (Ignored)",
        "Medium",
        "Prevents malicious routers or LAN attackers from altering IPv6 routing tables via ICMPv6 redirects.",
        "Set net.ipv6.conf.all.accept_redirects = 0",
    );

    // CVE-2026-139281: Linux Netfilter nf_conntrack IPv6 Stateful Firewall Bypass
    let ipv6_disabled = read_sysctl("/proc/sys/net/ipv6/conf/all/disable_ipv6")
        .map(|v| v == "1")
        .unwrap_or(false);
    let nf_conntrack_loaded = Path::new("/sys/module/nf_conntrack").exists()
        || Path::new("/proc/net/nf_conntrack").exists();
    let parsed_kver = parse_kernel_version(&kernel_release);

    if !ipv6_disabled && nf_conntrack_loaded {
        findings.push(AuditFinding {
            id: "CVE_2026_139281_IPV6_NETFILTER".into(),
            category: "Kernel CVE Exposure".into(),
            title: "IPv6 Netfilter Firewall Bypass Exposure (CVE-2026-139281)".into(),
            status: "WARN".into(),
            current_value: format!("IPv6 Active + nf_conntrack Loaded (Kernel {})", kernel_release),
            expected_value: "Patched Kernel or IPv6 Disabled".into(),
            severity: "Critical".into(),
            description: "CVE-2026-139281 (CVSS 9.1): Crafted IPv6 fragment/extension-header chains (>255 bytes) can truncate the u8 offset in nf_conntrack and bypass stateful nftables/iptables rules. Update your Linux kernel to a patched build (netfilter: nf_conntrack: avoid truncating IPv6 nexthdr offset) or disable IPv6 if unused.".into(),
            can_auto_fix: true,
            fix_description: "Opt-in mitigation: disable IPv6 via sysctl (net.ipv6.conf.all.disable_ipv6=1) until kernel is patched".into(),
        });
    } else {
        findings.push(AuditFinding {
            id: "CVE_2026_139281_IPV6_NETFILTER".into(),
            category: "Kernel CVE Exposure".into(),
            title: "IPv6 Netfilter Firewall Bypass Exposure (CVE-2026-139281)".into(),
            status: "PASS".into(),
            current_value: if ipv6_disabled {
                "IPv6 Disabled (Mitigated)".into()
            } else {
                "nf_conntrack Not Loaded".into()
            },
            expected_value: "Patched Kernel or IPv6 Disabled".into(),
            severity: "Low".into(),
            description: "IPv6 stateful conntrack bypass surface (CVE-2026-139281) is not active on this host.".into(),
            can_auto_fix: false,
            fix_description: "Keep Linux kernel updated.".into(),
        });
    }

    // CVE-2026-99362 ("NFS2ROOT"): Linux Kernel nfsd Heap Buffer Overflow (CVSS 9.8)
    let nfsd_active = Path::new("/sys/module/nfsd").exists()
        || fs::read_to_string("/proc/mounts")
            .map(|m| m.contains(" /proc/fs/nfsd "))
            .unwrap_or(false)
        || is_tcp_port_listening(2049);
    let nfs_patched = parsed_kver
        .map(is_linux_kernel_patched_nfs2root)
        .unwrap_or(false);
    if nfsd_active && !nfs_patched {
        findings.push(AuditFinding {
            id: "CVE_2026_99362_NFS2ROOT".into(),
            category: "Kernel CVE Exposure".into(),
            title: "NFS Server Remote Root Exposure (CVE-2026-99362 / NFS2ROOT)".into(),
            status: "FAIL".into(),
            current_value: format!("nfsd / Port 2049 Active on Kernel {}", kernel_release),
            expected_value: "nfsd Inactive or Kernel Patched (>= 6.12.117 / 6.6.163 / 6.18.61)".into(),
            severity: "Critical".into(),
            description: "CVE-2026-99362 (CVSS 9.8): Unauthenticated remote heap buffer overflow in Linux nfsd (NFSv4.1/4.2) allows KASLR bypass and root compromise. Update kernel immediately or stop/firewall TCP port 2049.".into(),
            can_auto_fix: false,
            fix_description: "Update Linux kernel and restrict TCP port 2049 to trusted LAN hosts.".into(),
        });
    } else {
        findings.push(AuditFinding {
            id: "CVE_2026_99362_NFS2ROOT".into(),
            category: "Kernel CVE Exposure".into(),
            title: "NFS Server Remote Root Exposure (CVE-2026-99362 / NFS2ROOT)".into(),
            status: "PASS".into(),
            current_value: if !nfsd_active {
                "nfsd Inactive (Port 2049 Closed)".into()
            } else {
                format!("Kernel {} Meets Patched Threshold", kernel_release)
            },
            expected_value: "nfsd Inactive or Kernel Patched".into(),
            severity: "Low".into(),
            description: "Linux NFS server (nfsd) remote root attack surface is inactive or running a patched kernel.".into(),
            can_auto_fix: false,
            fix_description: "Keep Linux kernel updated.".into(),
        });
    }

    // CVE-2026-31431 ("CopyFail") & CVE-2025-39964: Linux AF_ALG Crypto Socket LPE / Race
    let af_alg_loaded = Path::new("/sys/module/algif_aead").exists()
        || Path::new("/sys/module/af_alg").exists()
        || Path::new("/sys/module/algif_skcipher").exists()
        || Path::new("/sys/module/algif_hash").exists();
    findings.push(AuditFinding {
        id: "CVE_2026_31431_COPYFAIL_AF_ALG".into(),
        category: "Kernel CVE Exposure".into(),
        title: "Linux AF_ALG Crypto Surface (CVE-2026-31431 / CVE-2025-39964)".into(),
        status: if af_alg_loaded { "WARN".into() } else { "PASS".into() },
        current_value: if af_alg_loaded {
            format!("AF_ALG / algif_* Loaded (Kernel {})", kernel_release)
        } else {
            "AF_ALG Modules Not Loaded".into()
        },
        expected_value: "AF_ALG Unloaded/Blacklisted or Kernel Patched".into(),
        severity: if af_alg_loaded { "High".into() } else { "Low".into() },
        description: if af_alg_loaded {
            "CVE-2026-31431 (CopyFail) & CVE-2025-39964 (CISA KEV): AF_ALG crypto socket modules are loaded. On unpatched kernels, concurrent AF_ALG writes or algif_aead page-cache corruption allow root LPE and container escape. Update kernel or blacklist algif_* modules if unused.".into()
        } else {
            "AF_ALG kernel crypto modules are not currently loaded.".into()
        },
        can_auto_fix: af_alg_loaded,
        fix_description: "Opt-in mitigation: blacklist af_alg/algif_* in /etc/modprobe.d/99-genesis-seek-blacklist.conf".into(),
    });

    // CVE-2026-46300 (CISA KEV): Linux Kernel IPsec / ESP Socket Buffer Coalescing
    let ipsec_esp_loaded = Path::new("/sys/module/esp4").exists()
        || Path::new("/sys/module/esp6").exists()
        || Path::new("/sys/module/xfrm_user").exists();
    findings.push(AuditFinding {
        id: "CVE_2026_46300_IPSEC_ESP".into(),
        category: "Kernel CVE Exposure".into(),
        title: "Linux IPsec / ESP Page-Cache Corruption Surface (CVE-2026-46300)".into(),
        status: if ipsec_esp_loaded { "WARN".into() } else { "PASS".into() },
        current_value: if ipsec_esp_loaded {
            format!("IPsec ESP / XFRM Modules Loaded (Kernel {})", kernel_release)
        } else {
            "IPsec ESP Modules Not Loaded".into()
        },
        expected_value: "ESP Modules Unused or Kernel Patched".into(),
        severity: if ipsec_esp_loaded { "High".into() } else { "Low".into() },
        description: if ipsec_esp_loaded {
            "CVE-2026-46300 (CISA KEV): IPsec ESP / xfrm modules are loaded. Unpatched kernels can corrupt page-cache-backed data during ESP decryption (exploited in the wild to plant webshells). Ensure your Linux kernel is patched.".into()
        } else {
            "IPsec ESP kernel modules (esp4/esp6/xfrm_user) are not loaded.".into()
        },
        can_auto_fix: false,
        fix_description: "Update Linux kernel and monitor webroot / read-only files for unexpected modifications.".into(),
    });

    // CVE-2026-53266 (CISA KEV): Linux Kernel ebtables SNAT OOB Write
    let ebt_snat_loaded = Path::new("/sys/module/ebt_snat").exists()
        || Path::new("/sys/module/ebtables").exists();
    findings.push(AuditFinding {
        id: "CVE_2026_53266_EBTABLES_SNAT".into(),
        category: "Kernel CVE Exposure".into(),
        title: "Linux ebtables SNAT OOB Write Surface (CVE-2026-53266)".into(),
        status: if ebt_snat_loaded { "WARN".into() } else { "PASS".into() },
        current_value: if ebt_snat_loaded {
            format!("ebtables / ebt_snat Loaded (Kernel {})", kernel_release)
        } else {
            "ebtables / ebt_snat Not Loaded".into()
        },
        expected_value: "ebtables Blacklisted or Kernel Patched".into(),
        severity: if ebt_snat_loaded { "Critical".into() } else { "Low".into() },
        description: if ebt_snat_loaded {
            "CVE-2026-53266 (CISA KEV): ebtables / ebt_snat is loaded. On unpatched kernels, ARP sender hardware address rewrite causes an OOB write into splice-imported file pages. Patch kernel or blacklist ebt_snat/ebtables if unused.".into()
        } else {
            "ebtables / ebt_snat kernel modules are not loaded.".into()
        },
        can_auto_fix: ebt_snat_loaded,
        fix_description: "Opt-in mitigation: blacklist ebt_snat & ebtables in /etc/modprobe.d/99-genesis-seek-blacklist.conf".into(),
    });

    // CVE-2025-39682 (CISA KEV): Linux Kernel kTLS Receive Path Bypass
    let ktls_loaded = Path::new("/sys/module/tls").exists();
    findings.push(AuditFinding {
        id: "CVE_2025_39682_KTLS".into(),
        category: "Kernel CVE Exposure".into(),
        title: "Linux Kernel kTLS Receive Path Surface (CVE-2025-39682)".into(),
        status: if ktls_loaded { "WARN".into() } else { "PASS".into() },
        current_value: if ktls_loaded {
            format!("kTLS (tls) Module Loaded (Kernel {})", kernel_release)
        } else {
            "kTLS Module Not Loaded".into()
        },
        expected_value: "kTLS Blacklisted or Kernel Patched".into(),
        severity: if ktls_loaded { "High".into() } else { "Low".into() },
        description: if ktls_loaded {
            "CVE-2025-39682 (CISA KEV): The kernel TLS (tls) module is loaded. Unpatched kernels mishandle zero-length TLS records in rx_list recvmsg() processing. Patch kernel or blacklist the tls module if not required.".into()
        } else {
            "Linux kTLS (tls) kernel module is not loaded.".into()
        },
        can_auto_fix: ktls_loaded,
        fix_description: "Opt-in mitigation: blacklist tls kernel module in /etc/modprobe.d/99-genesis-seek-blacklist.conf".into(),
    });

    // CVE-2026-123158 (CISA KEV): OpenSSH Authentication Bypass Exposure
    let ssh_listening = is_tcp_port_listening(22);
    findings.push(AuditFinding {
        id: "CVE_2026_123158_OPENSSH".into(),
        category: "SSH & Authentication".into(),
        title: "OpenSSH Server Exposure & Auth Bypass Check (CVE-2026-123158)".into(),
        status: if ssh_listening { "WARN".into() } else { "PASS".into() },
        current_value: if ssh_listening {
            "TCP Port 22 (sshd) Listening".into()
        } else {
            "Port 22 Closed / sshd Inactive".into()
        },
        expected_value: "Patched openssh-server & Restricted Port 22".into(),
        severity: if ssh_listening { "High".into() } else { "Low".into() },
        description: if ssh_listening {
            "CVE-2026-123158 (CISA KEV): sshd is listening on TCP port 22. Ensure openssh-server is upgraded to the latest patched build to prevent unexpected-status-code authentication bypass, and restrict port 22 via firewall.".into()
        } else {
            "OpenSSH server is not listening on TCP port 22.".into()
        },
        can_auto_fix: false,
        fix_description: "Upgrade openssh-server via your package manager and firewall TCP port 22.".into(),
    });

    // 3. Mandatory Access Control (AppArmor / SELinux / Landlock LSM)
    let apparmor_on = Path::new("/sys/kernel/security/apparmor/profiles").exists()
        || fs::read_to_string("/sys/module/apparmor/parameters/enabled")
            .map(|s| s.trim() == "Y")
            .unwrap_or(false);
    let selinux_on = fs::read_to_string("/sys/fs/selinux/enforce")
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
    let lsm_list = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let landlock_on = lsm_list.contains("landlock");
    let lockdown_on = lsm_list.contains("lockdown");
    let mac_active = apparmor_on || selinux_on || landlock_on;
    findings.push(AuditFinding {
        id: "FRAMEWORK_MAC".into(),
        category: "Security Frameworks".into(),
        title: "Linux Security Modules (AppArmor / SELinux / Landlock)".into(),
        status: if mac_active { "PASS".into() } else { "WARN".into() },
        current_value: if apparmor_on {
            "AppArmor Active".into()
        } else if selinux_on {
            "SELinux Enforcing".into()
        } else if landlock_on && lockdown_on {
            "Landlock + Lockdown LSM Active".into()
        } else if landlock_on {
            "Landlock LSM Active".into()
        } else {
            "Not Enforced".into()
        },
        expected_value: "AppArmor, SELinux, or Landlock LSM".into(),
        severity: if mac_active { "Low".into() } else { "Medium".into() },
        description: "Confines applications and daemons to strict filesystem and kernel sandboxes via active LSMs.".into(),
        can_auto_fix: false,
        fix_description: "Enable AppArmor, SELinux, or Landlock LSM in kernel boot parameters.".into(),
    });

    // 4. Firewall Status (UFW / firewalld / nftables)
    let ufw_active = fs::read_to_string("/etc/ufw/ufw.conf")
        .map(|s| s.contains("ENABLED=yes"))
        .unwrap_or(false);
    let firewalld_active = std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", "firewalld"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let nft_active = std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", "nftables"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let fw_active = ufw_active || firewalld_active || nft_active;
    let can_fix_fw = !fw_active && (Path::new("/usr/sbin/ufw").exists() || Path::new("/usr/bin/ufw").exists());

    findings.push(AuditFinding {
        id: "FIREWALL_ACTIVE".into(),
        category: "Security Frameworks".into(),
        title: "Host Firewall Active (UFW / firewalld / nftables)".into(),
        status: if fw_active { "PASS".into() } else { "WARN".into() },
        current_value: if ufw_active {
            "UFW Active".into()
        } else if firewalld_active {
            "firewalld Active".into()
        } else if nft_active {
            "nftables Active".into()
        } else {
            "Inactive / Unconfigured".into()
        },
        expected_value: "Firewall Enabled (Default Deny Incoming)".into(),
        severity: if fw_active { "Low".into() } else { "High".into() },
        description: "Blocks unsolicited incoming network connections and lateral movement probes.".into(),
        can_auto_fix: can_fix_fw,
        fix_description: "Enable UFW firewall with default deny incoming policy".into(),
    });

    // 5. Filesystem & Mount Security
    let (shm_ok, shm_opts) = check_mount_flags("/dev/shm", &["nosuid", "nodev", "noexec"]);
    findings.push(AuditFinding {
        id: "MOUNT_DEV_SHM".into(),
        category: "Filesystem & Mounts".into(),
        title: "/dev/shm Hardened Mount Options (noexec,nosuid,nodev)".into(),
        status: if shm_ok { "PASS".into() } else { "WARN".into() },
        current_value: shm_opts,
        expected_value: "noexec,nosuid,nodev".into(),
        severity: if shm_ok { "Low".into() } else { "Medium".into() },
        description: "Prevents attackers from dropping and executing payloads directly out of shared RAM memory.".into(),
        can_auto_fix: !shm_ok,
        fix_description: "Remount /dev/shm with noexec,nosuid,nodev".into(),
    });

    // Check /etc/shadow permissions
    let shadow_ok = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata("/etc/shadow")
            .map(|m| (m.permissions().mode() & 0o007) == 0)
            .unwrap_or(true)
    };
    findings.push(AuditFinding {
        id: "PERM_SHADOW".into(),
        category: "Filesystem & Mounts".into(),
        title: "/etc/shadow Permissions Locked Down".into(),
        status: if shadow_ok { "PASS".into() } else { "FAIL".into() },
        current_value: if shadow_ok { "Restricted (Not World-Readable)".into() } else { "Exposed!".into() },
        expected_value: "0640 or 0600 (root:shadow)".into(),
        severity: if shadow_ok { "Low".into() } else { "Critical".into() },
        description: "Protects hashed user passwords from unauthorized local reads.".into(),
        can_auto_fix: !shadow_ok,
        fix_description: "chmod 640 /etc/shadow".into(),
    });

    // 6. SUID / SGID Binary Audit
    let (suid_flagged, total_suid) = scan_suid_binaries();
    let suid_clean = suid_flagged.is_empty();
    findings.push(AuditFinding {
        id: "AUDIT_SUID".into(),
        category: "SUID & Rootkit Audit".into(),
        title: "SUID Privilege Escalation Binary Audit".into(),
        status: if suid_clean { "PASS".into() } else { "WARN".into() },
        current_value: format!("{} standard SUID checked, {} flagged", total_suid, suid_flagged.len()),
        expected_value: "0 unexpected SUID binaries".into(),
        severity: if suid_clean { "Low".into() } else { "High".into() },
        description: if suid_clean {
            "All SUID binaries match standard Linux OS baselines; no rogue GTFOBins SUID backdoors found.".into()
        } else {
            format!("Flagged items: {}", suid_flagged.join(" | "))
        },
        can_auto_fix: false,
        fix_description: "Review flagged binaries and strip SUID bit (chmod u-s) if unauthorized.".into(),
    });

    // 7. SSH Configuration Audit
    if let Ok(sshd_cfg) = fs::read_to_string("/etc/ssh/sshd_config") {
        let mut dropin_cfg = String::new();
        if let Ok(entries) = fs::read_dir("/etc/ssh/sshd_config.d") {
            for e in entries.flatten() {
                if let Ok(txt) = fs::read_to_string(e.path()) {
                    dropin_cfg.push_str(&txt);
                    dropin_cfg.push('\n');
                }
            }
        }
        let full_ssh = format!("{}\n{}", dropin_cfg, sshd_cfg);
        let root_login_safe = full_ssh.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#')
                && (t.eq_ignore_ascii_case("PermitRootLogin no")
                    || t.eq_ignore_ascii_case("PermitRootLogin prohibit-password"))
        });

        findings.push(AuditFinding {
            id: "SSH_ROOT_LOGIN".into(),
            category: "SSH & Authentication".into(),
            title: "SSH Root Login Restricted (PermitRootLogin no)".into(),
            status: if root_login_safe { "PASS".into() } else { "WARN".into() },
            current_value: if root_login_safe { "Disabled / Key-Only".into() } else { "Default / Permitted".into() },
            expected_value: "PermitRootLogin no".into(),
            severity: if root_login_safe { "Low".into() } else { "High".into() },
            description: "Blocks direct remote root brute-force login attempts over SSH.".into(),
            can_auto_fix: !root_login_safe,
            fix_description: "Enforce PermitRootLogin no via /etc/ssh/sshd_config.d/99-genesis-seek.conf".into(),
        });
    }

    // 8. Account & Password Hashing Policy
    if let Ok(login_defs) = fs::read_to_string("/etc/login.defs") {
        let strong_hash = login_defs.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#')
                && t.starts_with("ENCRYPT_METHOD")
                && (t.contains("YESCRYPT") || t.contains("SHA512"))
        });
        findings.push(AuditFinding {
            id: "AUTH_HASH_ALGO".into(),
            category: "SSH & Authentication".into(),
            title: "Strong Password Hashing Algorithm (YESCRYPT / SHA512)".into(),
            status: if strong_hash { "PASS".into() } else { "WARN".into() },
            current_value: if strong_hash { "YESCRYPT / SHA512".into() } else { "Legacy / Unspecified".into() },
            expected_value: "YESCRYPT or SHA512".into(),
            severity: if strong_hash { "Low".into() } else { "Medium".into() },
            description: "Ensures local user passwords are protected with modern memory-hard hashing.".into(),
            can_auto_fix: false,
            fix_description: "Configure ENCRYPT_METHOD YESCRYPT in /etc/login.defs".into(),
        });
    }

    // Calculate Score (0-100)
    let total_checks = findings.len();
    let passed_checks = findings.iter().filter(|f| f.status == "PASS").count();
    let warnings_count = findings.iter().filter(|f| f.status == "WARN").count();
    let critical_count = findings
        .iter()
        .filter(|f| f.status != "PASS" && (f.severity == "Critical" || f.severity == "High"))
        .count();

    let hardening_score = if total_checks == 0 {
        100
    } else {
        ((passed_checks as f64 / total_checks as f64) * 100.0).round() as u32
    };

    SystemAuditReport {
        os_name,
        kernel_release,
        hardening_score,
        total_checks,
        passed_checks,
        warnings_count,
        critical_count,
        findings,
        suid_flagged,
        last_audited: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    }
}

#[cfg(not(target_os = "linux"))]
fn query_win_reg_dword(key: &str, value_name: &str) -> Option<u32> {
    let out = std::process::Command::new("reg")
        .args(["query", key, "/v", value_name])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if line.contains(value_name) {
            if let Some(hex_tok) = line.split_whitespace().last() {
                if let Some(stripped) = hex_tok.strip_prefix("0x") {
                    return u32::from_str_radix(stripped, 16).ok();
                }
                return hex_tok.parse::<u32>().ok();
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
pub fn run_system_audit() -> SystemAuditReport {
    let mut findings = Vec::new();
    let os_name = "Windows Workstation".to_string();
    let kernel_release = "Win32 NT".to_string();

    // 1. Check HideFileExt (CVE-2024-43468)
    let hide_ext_ok = query_win_reg_dword(
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "HideFileExt",
    ) == Some(0);

    findings.push(AuditFinding {
        id: "WIN_HIDE_FILE_EXT".into(),
        category: "Windows Host Policy".into(),
        title: "Show Known File Extensions (CVE-2024-43468)".into(),
        status: if hide_ext_ok { "PASS".into() } else { "WARN".into() },
        current_value: if hide_ext_ok { "Extensions Visible".into() } else { "Extensions Hidden".into() },
        expected_value: "Visible (HideFileExt = 0)".into(),
        severity: if hide_ext_ok { "Low".into() } else { "High".into() },
        description: "Prevents double-extension malware masquerading (e.g., invoice.pdf.exe).".into(),
        can_auto_fix: !hide_ext_ok,
        fix_description: "Set HideFileExt = 0 in Windows Explorer registry".into(),
    });

    // 2. Check UAC
    let uac_ok = query_win_reg_dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    )
    .unwrap_or(1)
        == 1;

    findings.push(AuditFinding {
        id: "WIN_UAC".into(),
        category: "Windows Host Policy".into(),
        title: "User Account Control (UAC) Enabled".into(),
        status: if uac_ok { "PASS".into() } else { "WARN".into() },
        current_value: if uac_ok { "Enabled".into() } else { "Disabled".into() },
        expected_value: "Enabled (1)".into(),
        severity: if uac_ok { "Low".into() } else { "Critical".into() },
        description: "Blocks silent unprompted administrative privilege escalation.".into(),
        can_auto_fix: false,
        fix_description: "Enable UAC in Windows Control Panel".into(),
    });

    // 3. Check Vulnerable Driver Blocklist (CVE-2024-21338 BYOVD Defense)
    let driver_blocklist_ok = query_win_reg_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Control\CI\Config",
        "VulnerableDriverBlocklistEnable",
    ) == Some(1);

    findings.push(AuditFinding {
        id: "WIN_VULN_DRIVER_BLOCKLIST".into(),
        category: "Windows Kernel Policy".into(),
        title: "Microsoft Vulnerable Driver Blocklist (BYOVD / CVE-2024-21338)".into(),
        status: if driver_blocklist_ok { "PASS".into() } else { "WARN".into() },
        current_value: if driver_blocklist_ok { "Enabled (1)".into() } else { "Not Explicitly Enforced".into() },
        expected_value: "Enabled (VulnerableDriverBlocklistEnable = 1)".into(),
        severity: if driver_blocklist_ok { "Low".into() } else { "High".into() },
        description: "Blocks known vulnerable signed kernel drivers from being loaded in BYOVD EDR-blinding attacks.".into(),
        can_auto_fix: !driver_blocklist_ok,
        fix_description: "Enable VulnerableDriverBlocklistEnable = 1 (requires Administrator)".into(),
    });

    // 4. Check LDAP Client Signing Integrity (CVE-2026-70229 / CVE-2026-119958 NTLM Relay & LDAP Defense)
    let ldap_client_val = query_win_reg_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\LDAP",
        "LDAPClientIntegrity",
    )
    .unwrap_or(1);
    let ldap_signing_ok = ldap_client_val >= 1;

    findings.push(AuditFinding {
        id: "WIN_LDAP_SIGNING".into(),
        category: "Windows Network & AD".into(),
        title: "Windows LDAP Signing Enforcement (CVE-2026-70229 / CVE-2026-119958)".into(),
        status: if ldap_signing_ok { "PASS".into() } else { "WARN".into() },
        current_value: format!("LDAPClientIntegrity = {}", ldap_client_val),
        expected_value: "Negotiate/Require Signing (>= 1)".into(),
        severity: if ldap_signing_ok { "Low".into() } else { "Critical".into() },
        description: "Enforces LDAP signing to mitigate NTLM relay and Active Directory LDAP signing bypasses (CVE-2026-70229). Keep Windows updated for CVE-2026-119958 LDAP RCE.".into(),
        can_auto_fix: !ldap_signing_ok,
        fix_description: "Set LDAPClientIntegrity = 2 (Require Signing) in HKLM\\SYSTEM\\CurrentControlSet\\Services\\LDAP".into(),
    });

    // 5. Check SMB Server Signing (NTLM Relay & Lateral Movement Mitigation)
    let smb_signing_ok = query_win_reg_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "RequireSecuritySignature",
    ) == Some(1);

    findings.push(AuditFinding {
        id: "WIN_SMB_SIGNING".into(),
        category: "Windows Network & AD".into(),
        title: "SMB Server Packet Signing Required (NTLM Relay Mitigation)".into(),
        status: if smb_signing_ok { "PASS".into() } else { "WARN".into() },
        current_value: if smb_signing_ok { "Required (1)".into() } else { "Not Required (0)".into() },
        expected_value: "Required (RequireSecuritySignature = 1)".into(),
        severity: if smb_signing_ok { "Low".into() } else { "High".into() },
        description: "Prevents NTLM relay and SMB man-in-the-middle tampering on LAN/AD networks.".into(),
        can_auto_fix: !smb_signing_ok,
        fix_description: "Set RequireSecuritySignature = 1 under LanmanServer\\Parameters (requires Administrator)".into(),
    });

    // 6. Check Windows Firewall Active (Standard/Public Profile)
    let fw_ok = query_win_reg_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        "EnableFirewall",
    )
    .unwrap_or(1)
        == 1;

    findings.push(AuditFinding {
        id: "WIN_FIREWALL_ENABLED".into(),
        category: "Windows Network & AD".into(),
        title: "Windows Defender Firewall Active".into(),
        status: if fw_ok { "PASS".into() } else { "FAIL".into() },
        current_value: if fw_ok { "Enabled".into() } else { "Disabled!".into() },
        expected_value: "Enabled (1)".into(),
        severity: if fw_ok { "Low".into() } else { "Critical".into() },
        description: "Blocks unsolicited inbound connections to Windows Search, LDAP, SMB, and Xbox Live networking services.".into(),
        can_auto_fix: false,
        fix_description: "Re-enable Windows Defender Firewall in Windows Security settings.".into(),
    });

    // 7. Check Microsoft Defender Real-Time Protection
    let rtp_disabled = query_win_reg_dword(
        r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
        "DisableRealtimeMonitoring",
    ) == Some(1);

    findings.push(AuditFinding {
        id: "WIN_DEFENDER_RTP".into(),
        category: "Windows Host Policy".into(),
        title: "Microsoft Defender Real-Time Protection Active".into(),
        status: if !rtp_disabled { "PASS".into() } else { "WARN".into() },
        current_value: if !rtp_disabled { "Active".into() } else { "Disabled via Policy".into() },
        expected_value: "Active (DisableRealtimeMonitoring != 1)".into(),
        severity: if !rtp_disabled { "Low".into() } else { "Critical".into() },
        description: "Genesis Seek is a user-mode companion; keeping Microsoft Defender kernel ELAM protection active provides defense-in-depth.".into(),
        can_auto_fix: false,
        fix_description: "Re-enable Real-Time Protection in Windows Security.".into(),
    });

    // 8. Check Xbox Live Networking Service (CVE-2026-112967, CVSS 9.8 RCE)
    let xbox_start = query_win_reg_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\XboxNetApiSvc",
        "Start",
    );
    let xbox_disabled = xbox_start.map(|v| v == 4).unwrap_or(true);
    findings.push(AuditFinding {
        id: "WIN_XBOX_NET_SVC".into(),
        category: "Windows Network & AD".into(),
        title: "Xbox Live Networking Service Disabled (CVE-2026-112967)".into(),
        status: if xbox_disabled { "PASS".into() } else { "WARN".into() },
        current_value: match xbox_start {
            Some(4) => "Disabled (4)".into(),
            Some(v) => format!("Enabled / Manual (Start = {})", v),
            None => "Not Installed".into(),
        },
        expected_value: "Disabled (Start = 4) if unused".into(),
        severity: if xbox_disabled { "Low".into() } else { "High".into() },
        description: "CVE-2026-112967 (CVSS 9.8 RCE): Disabling XboxNetApiSvc when unused eliminates the Teredo/Xbox networking RCE attack surface.".into(),
        can_auto_fix: !xbox_disabled,
        fix_description: "Opt-in mitigation: disable XboxNetApiSvc (Start = 4, requires Administrator)".into(),
    });

    // 9. Check Windows Search Service (CVE-2026-116928, CVSS 9.8 RCE)
    let wsearch_start = query_win_reg_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\WSearch",
        "Start",
    );
    let wsearch_disabled = wsearch_start.map(|v| v == 4).unwrap_or(true);
    findings.push(AuditFinding {
        id: "WIN_WSEARCH_SERVICE".into(),
        category: "Windows Host Policy".into(),
        title: "Windows Search Service Exposure (CVE-2026-116928)".into(),
        status: if wsearch_disabled { "PASS".into() } else { "WARN".into() },
        current_value: match wsearch_start {
            Some(4) => "Disabled (4)".into(),
            Some(v) => format!("Enabled (Start = {})", v),
            None => "Not Installed".into(),
        },
        expected_value: "Patched Windows or Disabled on Servers (Start = 4)".into(),
        severity: if wsearch_disabled { "Low".into() } else { "Medium".into() },
        description: "CVE-2026-116928 (CVSS 9.8 RCE): Genesis Seek Process Monitor blocks SearchIndexer.exe/SearchProtocolHost.exe shell spawns; patch Windows or disable WSearch on servers.".into(),
        can_auto_fix: !wsearch_disabled,
        fix_description: "Opt-in mitigation: disable WSearch service (Start = 4, requires Administrator)".into(),
    });

    // 10. Check Windows\Temp and SoftwareDistribution for anomalous NTFS junctions/reparse points (CVE-2026-81963)
    let mut suspect_junctions = Vec::new();
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        for rel in ["Temp", r"SoftwareDistribution\Download"] {
            let dir = Path::new(&sys_root).join(rel);
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten().take(200) {
                    let p = entry.path();
                    if let Ok(meta) = fs::symlink_metadata(&p) {
                        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                            suspect_junctions.push(p.display().to_string());
                        }
                    }
                }
            }
        }
    }
    let junctions_clean = suspect_junctions.is_empty();
    findings.push(AuditFinding {
        id: "WIN_UPDATE_TEMP_JUNCTION".into(),
        category: "Windows Kernel Policy".into(),
        title: "Windows Update / Temp NTFS Junction Audit (CVE-2026-81963)".into(),
        status: if junctions_clean { "PASS".into() } else { "FAIL".into() },
        current_value: if junctions_clean {
            "0 Anomalous Reparse Points".into()
        } else {
            format!("{} Reparse Point(s) Flagged", suspect_junctions.len())
        },
        expected_value: "0 Reparse Points in Windows\\Temp & SoftwareDistribution".into(),
        severity: if junctions_clean { "Low".into() } else { "Critical".into() },
        description: if junctions_clean {
            "No anomalous NTFS junctions/symlinks found in Windows\\Temp or SoftwareDistribution\\Download.".into()
        } else {
            format!("CVE-2026-81963 (CISA KEV) LPE indicator — flagged junctions: {}", suspect_junctions.join(" | "))
        },
        can_auto_fix: false,
        fix_description: "Inspect and remove unauthorized NTFS junctions in Windows\\Temp and patch Windows Update Stack.".into(),
    });

    let total_checks = findings.len();
    let passed_checks = findings.iter().filter(|f| f.status == "PASS").count();
    let warnings_count = findings.iter().filter(|f| f.status == "WARN").count();
    let critical_count = findings
        .iter()
        .filter(|f| f.status != "PASS" && (f.severity == "Critical" || f.severity == "High"))
        .count();
    let hardening_score = if total_checks == 0 {
        100
    } else {
        ((passed_checks as f64 / total_checks as f64) * 100.0).round() as u32
    };

    SystemAuditReport {
        os_name,
        kernel_release,
        hardening_score,
        total_checks,
        passed_checks,
        warnings_count,
        critical_count,
        findings,
        suid_flagged: Vec::new(),
        last_audited: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    }
}

/// Apply 1-click hardening for selected findings (or all if "ALL" is passed)
pub fn apply_auto_hardening(fix_ids: Vec<String>) -> Result<SystemAuditReport, String> {
    let apply_all = fix_ids.is_empty() || fix_ids.iter().any(|id| id == "ALL");

    #[cfg(target_os = "linux")]
    {
        let mut sysctl_lines = Vec::new();
        let mut modprobe_lines = Vec::new();
        let mut shell_cmds = Vec::new();

        let wants = |id: &str| apply_all || fix_ids.iter().any(|x| x == id);
        let explicitly_wants = |id: &str| fix_ids.iter().any(|x| x == id);

        if wants("SYSCTL_ASLR") {
            sysctl_lines.push("kernel.randomize_va_space = 2");
        }
        if wants("SYSCTL_KPTR") {
            sysctl_lines.push("kernel.kptr_restrict = 2");
        }
        if wants("SYSCTL_DMESG") {
            sysctl_lines.push("kernel.dmesg_restrict = 1");
        }
        if wants("SYSCTL_BPF") {
            sysctl_lines.push("kernel.unprivileged_bpf_disabled = 1");
        }
        if wants("SYSCTL_PTRACE") {
            sysctl_lines.push("kernel.yama.ptrace_scope = 1");
        }
        if wants("SYSCTL_SUID_DUMP") {
            sysctl_lines.push("fs.suid_dumpable = 0");
        }
        if wants("SYSCTL_SYNCOOKIES") {
            sysctl_lines.push("net.ipv4.tcp_syncookies = 1");
        }
        if wants("SYSCTL_RP_FILTER") {
            sysctl_lines.push("net.ipv4.conf.all.rp_filter = 1");
            sysctl_lines.push("net.ipv4.conf.default.rp_filter = 1");
        }
        if wants("SYSCTL_ICMP_REDIRECT") {
            sysctl_lines.push("net.ipv4.conf.all.accept_redirects = 0");
            sysctl_lines.push("net.ipv4.conf.default.accept_redirects = 0");
        }
        if wants("SYSCTL_IPV6_ICMP_REDIRECT")
            && Path::new("/proc/sys/net/ipv6/conf/all/accept_redirects").exists()
        {
            sysctl_lines.push("net.ipv6.conf.all.accept_redirects = 0");
            sysctl_lines.push("net.ipv6.conf.default.accept_redirects = 0");
        }
        if wants("SYSCTL_SEND_REDIRECTS") {
            sysctl_lines.push("net.ipv4.conf.all.send_redirects = 0");
            sysctl_lines.push("net.ipv4.conf.default.send_redirects = 0");
        }
        if wants("SYSCTL_MPTCP") && Path::new("/proc/sys/net/mptcp/enabled").exists() {
            sysctl_lines.push("net.mptcp.enabled = 0");
        }
        // Only disable IPv6 when the user explicitly targets CVE_2026_139281_IPV6_NETFILTER
        // so "Harden All" never unexpectedly breaks IPv6-only networks.
        if explicitly_wants("CVE_2026_139281_IPV6_NETFILTER")
            && Path::new("/proc/sys/net/ipv6/conf/all/disable_ipv6").exists()
        {
            sysctl_lines.push("net.ipv6.conf.all.disable_ipv6 = 1");
            sysctl_lines.push("net.ipv6.conf.default.disable_ipv6 = 1");
        }

        // Explicit opt-in kernel module blacklisting (ebtables/ebt_snat, AF_ALG, kTLS)
        if explicitly_wants("CVE_2026_53266_EBTABLES_SNAT") {
            modprobe_lines.push("install ebt_snat /bin/true");
            modprobe_lines.push("install ebtables /bin/true");
        }
        if explicitly_wants("CVE_2026_31431_COPYFAIL_AF_ALG") {
            modprobe_lines.push("install algif_aead /bin/true");
            modprobe_lines.push("install algif_skcipher /bin/true");
            modprobe_lines.push("install algif_hash /bin/true");
            modprobe_lines.push("install af_alg /bin/true");
        }
        if explicitly_wants("CVE_2025_39682_KTLS") {
            modprobe_lines.push("install tls /bin/true");
        }

        if !sysctl_lines.is_empty() {
            // Write directly inside the privileged command via a quoted heredoc — avoids
            // predictable /tmp symlink/TOCTOU races (CWE-377).
            let conf_path = "/etc/sysctl.d/99-genesis-seek-hardening.conf";
            let content = format!(
                "# Genesis Seek 1-Click Lynis-Grade System Hardening\n{}",
                sysctl_lines.join("\n")
            );
            shell_cmds.push(format!(
                "cat <<'GENESIS_SYSCTL_EOF' > {conf}\n{body}\nGENESIS_SYSCTL_EOF\nchmod 644 {conf} && sysctl -p {conf}",
                conf = conf_path,
                body = content
            ));
        }

        if !modprobe_lines.is_empty() {
            let bl_path = "/etc/modprobe.d/99-genesis-seek-blacklist.conf";
            let content = format!(
                "# Genesis Seek Opt-In Kernel Module Hardening\n{}",
                modprobe_lines.join("\n")
            );
            shell_cmds.push(format!(
                "mkdir -p /etc/modprobe.d && cat <<'GENESIS_MODPROBE_EOF' >> {bl}\n{body}\nGENESIS_MODPROBE_EOF\nchmod 644 {bl}",
                bl = bl_path,
                body = content
            ));
        }

        if wants("MOUNT_DEV_SHM") {
            shell_cmds.push("mount -o remount,noexec,nosuid,nodev /dev/shm || true".to_string());
        }

        if wants("PERM_SHADOW") {
            shell_cmds.push("chmod 640 /etc/shadow || true".to_string());
        }

        if wants("FIREWALL_ACTIVE") {
            if Path::new("/usr/sbin/ufw").exists() || Path::new("/usr/bin/ufw").exists() {
                shell_cmds.push("ufw --force enable && ufw default deny incoming".to_string());
            }
        }

        if wants("SSH_ROOT_LOGIN") && Path::new("/etc/ssh/sshd_config").exists() {
            shell_cmds.push(
                "mkdir -p /etc/ssh/sshd_config.d && echo 'PermitRootLogin no' > /etc/ssh/sshd_config.d/99-genesis-seek.conf && (systemctl reload sshd || systemctl reload ssh || true)".to_string(),
            );
        }

        if !shell_cmds.is_empty() {
            let script = shell_cmds.join(" && ");
            let mut cmd = if Path::new("/usr/bin/pkexec").exists() {
                let mut c = std::process::Command::new("/usr/bin/pkexec");
                c.args(["sh", "-c", &script]);
                c
            } else {
                let mut c = std::process::Command::new("sudo");
                c.args(["sh", "-c", &script]);
                c
            };
            let output = cmd.output().map_err(|e| format!("Elevation failed: {}", e))?;
            if !output.status.success() {
                let err = String::from_utf8_lossy(&output.stderr);
                return Err(format!("Auto-hardening cancelled or failed: {}", err));
            }
        }

        let updated = run_system_audit();
        realtime_shield::log_security_event(
            "System Hardening",
            "Safe",
            &format!("1-Click System Hardening Applied (Score: {}/100)", updated.hardening_score),
            &format!("{}/{} checks passing", updated.passed_checks, updated.total_checks),
            "Hardened",
        );
        Ok(updated)
    }

    #[cfg(target_os = "windows")]
    {
        let wants = |id: &str| apply_all || fix_ids.iter().any(|x| x == id);
        let explicitly_wants = |id: &str| fix_ids.iter().any(|x| x == id);

        if wants("WIN_HIDE_FILE_EXT") {
            let _ = std::process::Command::new("reg")
                .args(["add", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "/v", "HideFileExt", "/t", "REG_DWORD", "/d", "0", "/f"])
                .output();
        }
        if wants("WIN_VULN_DRIVER_BLOCKLIST") {
            let _ = std::process::Command::new("reg")
                .args(["add", r"HKLM\SYSTEM\CurrentControlSet\Control\CI\Config", "/v", "VulnerableDriverBlocklistEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
                .output();
        }
        if wants("WIN_LDAP_SIGNING") {
            let _ = std::process::Command::new("reg")
                .args(["add", r"HKLM\SYSTEM\CurrentControlSet\Services\LDAP", "/v", "LDAPClientIntegrity", "/t", "REG_DWORD", "/d", "2", "/f"])
                .output();
        }
        if wants("WIN_SMB_SIGNING") {
            let _ = std::process::Command::new("reg")
                .args(["add", r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "/v", "RequireSecuritySignature", "/t", "REG_DWORD", "/d", "1", "/f"])
                .output();
        }
        if explicitly_wants("WIN_XBOX_NET_SVC") {
            let _ = std::process::Command::new("reg")
                .args(["add", r"HKLM\SYSTEM\CurrentControlSet\Services\XboxNetApiSvc", "/v", "Start", "/t", "REG_DWORD", "/d", "4", "/f"])
                .output();
        }
        if explicitly_wants("WIN_WSEARCH_SERVICE") {
            let _ = std::process::Command::new("reg")
                .args(["add", r"HKLM\SYSTEM\CurrentControlSet\Services\WSearch", "/v", "Start", "/t", "REG_DWORD", "/d", "4", "/f"])
                .output();
        }
        Ok(run_system_audit())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_report_returns_valid_score_and_findings() {
        let report = run_system_audit();
        assert!(report.total_checks > 0);
        assert!(report.hardening_score <= 100);
        assert_eq!(report.total_checks, report.findings.len());
    }

    #[test]
    fn kernel_version_parser_and_nfs2root_thresholds_work() {
        assert_eq!(parse_kernel_version("6.12.117-1-lts"), Some((6, 12, 117)));
        assert_eq!(parse_kernel_version("6.6.162+deb12-amd64"), Some((6, 6, 162)));
        assert_eq!(parse_kernel_version("6.19.0-rc1"), Some((6, 19, 0)));
        assert_eq!(parse_kernel_version("invalid"), None);

        assert!(!is_linux_kernel_patched_nfs2root((6, 12, 116)));
        assert!(is_linux_kernel_patched_nfs2root((6, 12, 117)));
        assert!(!is_linux_kernel_patched_nfs2root((6, 6, 162)));
        assert!(is_linux_kernel_patched_nfs2root((6, 6, 163)));
        assert!(!is_linux_kernel_patched_nfs2root((6, 18, 60)));
        assert!(is_linux_kernel_patched_nfs2root((6, 18, 61)));
        assert!(is_linux_kernel_patched_nfs2root((6, 19, 0)));
    }
}
