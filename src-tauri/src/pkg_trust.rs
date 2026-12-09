//! Verified OS package-manager & system-binary allowlisting.
//!
//! Cuts false positives and eliminates unnecessary Team Cymru MHR DNS queries
//! for binaries owned by verified Linux package databases (pacman / dpkg)
//! or trusted Windows OS directories.

#[cfg(target_os = "linux")]
use once_cell::sync::Lazy;
#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::path::Path;

#[cfg(target_os = "linux")]
static OS_PACKAGE_PATHS: Lazy<HashSet<String>> = Lazy::new(|| {
    let mut set = HashSet::new();

    // 1. Arch / CachyOS / Manjaro: /var/lib/pacman/local/*/files
    if let Ok(entries) = std::fs::read_dir("/var/lib/pacman/local") {
        for entry in entries.flatten() {
            let files_path = entry.path().join("files");
            if let Ok(text) = std::fs::read_to_string(&files_path) {
                for line in text.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('%') || trimmed.ends_with('/') {
                        continue;
                    }
                    if trimmed.starts_with("usr/bin/")
                        || trimmed.starts_with("usr/lib/")
                        || trimmed.starts_with("usr/sbin/")
                    {
                        set.insert(format!("/{}", trimmed));
                    }
                }
            }
        }
    }

    // 2. Debian / Ubuntu: /var/lib/dpkg/info/*.list
    if let Ok(entries) = std::fs::read_dir("/var/lib/dpkg/info") {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("list") {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    for line in text.lines() {
                        let trimmed = line.trim();
                        if trimmed.starts_with("/usr/bin/")
                            || trimmed.starts_with("/usr/lib/")
                            || trimmed.starts_with("/bin/")
                            || trimmed.starts_with("/sbin/")
                        {
                            set.insert(trimmed.to_string());
                        }
                    }
                }
            }
        }
    }

    set
});

/// Returns true if `path` is a root-owned, non-world-writable binary tracked by
/// the host OS package manager (Linux) or inside protected Windows system dirs.
pub fn is_verified_os_package_binary(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(canon) = std::fs::canonicalize(path) else {
            return false;
        };
        let Ok(meta) = std::fs::metadata(&canon) else {
            return false;
        };
        // Must be owned by root (uid 0) and not group/world-writable
        if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
            return false;
        }
        let s = canon.to_string_lossy();
        OS_PACKAGE_PATHS.contains(s.as_ref())
    }

    #[cfg(target_os = "windows")]
    {
        let lower = path.to_string_lossy().to_ascii_lowercase();
        lower.starts_with(r"c:\windows\system32\")
            || lower.starts_with(r"c:\windows\syswow64\")
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = path;
        false
    }
}

/// Number of system binary paths indexed from the OS package database (for telemetry).
pub fn indexed_os_package_path_count() -> usize {
    #[cfg(target_os = "linux")]
    {
        OS_PACKAGE_PATHS.len()
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_temp_paths_are_never_marked_verified_os_packages() {
        let tmp = std::env::temp_dir().join("genesis_seek_untrusted_bin.exe");
        assert!(!is_verified_os_package_binary(&tmp));
    }
}
