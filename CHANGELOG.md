# 🛡️ Genesis Seek Enterprise — Official Changelog & Release History

> **Backward-Compatibility & Stability Policy:**
> All `v0.3.x` → `v0.4.x` releases of **Genesis Seek Enterprise** are **100% backward-compatible drop-in upgrades**. Local SQLite threat databases (`threat_hashes.db`), ChaCha20-Poly1305 quarantine vaults (`.gvault` / `quarantine_index.json`), SHA-256 allowlists (`allowlist.json`), custom YARA rules (`rules/*.yar`), and the loopback Browser Guard bridge (`127.0.0.1:49152`) require **zero manual migration** when upgrading.

---

## [v0.4.6 Enterprise] — 2026-12-04
### Quarantine Key Persistence Fix, Browser Guard Self-Quarantine Prevention & Quarantine UI Polish

#### 🔐 Persistent Linux `.gvault` Key Storage (`src-tauri/src/quarantine.rs`)
- **Removed Ephemeral Linux `keyctl` (`@u`) Storage:** The Linux kernel user keyring (`@u`) is RAM-only and resets across sessions/reboots, which could cause `.gvault` quarantine items to fail decryption on Restore. Linux now uses persistent Freedesktop Secret Service (`secret-tool`) with a mandatory round-trip readback verification before retiring `vault.key`, falling back safely to owner-only `0600` `vault.key` on disk.

#### 🛡️ Browser Guard Self-Quarantine Loop Fix (`browser-extension/content_guard.js`, `src-tauri/src/scanner.rs`)
- **Removed Literal CVE Identifiers in `content_guard.js`:** Removed literal `CVE-2026-116928` / `CVE-2026-96951` strings from comments and warning category labels in both Firefox and Chromium extensions so YARA rule `Genesis_Windows_Search_And_Xbox_CVE_2026_116928_112967` never flags Genesis Seek's own extension files.
- **Explicit Scanner Self-Exclusion:** Excluded `Genesis-Seek-Browser-Guard` and `browser-guard@genesisseek.io.xpi` paths in `scanner::is_excluded_path`.

#### 🖥️ Quarantine UI Layout & Error Reporting (`ui/app.js`)
- Fixed `Original Path` column wrapping and shortened `Shred Forever` → `Shred` so both **Restore** and **Shred** buttons stay visible without horizontal clipping.
- Added explicit `try/catch` error alerts to `restoreQuarantine()` and `deleteQuarantine()` so backend errors are never silently swallowed.

#### 🐧 Live `genesis-seekd` `fanotify` Loop & CI Test Gate
- Wired the live Linux `fanotify` pre-exec event loop (`FAN_OPEN_EXEC_PERM | FAN_CLOSE_WRITE`) with fail-open handling in `genesis-seekd`, plus automatic daemon detection in the desktop UI.
- Added `.github/workflows/ci.yml` running `cargo test --bins` on every push/PR for Linux & Windows, and an optional Windows Authenticode signing hook in `build-windows.yml`.

---

## [v0.4.5 Enterprise] — 2026-12-04
### IPC Bearer Auth, OS Keyring Vault, Intermittent Ransomware Rollback, `genesis-seekd`, Cosign & AUR `PKGBUILD`

#### 🔐 Local IPC Authentication & OS-Bound Vault Keys
- **Per-Boot 256-Bit IPC Bearer Token (`src-tauri/src/realtime_shield.rs`)**:
  - Replaced static header authentication on `/gateway/scan-email`, `/gateway/scan-stream`, and `/audit` with a per-boot random 256-bit bearer token written `0600` to `/run/user/$UID/genesis-seek.token` (Linux) or `%LOCALAPPDATA%\genesis-seek\gateway.token` (Windows), checked in constant time.
  - Enforced mandatory loopback `Host:` header validation on all bridge requests to block DNS rebinding.
- **OS Keyring & DPAPI `.gvault` Key Protection (`src-tauri/src/quarantine.rs`)**:
  - Wraps the 256-bit ChaCha20-Poly1305 quarantine master key via **Windows DPAPI (`CryptProtectData`)** and **Linux Secret Service (`secret-tool`) / Kernel Keyring (`keyctl`)**, automatically migrating legacy plaintext `vault.key` files and reporting active backend status on `/status`.

#### 🛡️ Ransomware Shadow-Journal Evasion Hardening (`src-tauri/src/realtime_shield.rs`)
- **Magic-Byte Intermittent Encryption Rollback:** Detects corrupted format headers (`.pdf`, `.docx`/`.xlsx`/`.pptx`/`.odt`, `.sqlite`/`.db`, `.png`, `.jpg`, `.kdbx`, `.rtf`) to catch LockBit 3.0 / Akira partial encryption even when whole-file Shannon entropy remains below 7.20.
- **Partitioned 64 MB Ring Buffer:** Reserves 48 MB for protected user documents and caps volatile `Downloads`/`Temp` snapshots at 16 MB so dummy-file floods cannot evict real user documents.

#### 🐧 Privilege Separation, Supply-Chain Trust & YARA Transparency
- **Headless Linux `fanotify` Daemon (`genesis-seekd`):** Added `src-tauri/src/bin/genesis_seekd.rs` and `packaging/genesis-seekd.service` communicating over a root-owned Unix domain socket with `SO_PEERCRED` peer verification.
- **Sigstore Cosign & Arch/CachyOS AUR:** Added keyless Sigstore Cosign signing of `SHA256SUMS.txt` (`SHA256SUMS.txt.sig` + `.pem`) in GitHub Actions and shipped `packaging/aur/PKGBUILD` (`genesis-seek-bin`).
- **YARA Syntax Diagnostics (`src-tauri/src/scanner.rs`):** Emits explicit warnings when external community `.yar` files use unsupported constructs (`import "pe"`, `import "elf"`, `pe.imphash()`, `filesize`, `uint16()`/`uint32()`).

---

## [v0.4.4 Enterprise] — 2026-12-04
### Toggleable Ad & Tracker Blocker (Browser Guard) + Unified v0.4.4 Desktop & Extension Sync

#### 🚫 New Browser Guard Features (`browser-extension/` & `browser-extension-chromium/`)
- **Toggleable Ad & Tracker Blocker (Zero New Permissions):**
  - Added a dedicated Manifest V3 `DeclarativeNetRequest` ruleset (`adblock_rules.json` / `genesis_seek_adblock`) blocking 40 major ad networks, malvertising/popunder providers, and cross-site trackers natively in the browser network stack.
  - Added a **Master ON/OFF switch** and **Per-Site Pause / Resume** button directly in `popup.html` / `popup.js`, backed by dynamic `allowAllRequests` DNR rules and instant live messaging to open tabs.
  - Added toggleable **Cosmetic Ad Element Hiding** in `content_guard.js` to collapse empty ad banners and sponsored widgets without page reloads.
- **Browser-Side Protocol Handler Shield (`content_guard.js`):**
  - Blocks dangerous `search-ms:` and remote `file://\\` UNC links on webpages (`CVE-2026-116928` / `CVE-2026-96951` defense-in-depth).
- **Unified `v0.4.4` Sync:**
  - Synced Desktop App (Windows & Linux), Firefox Browser Guard (`.xpi`), Chromium/Edge Browser Guard (`.zip`), and embedded `extension_installer.rs` manifests to **`v0.4.4`**.

---

## [v0.4.3 Enterprise] — 2026-12-04
### Full 2026 CISA KEV Coverage: Windows Search/Xbox/Shell/Update/ALPC/SharePoint/Browser ASR & Linux OpenSSH/IPsec/ebtables/AF_ALG/kTLS/btest Hardening

#### 🛡️ Windows & Microsoft Ecosystem Hardening (9 Gaps Closed)
- **Process Monitor Behavioral ASR (`src-tauri/src/process_guard.rs`)**:
  - **`CVE-2026-116928` (Windows Search RCE):** Blocks `SearchIndexer.exe`, `SearchProtocolHost.exe`, and `SearchFilterHost.exe` spawning shells/LOLBins, plus malicious `search-ms:` remote UNC queries.
  - **`CVE-2026-65660` (Microsoft SharePoint RCE):** Blocks `w3wp.exe` spawning PowerShell/cmd/LOLBin payloads.
  - **`CVE-2026-125350` & `CVE-2026-87491` (Chromium / Edge XML UAF & V8 OOB):** Blocks browser processes (`chrome.exe`, `msedge.exe`, `brave.exe`, Linux Chromium/Edge) spawning shells/LOLBins.
  - **`CVE-2026-96951` (Windows Shell Command Injection):** Detects chained LOLBin/shell command-injection arguments in `explorer.exe`/`cmd.exe`/`rundll32.exe`/`powershell.exe`.
  - **`CVE-2026-81963` (Windows Update Stack Junction LPE):** Blocks `mklink /J` / `New-Item -ItemType Junction|SymbolicLink` targeting `Windows\Temp` or `SoftwareDistribution`, and audits both directories for anomalous NTFS reparse points in System Audit.
- **Windows Service & Posture Audits (`src-tauri/src/system_audit.rs`, `src-tauri/src/threat_intel_and_net.rs`)**:
  - **`CVE-2026-112967` (Xbox Live Networking Service RCE):** Audits `XboxNetApiSvc` status with opt-in 1-click disable (`Start = 4`) and flags WAN Teredo (`:3544`) sockets.
  - **`CVE-2026-134624` & `CVE-2026-19490` (MailAssure LDAP SSRF & NetScaler Auth Bypass):** Flags WAN LDAP/LDAPS (`:389`/`:636`) connections and adds YARA/profile coverage alongside `CVE-2026-85880` (ALPC).

#### 🐧 Linux Kernel & Network Services Hardening (6 Gaps Closed)
- **System Posture Audit & Opt-In Module Blacklisting (`src-tauri/src/system_audit.rs`)**:
  - **`CVE-2026-123158` (OpenSSH Auth Bypass):** Audits TCP port `22` (`sshd`) exposure and flags unhardened hosts to upgrade `openssh-server`.
  - **`CVE-2026-46300` (Linux IPsec / ESP Page-Cache Corruption):** Audits loaded `esp4`/`esp6`/`xfrm_user` kernel modules.
  - **`CVE-2026-53266` (Linux ebtables SNAT OOB Write):** Audits `ebt_snat`/`ebtables` modules, blocks `unshare` + `ebtables` exploit invocations in Process Monitor, and offers opt-in `/etc/modprobe.d/99-genesis-seek-blacklist.conf` blacklisting.
  - **`CVE-2025-39964` (AF_ALG Crypto Socket Race) & `CVE-2025-39682` (kTLS Receive Path):** Audits `af_alg`/`algif_*` and `tls` (kTLS) kernel modules with opt-in modprobe blacklisting.
  - **`CVE-2026-67277` (MikroTik RouterOS `btest`):** Flags exposed/WAN TCP port `2000` (`btest`) in Socket Inspector.

---

## [v0.4.2 Enterprise] — 2026-12-04
### Linux IPv6 Netfilter / NFS2ROOT / CopyFail Posture, Windows AD/LDAP Hardening & Self-Hardening Fixes

#### 🛡️ Security & Hardening Improvements
- **Linux Kernel CVE Exposure & IPv6 Posture (`src-tauri/src/system_audit.rs`, `src-tauri/src/kernel_defense.rs`)**:
  - Added posture checks for **`CVE-2026-139281`** (Linux Netfilter `nf_conntrack` IPv6 stateful firewall bypass via crafted extension headers) with explicit opt-in `sysctl` IPv6 mitigation (`net.ipv6.conf.all.disable_ipv6 = 1`), **`CVE-2026-99362`** ("NFS2ROOT" `nfsd` heap buffer overflow / TCP `:2049` exposure with upstream LTS patch threshold verification), **`CVE-2026-31431`** ("CopyFail" `algif_aead` LPE surface), and IPv6 ICMP redirect blocking (`net.ipv6.conf.all.accept_redirects = 0`).
  - Fixed `kernel_defense.rs` skipping `kptr_restrict` and `unprivileged_bpf_disabled` checks when MPTCP is not compiled into the host kernel.
- **Self-Hardening Security Fixes (`src-tauri/src/system_audit.rs`)**:
  - Eliminated predictable `/tmp/genesis-seek-hardening.conf` staging file (CWE-377 symlink/TOCTOU race) during privileged `pkexec` sysctl writes by writing directly via a single-quoted heredoc.
  - Fixed operator precedence bug in `FIREWALL_ACTIVE` auto-fix detection (`can_fix_fw`).
- **IPv6 Socket Inspector & Exposed Service Detection (`src-tauri/src/threat_intel_and_net.rs`)**:
  - Added Linux `/proc/net/tcp6` IPv6 socket inspection alongside `/proc/net/tcp` and upgraded `is_private_or_loopback_ip` to full `IpAddr` IPv4/IPv6 + IPv4-mapped IPv6 parsing.
  - Flags exposed NFS listeners (`:2049`, `CVE-2026-99362`) and unencrypted WAN/exposed LDAP sockets (`:389`, `CVE-2026-119958` / `CVE-2026-70229`).
- **Expanded Windows Host & AD Posture (`src-tauri/src/system_audit.rs`, `src-tauri/src/kernel_defense.rs`)**:
  - Added Windows registry audits and 1-click hardening for **LDAP Client Signing** (`CVE-2026-70229` / `CVE-2026-119958`), **SMB Server Signing**, **Vulnerable Driver Blocklist** (`CVE-2024-21338`), **Windows Defender Firewall**, and **Defender Real-Time Protection**.
- **2026 CVE YARA Heuristics (`rules/cve_sentinel_heuristics.yar`, `sentinel_profile.json`)**:
  - Added detection rules for `CVE-2026-139281`, `CVE-2026-99362`, `CVE-2026-31431`, `CVE-2026-119958` / `CVE-2026-70229`, and `CVE-2026-61500` (Rejetto HFS CISA KEV).

---

## [v0.4.1 Enterprise] — 2026-11-16
### Lynis-Grade System Posture Audit, SUID Rootkit Scanner & 1-Click Auto-Hardening

#### 🚀 New Features
- **Host Security Posture Audit Engine (`src-tauri/src/system_audit.rs`)**:
  - Audits 18+ critical OS configuration controls and computes a real-time **Hardening Index (0–100)**.
  - **Kernel & Memory Hardening:** Inspects ASLR (`kernel.randomize_va_space`), `kptr_restrict`, `dmesg_restrict`, `unprivileged_bpf_disabled`, Yama `ptrace_scope`, and `suid_dumpable`.
  - **Network Stack Protection:** Checks TCP SYN flood cookies (`tcp_syncookies`), reverse-path filtering (`rp_filter`), ICMP redirect blocking, and MPTCP stack state.
  - **SUID Privilege Escalation Scanner:** Scans `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, and `/usr/local/sbin` against a curated Linux baseline and flags high-risk GTFOBins SUID vectors.
  - **Filesystem, Mounts, MAC & SSH:** Audits `/dev/shm` (`noexec,nosuid,nodev`), `/etc/shadow` permissions, AppArmor/SELinux enforcement, Firewall status (`ufw`/`firewalld`/`nftables`), SSH `PermitRootLogin`, and password hashing algorithms.
- **1-Click Auto-Harden Engine**:
  - Safely persists hardened sysctl configurations to `/etc/sysctl.d/99-genesis-seek-hardening.conf`, secures `/dev/shm` and `/etc/shadow`, configures UFW/SSH protections, and reloads live policies via `pkexec` in one click.
- **New UI Dashboard Tab & Bridge Endpoint**:
  - Added **System Audit & Hardening** tab in `ui/index.html` & `ui/app.js` with live percentage badge, individual Auto-Fix buttons, and 1-click full hardening.
  - Added `GET /audit` endpoint on the local loopback bridge (`127.0.0.1:49152/audit`).

---

## [v0.4.0 Enterprise] — 2026-11-14
### Mail Gateway, Stream Gateway, DNS Sinkhole & Zero-FP Installer Guard

#### 🚀 New Features
- **RFC 5322 Mail Gateway & Multi-Part MIME Unpacker (`src-tauri/src/scanner.rs`, `src-tauri/src/realtime_shield.rs`)**:
  - Inspects `.eml`, `.msg`, `.oft`, and `.mbox` mail spools on disk and via a live HTTP Mail Gateway endpoint (`POST http://127.0.0.1:49152/gateway/scan-email`).
  - Parses email headers (`From`, `Reply-To`, `Return-Path`, `Authentication-Results`, `Received-SPF`) to detect display-name brand spoofing, cross-domain `Reply-To` phishing lures, and `spf=fail` / `dkim=fail` / `dmarc=fail` authentication anomalies.
  - Recursively unpacks nested `multipart/*` MIME boundaries (`base64` and `quoted-printable`), inspects HTML body URLs (`http://`, `https://`, `file://`, UNC `\\server\share` NTLM traps), and scans every decoded attachment through the full 5-layer engine (YARA, SHA-256 SQLite DB, recursive `.zip`/`.tar.gz`, Office macros, PDF `FlateDecode` streams, `.lnk`, and ClamAV `clamd`).
- **ICAP-Style Local Stream & Proxy Gateway (`POST /gateway/scan-stream`)**:
  - Scans raw byte streams in-memory (`http://127.0.0.1:49152/gateway/scan-stream`) for browser downloads, local proxies, and mail relays before payloads touch user folders.
- **OS Network & DNS Sinkhole Gateway + Outbound WAN SMB Port 445 Relay Guard (`src-tauri/src/threat_intel_and_net.rs`)**:
  - Optional OS-level DNS Sinkhole Gateway (`0.0.0.0` blocklist in `C:\Windows\System32\drivers\etc\hosts` and `/etc/hosts` bounded by `# >>> GENESIS SEEK GATEWAY SINKHOLE START/END <<<`) protecting non-browser apps, mail clients, and CLI tools, with 1-click clean rollback.
  - Detects outbound TCP port `445` (`SMB`) connections to public WAN IPv4/IPv6 addresses (`Exploit.Net.OutboundWanSmbRelay_CVE_2023_23397`) while allowing RFC 1918 private LAN shares.
- **Interactive Mail & Network Gateway Dashboard (`ui/index.html`, `ui/app.js`)**:
  - Added 1-click OS DNS Sinkhole toggle and an interactive `.eml` / MIME Phishing & Attachment Spoof Tester in the **Network & Threat Feeds** tab.

#### 🛠️ Fixes & Zero False-Positive Hardening
- **Windows `.msi` & Official Installer Allowlisting (`src-tauri/src/scanner.rs`, `src-tauri/src/process_guard.rs`)**:
  - Excluded `.msi` / `.msp` / `.mst` OLE2 Windows Installer packages from `Heur.Entropy.EncryptedContainer` and `Heur.Archive.Ole2EmbeddedExecutable`.
  - Recognized trusted installer filenames (`Firefox Installer.exe`, `*setup*.exe`, `*install*.exe`, `vc_redist*.exe`, `EdgeUpdate*.exe`) and 7-Zip SFX temporary extraction folders (`AppData\Local\Temp\7z...\setup-stub.exe`) to prevent false-positive quarantines during legitimate software installations.
  - Ignored in-progress browser partial downloads (`.crdownload`, `.part`, `.opdownload`, `.partial`, `.tmp`) in the real-time watcher until the browser finishes writing and renaming the file.

---

## [v0.3.8 Enterprise] — 2026-11-14
### System Watcher Ransomware Rollback, Live Memory Hollowing Guard, Deep Unpacking & XPI Builder

- **System Watcher Pre-Encryption Shadow Journal & Auto-Rollback (`src-tauri/src/realtime_shield.rs`)**:
  - Maintains bounded in-memory pre-encryption snapshots of user documents and automatically restores clean files if overwritten with high-entropy ransomware ciphertext ($H \ge 7.20$) or renamed to ransomware extensions (`.locked`, `.lockbit`, `.encrypted`, `.ryuk`, `.akira`, `.blackcat`) while terminating volatile-path offending processes.
- **Live Process Memory Hollowing & Reflective DLL Scanner (`src-tauri/src/process_guard.rs`)**:
  - Walks private/anonymous executable virtual memory (`VirtualQueryEx` + `ReadProcessMemory` on Windows; `/proc/<pid>/maps` + `/proc/<pid>/mem` + `memfd:` on Linux) to detect unbacked PE/ELF headers, MZ-stomped Cobalt Strike beacons, `ReflectiveLoader` exports, and Stephen Fewer x64 PEB-walk shellcode stubs.
- **Recursive Multi-Layer Unpacker & Optional ClamAV `clamd` Bridge (`src-tauri/src/scanner.rs`)**:
  - Recursive `.zip`/OpenXML (`ZipSlip` & `ZipBomb` guards, Office `vbaProject.bin`/OLE2 macro scanning), `.tar.gz`/GZIP, PDF `FlateDecode` stream decompression (`/OpenAction`/`/JS`/`/Launch`), Base64/UTF-16LE stagers, MS-SHLLINK `.lnk` binary parser, NTFS `:Zone.Identifier` MotW inspection, and automatic local `clamd` (`zINSTREAM\0`) socket integration.
- **Multi-Ancestor ASR & Root-Anchored Quarantine Guard (`src-tauri/src/process_guard.rs`, `src-tauri/src/quarantine.rs`)**:
  - 4-hop parent/ancestor Office & PDF reader shell blocking, LSASS `MiniDump`/`SAM` protection, recursive Windows Scheduled Task XML auditing, Linux `fanotify` fail-open watchdog, and strict OS binary & symlink quarantine protection.
- **Pure-Rust POSIX PKZIP Firefox `.xpi` Builder (`src-tauri/src/extension_installer.rs`)**:
  - Generates standard PKZIP `.xpi` archives with POSIX `/` entry names and BOM-free UTF-8 `manifest.json`, served directly at `http://127.0.0.1:49152/genesis-seek-browser-guard.xpi`.

---

## [v0.3.7 Enterprise] — 2026-11-12
### Browser Guard Security Hardening, Update Notifier & Outlook CVE Defense

- **DOM XSS Elimination (`browser-extension/content_guard.js`)**: Replaced `innerHTML` block banners with safe DOM nodes and strict text content.
- **Bridge CORS & Endpoint Protection (`src-tauri/src/realtime_shield.rs`)**: Hardened `/sentinel-profile` and loopback origin validation.
- **Tab Memory Leak Fix & Offline Heuristic Fallback (`browser-extension/background.js`)**: Added `chrome.tabs.onRemoved` storage cleanup and offline block warning banners.
- **Update Notifier & Transparent Icons**: Added live extension update badge (`NEW`), popup notification banner, and true-alpha PNG icons (`16x16` to `128x128`).
- **Outlook Unsafe Action & NTLM Leak Detection (`CVE-2023-23397` / `CVE-2024-21413`)**: Added YARA and scanner heuristics for `.msg`, `.eml`, `.oft`, and `.rtf` credential-leak exploits.

---

## [v0.3.5 Enterprise] — 2026-10-28
- **Cross-OS Kernel & Host Hardening (`src-tauri/src/kernel_defense.rs`)**: Linux KSPP sysctl hardening (`net.mptcp.enabled=0`, `kernel.unprivileged_bpf_disabled=1`, `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.yama.ptrace_scope=1`) and Windows `HideFileExt=0` + Vulnerable Driver Blocklist enforcement (`CVE-2024-21338`).
- **Live Sentinel Bridge (`/sentinel-profile`)**: Published `sentinel_profile.json` via `127.0.0.1:49152/sentinel-profile`.

---

## [v0.3.0 – v0.3.4 Enterprise] — 2026-10-16
- Initial Enterprise architecture: Pure-Rust YARA engine, SQLite $O(1)$ hash database, Windows `NtSuspendProcess` & Linux `fanotify` pre-execution shield, ChaCha20-Poly1305 `.gvault` encrypted quarantine, Abuse.ch MalwareBazaar/URLhaus/PhishStats threat feeds, native Windows system tray persistence, and Dual Theme UI (Obsidian Night & Warm Cream Light).
