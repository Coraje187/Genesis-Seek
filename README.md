# 🛡️ Genesis Seek — Cross-Platform Endpoint Scanner, Real-Time Guard & Browser Extension

<p align="center">
  <img src="ui/assets/logo-emblem-night.jpg" alt="Genesis Seek Obsidian Night Emblem" width="200" />
  <img src="ui/assets/logo-emblem-cream.jpg" alt="Genesis Seek Warm Cream Emblem" width="200" />
</p>

**Genesis Seek (`v0.4.5`)** is a lightweight (~14–34 MB RAM), open-source endpoint and browser security companion built in **Rust + Tauri v2** for **Windows and Linux**, paired with a **Manifest V3 Browser Guard Extension**.

It is designed for users and developers who want transparent, local-first file & archive inspection, YARA rule matching, MalwareBazaar/URLhaus/PhishStats threat feed syncing, pre-encryption file shadow journaling, and browser phishing/homograph filtering without cloud telemetry.

📄 [**Full Changelog (`CHANGELOG.md`)**](CHANGELOG.md) • 🧪 [**Reproducible Test Results (`TEST_RESULTS.md`)**](TEST_RESULTS.md) • 🔒 [**Security Policy (`SECURITY.md`)**](SECURITY.md) • ⚖️ [**MIT License (`LICENSE`)**](LICENSE)

---

## 📥 Downloads & Installation (`v0.4.5`)

### 🪟 Windows (10 / 11 x64)
* **NSIS Setup Installer**: [**`Genesis.Seek_0.4.5_x64-setup.exe`**](https://github.com/Coraje187/Genesis-Seek/releases/download/v0.4.5/Genesis.Seek_0.4.5_x64-setup.exe)
* **MSI Package**: [**`Genesis.Seek_0.4.5_x64_en-US.msi`**](https://github.com/Coraje187/Genesis-Seek/releases/download/v0.4.5/Genesis.Seek_0.4.5_x64_en-US.msi)
* **Standalone Binary**: [**`genesis-seek.exe`**](https://github.com/Coraje187/Genesis-Seek/releases/download/v0.4.5/genesis-seek.exe)
* **Portable Archive**: [**`genesis-seek-v0.4.5-windows-x86_64.zip`**](https://github.com/Coraje187/Genesis-Seek/releases/download/v0.4.5/genesis-seek-v0.4.5-windows-x86_64.zip)

### 🐧 Linux (Ubuntu, Debian, Arch / CachyOS, Fedora x86_64)
* **Standalone AppImage**: [**`Genesis-Seek-0.4.5-x86_64.AppImage`**](https://github.com/Coraje187/Genesis-Seek/releases/download/v0.4.5/Genesis-Seek-0.4.5-x86_64.AppImage)
* **Debian / Ubuntu Package**: [**`Genesis.Seek_0.4.5_amd64.deb`**](https://github.com/Coraje187/Genesis-Seek/releases/download/v0.4.5/Genesis.Seek_0.4.5_amd64.deb)
* **Portable Tarball**: [**`genesis-seek-v0.4.5-linux-x86_64.tar.gz`**](https://github.com/Coraje187/Genesis-Seek/releases/download/v0.4.5/genesis-seek-v0.4.5-linux-x86_64.tar.gz)
* **Installer Script (Inspect First, Then Run)**:
  ```bash
  curl -sSLO https://raw.githubusercontent.com/Coraje187/Genesis-Seek/main/install.sh
  less install.sh   # Review the script before executing
  bash install.sh
  ```

### 🔐 Verifying Release Checksums (`SHA256SUMS.txt` + Sigstore Cosign)
Every GitHub Release publishes [`SHA256SUMS.txt`](https://github.com/Coraje187/Genesis-Seek/releases/download/v0.4.5/SHA256SUMS.txt) signed keyless with **Sigstore Cosign** (`SHA256SUMS.txt.sig` + `SHA256SUMS.txt.pem`). Verify before running:
```bash
# Verify cryptographic signature with Sigstore Cosign
cosign verify-blob \
  --certificate SHA256SUMS.txt.pem \
  --signature SHA256SUMS.txt.sig \
  --certificate-identity-regexp "^https://github.com/Coraje187/Genesis-Seek/" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS.txt

# Linux checksum verification
sha256sum -c SHA256SUMS.txt --ignore-missing

# Windows PowerShell
Get-FileHash .\genesis-seek.exe -Algorithm SHA256
```

* **Arch / CachyOS AUR (`PKGBUILD`)**: See [`packaging/aur/PKGBUILD`](packaging/aur/PKGBUILD) (`genesis-seek-bin`).
* **Headless Linux `fanotify` Daemon (`genesis-seekd`)**: See [`packaging/genesis-seekd.service`](packaging/genesis-seekd.service) for privilege-separated operation over `/run/genesis-seek/fanotify.sock` with `SO_PEERCRED`.

### 🌐 Browser Guard Extensions (Manifest V3)

| Browser | Package / Link | Installation |
| :--- | :--- | :--- |
| **Mozilla Firefox (Official Store)** | [**Mozilla Add-ons (AMO)**](https://addons.mozilla.org/en-US/firefox/addon/genesis-seek-browser-guard/) | 1-Click signed installation and automatic updates. |
| **Mozilla Firefox (`.xpi` / Source)** | [**`Genesis-Seek-Browser-Guard-for-Firefox-v0.4.5.xpi`**](https://github.com/Coraje187/Genesis-Seek/releases/download/v0.4.5/Genesis-Seek-Browser-Guard-for-Firefox-v0.4.5.xpi) | Load via `about:debugging#/runtime/this-firefox` (or direct `.xpi` install on Firefox Developer/Nightly/ESR). |
| **Chrome, Edge & Brave** | [**`Genesis-Seek-Browser-Guard-for-Chrome-and-Edge-v0.4.5.zip`**](https://github.com/Coraje187/Genesis-Seek/releases/download/v0.4.5/Genesis-Seek-Browser-Guard-for-Chrome-and-Edge-v0.4.5.zip) | Extract zip, open `chrome://extensions` or `edge://extensions`, enable **Developer mode**, and click **"Load unpacked"**. |

---

## ✨ What Genesis Seek Covers

1. **Multi-Layer File, Archive & Container Scanner ([`src-tauri/src/scanner.rs`](src-tauri/src/scanner.rs))**
   - **Signature & Feed Matching**: Local indexed SQLite database (`threat_hashes.db`) synced with **Abuse.ch MalwareBazaar** SHA-256 hashes, **Abuse.ch URLhaus**, and **PhishStats**, plus optional zero-upload **VirusTotal v3** hash lookups and optional local **ClamAV `clamd`** (`zINSTREAM\0`) socket integration.
   - **Pure-Rust YARA Engine**: Evaluates custom `.yar` rules from [`rules/`](rules/default_enterprise.yar) with support for string literals, regex patterns (`/pattern/i`), raw hex byte patterns (`{ 18 a0 22 00 }`), and `any of them` / `all of them` / `N of them` threshold conditions. External community rules using unsupported constructs (`import "pe"`, `import "elf"`, `pe.imphash()`, `filesize`, `uint16()`/`uint32()`) emit an explicit diagnostic warning rather than silently skipping.
   - **Bounded Container Unpacking**: Recursively inspects nested `.zip`/OOXML archives (`ZipSlip` traversal & `ZipBomb` ratio caps, Office `vbaProject.bin`/OLE2 macro streams), `.tar.gz`/GZIP archives, PDF `FlateDecode` streams (`/OpenAction`/`/JS`/`/Launch`), Base64/UTF-16LE stagers, MS-SHLLINK `.lnk` shortcuts, and NTFS `:Zone.Identifier` (`ZoneId=3/4`) script droppers.
   - **Installer & MSI Allowlisting**: Recognizes OLE2 Windows Installer `.msi`/`.msp` packages, 7-Zip SFX installer stubs (`Temp\7z...\setup-stub.exe`), and partial browser downloads (`.crdownload`, `.part`) to avoid false-positive interruptions during software setup.

2. **Real-Time Watcher, Pre-Execution Guard & Ransomware Rollback ([`src-tauri/src/realtime_shield.rs`](src-tauri/src/realtime_shield.rs) & [`src-tauri/src/process_guard.rs`](src-tauri/src/process_guard.rs))**
   - **Volatile Path Monitoring**: Watches `Downloads`, `Desktop`, and `Temp` (`/tmp`, `/dev/shm`) for newly dropped executables and scripts.
   - **Process & Memory Inspection**: Suspends suspicious volatile-path processes on Windows (`NtSuspendProcess`), supports opt-in Linux `fanotify` pre-exec interception (including privilege-separated `genesis-seekd`), checks 4-hop Office/PDF/Search/SharePoint/Browser → shell parent chains, and scans private/anonymous executable memory for unbacked PE/ELF headers.
   - **Pre-Encryption Shadow Journal & Intermittent-Encryption Rollback**: Keeps partitioned in-memory snapshots (48 MB reserved for protected user documents; 16 MB capped for volatile `Downloads`/`Temp` files to defeat ring-buffer flush attacks) and restores clean bytes on **magic-byte header corruption** (`.pdf`, `.docx`, `.xlsx`, `.sqlite`, `.png`, `.jpg`, `.kdbx` — catching LockBit 3.0 / Akira partial encryption), high-entropy overwrites ($H \ge 7.20$), or ransomware extension renames.

3. **Opt-In Mail, Stream & OS DNS Sinkhole Gateways ([`src-tauri/src/threat_intel_and_net.rs`](src-tauri/src/threat_intel_and_net.rs))**
   - **RFC 5322 Mail Inspector**: Scans `.eml`, `.msg`, `.oft`, and `.mbox` files for `SPF`/`DKIM`/`DMARC` failures, display-name spoofing, Quoted-Printable HTML smuggling, and malicious MIME attachments.
   - **Opt-In Local HTTP Gateway (`127.0.0.1:49152/gateway/*`)**: Disabled by default; enforces mandatory loopback `Host:` DNS-rebinding validation and a **per-boot 256-bit random Bearer token** written `0600` to `/run/user/$UID/genesis-seek.token` (Linux) or `%LOCALAPPDATA%\genesis-seek\gateway.token` (Windows).
   - **Opt-In OS DNS Sinkhole & Socket Inspector**: Optional block-scoped `0.0.0.0` hosts sinkhole and live IPv4/IPv6 TCP socket monitoring.

4. **OS-Bound ChaCha20-Poly1305 Quarantine Vault ([`src-tauri/src/quarantine.rs`](src-tauri/src/quarantine.rs))**
   - Encrypts isolated files into `.gvault` containers using a 256-bit ChaCha20-Poly1305 master key protected by **Windows DPAPI (`CryptProtectData`)** or **Linux Secret Service / Kernel Keyring (`keyctl`)** (with `0600` disk fallback reporting), strips execution permissions, blocks quarantining root-anchored OS binaries (`C:\Windows\System32`, `/usr/bin`), and supports 1-click **Restore + Allowlist**.

---

## ⚠️ Scope, Architecture & Known Limitations

Genesis Seek is built as a **transparent, defense-in-depth companion**—not a replacement for your operating system's kernel security stack:

1. **User-Mode Architecture on Windows**: On Windows, Genesis Seek operates in user mode using filesystem notifications (`ReadDirectoryChangesW`), process snapshots, and `NtSuspendProcess`. Unlike Microsoft Defender or commercial EDRs with Microsoft-signed Early Launch Anti-Malware (**ELAM**) kernel drivers (`PsSetCreateProcessNotifyRoutineEx` / `ObRegisterCallbacks`), a user-mode process cannot intercept kernel-level rootkits or guaranteed pre-instruction execution of every thread before the OS scheduler runs. **We recommend keeping Microsoft Defender (Windows) or AppArmor/SELinux (Linux) enabled alongside Genesis Seek.**
2. **Signature Corpus Scope**: Out of the box, Genesis Seek syncs recent active malware hashes and phishing URLs from Abuse.ch MalwareBazaar, URLhaus, and PhishStats (~200k+ indicators) plus bundled YARA rules. For multi-million legacy signature coverage, install **ClamAV (`clamd`)** locally—Genesis Seek will automatically query `clamd` (`127.0.0.1:3310` or `/run/clamav/clamd.ctl`) alongside its own engines.
3. **Privileged Features Are Opt-In**: Modifying the OS `hosts` file (DNS Sinkhole), applying sysctl/registry kernel hardening, and exposing the local `POST /gateway/*` HTTP endpoints are **disabled by default** and only run when explicitly toggled by the user.
4. **Consumer Firefox Extension Signing**: Standard consumer Firefox Release requires add-ons to be cryptographically signed by Mozilla AMO ([available here](https://addons.mozilla.org/en-US/firefox/addon/genesis-seek-browser-guard/)) or loaded via `about:debugging`. Local unsigned `.xpi` auto-provisioning works natively on Firefox Developer Edition, Nightly, ESR, and Linux distributions that allow unsigned profile extensions.

---

## 🧪 Building & Running Automated Tests

All 24 unit and integration test suites (covering EICAR, nested `.zip`/`.tar.gz`, Office macros, PDF `FlateDecode`, MS-SHLLINK `.lnk`, RFC 5322 `.eml` MIME unpacking, ransomware shadow-journal rollback, unbacked PE/ELF memory detection, `.msi`/installer false-positive checks, and malformed-input parser fuzzing) run offline in `< 2 seconds`:

```bash
cd src-tauri
cargo test
```

See [**`TEST_RESULTS.md`**](TEST_RESULTS.md) for the complete test matrix and methodology.

### Build Optimized Native Binary
```bash
cd src-tauri
cargo build --release
```

---

## 📄 License

Released under the [**MIT License**](LICENSE). Copyright © 2026 **Genesis Grid Labs** ([genesisgridlabs.xyz](https://genesisgridlabs.xyz)).
