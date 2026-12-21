// ==============================================================================
// 🛡️ Genesis Seek — Curated CVE Sentinel Heuristic Signatures (v0.3.8 Enterprise)
// Targets: Zero-Days, KEV Exploits, BYOVD Blindings, and Evasion Patterns
// Synced from Genesis-Seek Vulnerability & Patch Gap Sentinel
// ==============================================================================

rule Genesis_AppID_IOCTL_Exploit_CVE_2024_21338 {
    meta:
        cve = "CVE-2024-21338"
        category = "PrivilegeEscalation.BYOVD"
        severity = "Critical"
        description = "Detects appid.sys IOCTL 0x22a018 exploit payloads attempting to blind antivirus kernel callbacks"
    strings:
        $re = /(\\\\\.\\(smartscreen|appid)|\\Device\\AppID)/i
        $hex_ioctl = { 18 a0 22 00 }
    condition:
        all of them
}

rule Genesis_MSHTML_Unicode_Spoof_CVE_2024_43468 {
    meta:
        cve = "CVE-2024-43468"
        category = "DefenseEvasion.UnicodeSpoof"
        severity = "Critical"
        description = "Detects RLO Unicode evasion, Braille padding, and concealed HTA/executable payloads"
    strings:
        $re = /(<hta:application.{0,500}(mshta\.exe|WScript\.Shell|ActiveXObject)|\xE2\x80\xAE.{0,200}(<hta:application|mshta\.exe|WScript\.Shell|ActiveXObject))/is
    condition:
        any of them
}

rule Genesis_Malicious_URL_NTLM_Harvest_CVE_2024_43451 {
    meta:
        cve = "CVE-2024-43451"
        category = "CredentialAccess.NTLMSpoof"
        severity = "High"
        description = "Detects .url and .theme shortcut files configured with remote SMB/WebDAV icon handlers"
    strings:
        $re = /\[InternetShortcut\].{0,800}(IconFile\s*=\s*(\\\\[^\r\n]+|https?:\/\/[^\r\n]*@)|URL\s*=\s*file:\/\/\\\\)/is
    condition:
        any of them
}

rule Genesis_Windows_IPv6_Underflow_PoC_CVE_2024_38063 {
    meta:
        cve = "CVE-2024-38063"
        category = "Exploit.PoC.IPv6"
        severity = "Critical"
        description = "Detects Python and Scapy PoC exploit scripts targeting Windows IPv6 underflow in tcpip.sys"
    strings:
        $re = /(IPv6ExtHdrDestOpt.{0,400}IPv6\s*\(\s*dst\s*=|cve[-_]2024[-_]38063)/is
    condition:
        any of them
}

rule Genesis_Windows_WiFi_CVE_2024_30078_PoC {
    meta:
        cve = "CVE-2024-30078"
        category = "Exploit.PoC.WiFi"
        severity = "High"
        description = "Detects 802.11 Wi-Fi beacon frame crafting exploit tools targeting Windows WLAN drivers"
    strings:
        $re = /(Dot11Beacon.{0,400}cve[-_]2024[-_]30078|cve[-_]2024[-_]30078.{0,400}Dot11Beacon)/is
    condition:
        any of them
}

rule Genesis_Linux_CVE_2024_1086_Exploit {
    meta:
        cve = "CVE-2024-1086"
        category = "PrivilegeEscalation.Kernel"
        severity = "Critical"
        description = "Detects compiled PoC and exploit code for nf_tables use-after-free LPE"
    strings:
        $re = /(nftnl_chain_alloc.{0,800}CLONE_NEWUSER|CLONE_NEWUSER.{0,800}nftnl_chain_alloc|cve[-_]2024[-_]1086)/is
    condition:
        any of them
}

rule Genesis_Linux_NFT_Memory_Corruption_CVE_2024_26923 {
    meta:
        cve = "CVE-2024-26923"
        category = "PrivilegeEscalation.Kernel"
        severity = "High"
        description = "Detects netfilter table verdict exploit payloads attempting memory corruption"
    strings:
        $re = /(NFT_MSG_NEWSET.{0,800}nft_verdict|nft_verdict.{0,800}NFT_MSG_NEWSET|cve[-_]2024[-_]26923)/is
    condition:
        any of them
}

rule Genesis_OpenSSH_regreSSHion_Scanner_CVE_2024_6387 {
    meta:
        cve = "CVE-2024-6387"
        category = "Exploit.RemoteShell"
        severity = "High"
        description = "Detects regreSSHion SIGALRM race condition scripts targeting OpenSSH sshd"
    strings:
        $re = /(regreSSHion.{0,400}(SIGALRM|LoginGraceTime)|cve[-_]2024[-_]6387)/is
    condition:
        any of them
}

rule Genesis_Outlook_Moniker_CVE_2024_21413 {
    meta:
        cve = "CVE-2024-21413"
        category = "Exploit.RemoteCodeExecution"
        severity = "Critical"
        description = "Detects Outlook Moniker file:// hyperlink exploit strings bypassing Protected View"
    strings:
        $re = /(file:\/\/\/?\s*\\\\[^"'\s>]+![^"'\s>]+|cve[-_]2024[-_]21413)/is
    condition:
        any of them
}

rule Genesis_Looney_Tunables_CVE_2023_4911 {
    meta:
        cve = "CVE-2023-4911"
        category = "PrivilegeEscalation.Glibc"
        severity = "High"
        description = "Detects dangerous GLIBC_TUNABLES environment variable buffer overflow injection"
    strings:
        $re = /(GLIBC_TUNABLES\s*=\s*[^\s"']+:[^\s"']+:[^\s"']+|cve[-_]2023[-_]4911)/is
    condition:
        any of them
}

rule Genesis_Outlook_UnsafeAction_NTLM_Spoof_CVE_2023_23397 {
    meta:
        cve = "CVE-2023-23397"
        category = "CredentialAccess.OutlookSpoof"
        severity = "High"
        description = "Detects crafted Outlook message files (.msg/.eml/.oft) or payloads triggering unprompted remote UNC/SMB/WebDAV NTLMv2 leaks (CVE-2023-23397 / CVE-2024-21413)"
    strings:
        $re = /((PidLidReminderFileParameter|__substg1\.0_|Content-Type:\s*message\x2frfc822|X-Unsent:\s*1).{0,800}(file:\x2f\x2f\x2f?\\\\[^\s"'>]+|\\\\[0-9a-zA-Z._-]+\\[^\s"'>]+|outlook:[^\s"'>]+)|cve[-_]2023[-_]23397|cve[-_]2026[-_]124194)/is
    condition:
        any of them
}

rule Genesis_Linux_IPv6_Netfilter_Bypass_CVE_2026_139281 {
    meta:
        cve = "CVE-2026-139281"
        category = "Exploit.FirewallBypass.IPv6"
        severity = "Critical"
        description = "Detects crafted IPv6 extension-header / fragment chain exploit scripts targeting Linux Netfilter nf_conntrack u8 offset truncation"
    strings:
        $re = /(IPv6ExtHdrFragment.{0,600}(IPv6ExtHdrDestOpt|IPv6ExtHdrHopByHop|IPv6ExtHdrRouting)|(IPv6ExtHdrDestOpt|IPv6ExtHdrHopByHop).{0,600}IPv6ExtHdrFragment|find_prev_fhdr.{0,300}nf_conntrack|cve[-_]2026[-_]139281)/is
    condition:
        any of them
}

rule Genesis_Linux_NFS2ROOT_Exploit_CVE_2026_99362 {
    meta:
        cve = "CVE-2026-99362"
        category = "Exploit.RemoteRoot.Kernel"
        severity = "Critical"
        description = "Detects Linux nfsd (NFSv4.1/4.2) heap buffer overflow remote root exploit payloads (NFS2ROOT)"
    strings:
        $re = /(nfs2root|cve[-_]2026[-_]99362|(NFS4_OP_SEQUENCE|OP_SEQUENCE).{0,600}(nfsd|kaslr|heap_overflow))/is
    condition:
        any of them
}

rule Genesis_Linux_CopyFail_AF_ALG_LPE_CVE_2026_31431 {
    meta:
        cve = "CVE-2026-31431"
        category = "PrivilegeEscalation.Kernel"
        severity = "Critical"
        description = "Detects CopyFail Linux AF_ALG algif_aead page-cache corruption LPE / container escape exploits"
    strings:
        $re = /(cve[-_]2026[-_]31431|algif_aead.{0,500}(splice|vmsplice|setuid)|AF_ALG.{0,500}aead.{0,500}(splice|vmsplice))/is
    condition:
        any of them
}

rule Genesis_Windows_LDAP_RCE_Relay_CVE_2026_119958 {
    meta:
        cve = "CVE-2026-119958"
        category = "Exploit.RemoteCodeExecution.LDAP"
        severity = "Critical"
        description = "Detects Windows LDAP RCE (CVE-2026-119958) and LDAP Signing Bypass (CVE-2026-70229) exploit tooling"
    strings:
        $re = /(cve[-_]2026[-_]119958|cve[-_]2026[-_]70229|ntlmrelayx.{0,400}(ldap:\/\/|--remove-mic|--escalate-user))/is
    condition:
        any of them
}

rule Genesis_Rejetto_HFS_Cookie_Forge_CVE_2026_61500 {
    meta:
        cve = "CVE-2026-61500"
        category = "Exploit.RemoteCodeExecution.KEV"
        severity = "Critical"
        description = "Detects Rejetto HTTP File Server (HFS) weak PRNG admin session cookie forgery RCE exploit payloads (CISA KEV)"
    strings:
        $re = /(cve[-_]2026[-_]61500|(rejetto|hfs).{0,400}(session_cookie|prng|forge_admin))/is
    condition:
        any of them
}

rule Genesis_Windows_Search_And_Xbox_CVE_2026_116928_112967 {
    meta:
        cve = "CVE-2026-116928"
        category = "Defense.WindowsServices"
        severity = "Critical"
        description = "Detects suspicious search-ms remote UNC queries and XboxNetApiSvc CVE references"
    strings:
        $re = /(cve[-_]2026[-_]116928|cve[-_]2026[-_]112967|search-ms:.{0,250}crumb=location:\\\\)/is
    condition:
        any of them
}

rule Genesis_Windows_Shell_Update_ALPC_CVE_2026_96951_81963_85880 {
    meta:
        cve = "CVE-2026-96951"
        category = "Defense.WindowsPrivilege"
        severity = "Critical"
        description = "Detects indicators for Windows Shell command injection, Update Stack junction abuse, and ALPC heap overflow"
    strings:
        $re = /(cve[-_]2026[-_]96951|cve[-_]2026[-_]81963|cve[-_]2026[-_]85880)/is
    condition:
        any of them
}

rule Genesis_SharePoint_Browser_Edge_KEV_2026 {
    meta:
        cve = "CVE-2026-65660"
        category = "Defense.WebAndBrowser"
        severity = "Critical"
        description = "Detects CVE indicators for SharePoint RCE, Chromium/Edge XML UAF and V8 OOB, MailAssure LDAP SSRF, and NetScaler auth bypass"
    strings:
        $re = /(cve[-_]2026[-_]65660|cve[-_]2026[-_]125350|cve[-_]2026[-_]87491|cve[-_]2026[-_]134624|cve[-_]2026[-_]19490)/is
    condition:
        any of them
}

rule Genesis_Linux_OpenSSH_IPsec_Ebtables_kTLS_KEV_2026 {
    meta:
        cve = "CVE-2026-123158"
        category = "Defense.LinuxKernelAndNet"
        severity = "Critical"
        description = "Detects CVE indicators for OpenSSH auth bypass, Linux IPsec ESP, ebtables SNAT, AF_ALG race, kTLS receive path, and MikroTik btest"
    strings:
        $re = /(cve[-_]2026[-_]123158|cve[-_]2026[-_]46300|cve[-_]2026[-_]53266|cve[-_]2025[-_]39964|cve[-_]2025[-_]39682|cve[-_]2026[-_]67277)/is
    condition:
        any of them
}

rule Genesis_Azure_APIM_AuthBypass_KEV_2026 {
    meta:
        cve = "CVE-2026-139934"
        category = "Defense.CloudAndAPI"
        severity = "High"
        description = "Detects exploit and indicator artifacts targeting Microsoft Azure API Management (APIM) Incorrect Authorization (CVE-2026-139934)"
    strings:
        $cve = /cve[-_]2026[-_]139934/is
        $apim_hdr = "Ocp-Apim-Subscription-Key" nocase
        $apim_mgmt = "management.azure-api.net" nocase
        $bypass = /(incorrect[-_ ]authorization|apim[-_ ]auth[-_ ]bypass|validate-jwt.*bypass)/is
    condition:
        $cve or (($apim_hdr or $apim_mgmt) and $bypass)
}

rule Genesis_Exchange_Server_XSS_KEV_2026 {
    meta:
        cve = "CVE-2026-145693"
        category = "Defense.WebAndMail"
        severity = "High"
        description = "Detects exploit and indicator artifacts targeting Microsoft Exchange Server OWA/ECP Cross-Site Scripting (CVE-2026-145693)"
    strings:
        $cve = /cve[-_]2026[-_]145693/is
        $owa = /(\/owa\/|\/ecp\/|X-OWA-CANARY)/i
        $xss = /(<script\b|onerror\s*=|onload\s*=|javascript:|document\.cookie)/i
    condition:
        $cve or ($owa and $xss)
}

rule Genesis_PyTorch_Pickle_RCE_2026 {
    meta:
        cve = "CVE-2026-9104"
        category = "Defense.AIModelSecurity"
        severity = "Critical"
        description = "Detects malicious pickle deserialization RCE payloads inside PyTorch/HuggingFace .pt/.bin/.pkl model weights (CVE-2026-9104)"
    strings:
        $cve = /cve[-_]2026[-_]9104/is
        $pickle_reduce = "__reduce__" ascii
        $pickle_posix = /(posix\nsystem|nt\nsystem|subprocess\nPopen|builtins\neval|builtins\nexec)/
    condition:
        $cve or ($pickle_reduce and $pickle_posix)
}

rule Genesis_ONLYOFFICE_ViewState_RCE_KEV_2026 {
    meta:
        cve = "CVE-2026-142119"
        category = "Exploit.RemoteCodeExecution.KEV"
        severity = "High"
        description = "Detects ONLYOFFICE Workspace (Mono/Linux) unauthenticated ViewState deserialization RCE exploit payloads (CVE-2026-142119)"
    strings:
        $cve = /cve[-_]2026[-_]142119/is
        $oo = /(onlyoffice|Auth\.aspx|Login\.aspx)/i
        $vs = /(__VIEWSTATE|LosFormatter|ObjectStateFormatter|BinaryFormatter)/i
        $exec = /(Process\.Start|\/bin\/sh|\/bin\/bash|mono.*-e|ysoserial)/i
    condition:
        $cve or ($oo and $vs and $exec)
}

rule Genesis_Windows_IIS_Path_Equivalence_RCE_KEV_2026 {
    meta:
        cve = "CVE-2026-105519"
        category = "Exploit.RemoteCodeExecution.KEV"
        severity = "High"
        description = "Detects Microsoft Windows IIS ASP.NET Forms authentication path-equivalence bypass and RCE exploit payloads (CVE-2026-105519)"
    strings:
        $cve = /cve[-_]2026[-_]105519/is
        $iis = /(FormsAuthentication|\.aspx|\.ashx|web\.config|IIS)/i
        $equiv = /(::\$DATA|\/\.\.;\/|%2e%2e%3b|%5c\.\.%5c|path[-_ ]equivalence)/i
    condition:
        $cve or ($iis and $equiv)
}

rule Genesis_Linux_BPF_Reuseport_Race_LPE_KEV_2026 {
    meta:
        cve = "CVE-2026-52910"
        category = "PrivilegeEscalation.Kernel"
        severity = "High"
        description = "Detects Linux Kernel BPF reuseport cBPF detach race condition / UAF local privilege escalation exploits (CVE-2026-52910)"
    strings:
        $cve = /cve[-_]2026[-_]52910/is
        $attach = /(SO_ATTACH_REUSEPORT_CBPF|SO_DETACH_REUSEPORT_BPF|sk_reuseport_cb)/
        $race = /(SO_REUSEPORT|reuseport_detach_prog|pthread_create|setsockopt)/
    condition:
        $cve or ($attach and $race)
}

rule Genesis_DotNet_ASPNET_Dynamic_Compilation_RCE_KEV_2026 {
    meta:
        cve = "CVE-2026-142748"
        category = "Exploit.RemoteCodeExecution.KEV"
        severity = "High"
        description = "Detects Microsoft .NET Framework ASP.NET dynamic compilation pipeline code injection RCE payloads (CVE-2026-142748)"
    strings:
        $cve = /cve[-_]2026[-_]142748/is
        $aspnet = /(System\.Web\.Compilation|BuildManager|PageParser|<%@\s*Page)/i
        $inject = /(Process\.Start|Diagnostics\.Process|cmd\.exe|powershell|VirtualPathProvider)/i
    condition:
        $cve or ($aspnet and $inject)
}

rule Genesis_Apple_GPU_Drivers_OOB_Write_KEV {
    meta:
        cve = "CVE-2022-32793"
        category = "Exploit.KernelMemoryDisclosure.KEV"
        severity = "High"
        description = "Detects exploit artifacts targeting Apple GPU Drivers out-of-bounds write kernel memory disclosure (CVE-2022-32793)"
    strings:
        $cve = /cve[-_]2022[-_]32793/is
        $gpu = /(AGXAccelerator|IOAccelerator|IOGPU|MTLCommandBuffer)/
        $oob = /(IOConnectCallMethod|IOConnectCallStructMethod|oob[-_ ]write|kernel[-_ ]leak)/i
    condition:
        $cve or ($gpu and $oob)
}

rule Genesis_Apple_IOSurfaceAccelerator_OOB_LPE_KEV {
    meta:
        cve = "CVE-2022-26771"
        category = "PrivilegeEscalation.Kernel"
        severity = "High"
        description = "Detects exploit artifacts targeting Apple IOSurfaceAccelerator out-of-bounds write kernel privilege escalation (CVE-2022-26771)"
    strings:
        $cve = /cve[-_]2022[-_]26771/is
        $surf = /(IOSurfaceAccelerator|IOSurfaceRootUserClient|AppleM2ScalerCSCDriver)/
        $lpe = /(IOConnectCallMethod|IOConnectCallStructMethod|kalloc|tfp0|kernel[-_ ]rw)/i
    condition:
        $cve or ($surf and $lpe)
}

rule Genesis_Chromium_Compositing_Sandbox_Escape_KEV {
    meta:
        cve = "CVE-2024-3157"
        category = "Exploit.SandboxEscape.Browser"
        severity = "High"
        description = "Detects exploit artifacts targeting Google Chromium Compositing out-of-bounds write GPU sandbox escape (CVE-2024-3157)"
    strings:
        $cve = /cve[-_]2024[-_]3157/is
        $comp = /(viz::CompositorFrame|CompositorFrameSink|SurfaceAggregator|BeginMainFrame)/
        $esc = /(sandbox[-_ ]escape|oob[-_ ]write|mojo::|gpu[-_ ]process)/i
    condition:
        $cve or ($comp and $esc)
}

rule Genesis_Windows_HTTP_Sys_OOB_Read_KEV_2026 {
    meta:
        cve = "CVE-2026-145705"
        category = "Exploit.RemoteMemoryDisclosure.KEV"
        severity = "High"
        description = "Detects exploit payloads targeting Microsoft Windows HTTP.sys out-of-bounds read memory disclosure (CVE-2026-145705)"
    strings:
        $cve = /cve[-_]2026[-_]145705/is
        $http_sys = /(http\.sys|HTTPAPI|UlpParseHttp|UlParseHeader)/i
        $oob = /(oob[-_ ]read|memory[-_ ]disclosure|Transfer-Encoding:\s*chunked|Accept-Encoding:.*gzip.*deflate.*br)/i
    condition:
        $cve or ($http_sys and $oob)
}


