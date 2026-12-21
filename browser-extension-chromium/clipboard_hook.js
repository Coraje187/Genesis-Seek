// Genesis Seek Browser Guard — MAIN-World ClickFix / Clipboard Poisoning Guard
// Runs at document_start in the page's MAIN world to intercept navigator.clipboard.writeText()
// and navigator.clipboard.write() BEFORE malicious ClickFix / fake-CAPTCHA scripts can poison
// the user's clipboard with shell one-liners.

(function () {
  if (window.__genesisSeekClipboardHooked) return;
  window.__genesisSeekClipboardHooked = true;

  const CLICKFIX_PATTERNS = [
    /powershell(?:\.exe)?\s+[^\n]*(?:-enc(?:odedcommand)?|-e\s|iex\b|invoke-expression|downloadstring|irm\s+http|frombase64string)/i,
    /mshta(?:\.exe)?\s+https?:\/\//i,
    /(?:curl|wget)\s+[^\n]*https?:\/\/[^\n]*\|\s*(?:ba)?sh\b/i,
    /(?:echo|printf)\s+[^\n]*\|\s*base64\s+(?:-d|--decode)\s*\|\s*(?:ba)?sh\b/i,
    /(?:ba)?sh\s+-c\s+[^\n]*(?:curl|wget|\/dev\/tcp|base64)/i,
    /\/dev\/tcp\/[0-9a-z.-]+\/\d+/i,
    /cmd(?:\.exe)?\s+\/c\s+[^\n]*(?:powershell|mshta|certutil|bitsadmin|http)/i,
    /certutil(?:\.exe)?\s+[^\n]*-urlcache/i,
  ];

  function isClickFixPayload(raw) {
    if (!raw || typeof raw !== "string" || raw.length < 12) return false;
    const cleaned = raw.replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "");
    const parts = [cleaned];
    const b64Matches = cleaned.match(/[A-Za-z0-9+/]{24,}={0,2}/g) || [];
    for (const token of b64Matches.slice(0, 4)) {
      try {
        const decoded = atob(token);
        if (decoded) parts.push(decoded.replace(/\x00/g, ""));
      } catch {}
    }
    const expanded = parts.join("\n");
    return CLICKFIX_PATTERNS.some((re) => re.test(expanded));
  }

  function notifyBlocked() {
    try {
      window.postMessage(
        {
          type: "__GENESIS_SEEK_CLICKFIX_BLOCKED__",
          domain: window.location.hostname || "this page",
        },
        "*"
      );
    } catch {}
  }

  const clip = navigator && navigator.clipboard;
  if (!clip) return;

  if (typeof clip.writeText === "function") {
    const origWriteText = clip.writeText.bind(clip);
    try {
      Object.defineProperty(clip, "writeText", {
        configurable: true,
        writable: true,
        value: function (text) {
          if (isClickFixPayload(String(text || ""))) {
            notifyBlocked();
            return Promise.reject(
              new DOMException("Blocked malicious ClickFix clipboard payload.", "NotAllowedError")
            );
          }
          return origWriteText(text);
        },
      });
    } catch {}
  }

  if (typeof clip.write === "function") {
    const origWrite = clip.write.bind(clip);
    try {
      Object.defineProperty(clip, "write", {
        configurable: true,
        writable: true,
        value: async function (items) {
          if (Array.isArray(items)) {
            for (const item of items) {
              try {
                if (item && Array.isArray(item.types) && item.types.includes("text/plain")) {
                  const blob = await item.getType("text/plain");
                  const txt = await blob.text();
                  if (isClickFixPayload(txt)) {
                    notifyBlocked();
                    throw new DOMException(
                      "Blocked malicious ClickFix clipboard payload.",
                      "NotAllowedError"
                    );
                  }
                }
              } catch (err) {
                if (err && err.name === "NotAllowedError") throw err;
              }
            }
          }
          return origWrite(items);
        },
      });
    } catch {}
  }
})();
