/*
 * LocalShield — AI Privacy Interceptor (content script)
 * Everything here runs inside the tab. Nothing is sent to any server.
 * Requires shared.js to be loaded first.
 */
(() => {
  "use strict";

  const S = globalThis.LocalShieldShared;
  if (!S) {
    console.error("[LocalShield] shared.js did not load.");
    return;
  }
  if (window.__localShieldLoaded) return;
  window.__localShieldLoaded = true;

  /* =====================================================================
   * 1. State
   * ===================================================================== */

  const TOKEN_TYPES = S.TOKEN_TYPES;
  const AI_TYPES = new Set(S.AI_TYPES);
  const TOKEN_PATTERN = "\\[(?:" + TOKEN_TYPES.join("|") + ")_\\d+\\]";
  const TOKEN_TEST = new RegExp(TOKEN_PATTERN);

  const STORAGE_DEFAULTS = {
    enabled: true,
    blocklist: [],
    vault: {},
    counters: {},
    blockedCount: 0,
    aiEnabled: false,
    importedPolicy: null,
    aiCheck: 0
  };

  const MAX_EVENTS = 300;
  const EVENT_TTL_MS = 30 * 24 * 60 * 60 * 1000;

  // Deep scan limits
  const AI_MIN_CHARS = 24;
  const AI_MAX_CHARS = 10000;
  const AI_CHUNK_CHARS = 2500;
  const AI_TIMEOUT_MS = 12000;
  const AI_MAX_SPANS = 60;

  const state = {
    enabled: true,
    blocklist: [],
    vault: {}, // "[EMAIL_1]" -> { type: "EMAIL", value: "a@b.com" }
    counters: {}, // "EMAIL" -> 1
    blockedCount: 0,
    aiEnabled: false,
    imported: null, // policy pasted in by the user (advisory)
    managed: null // policy pushed by IT through chrome.storage.managed
  };

  const ai = { ready: false };

  const keyIndex = new Map(); // "EMAIL|a@b.com" -> "[EMAIL_1]"
  let blocklistRegex = null;
  let blocklistDirty = true;

  function normalizeKey(type, value) {
    switch (type) {
      case "EMAIL":
        return value.toLowerCase();
      case "CARD":
      case "PHONE":
        return value.replace(/\D/g, "");
      case "API_KEY":
        return value;
      default:
        return value.toLowerCase().replace(/\s+/g, " ");
    }
  }

  function isValidEntry(entry) {
    return (
      entry &&
      typeof entry === "object" &&
      TOKEN_TYPES.includes(entry.type) &&
      typeof entry.value === "string" &&
      entry.value.length > 0
    );
  }

  function rebuildKeyIndex() {
    keyIndex.clear();
    for (const token of Object.keys(state.vault)) {
      const entry = state.vault[token];
      keyIndex.set(entry.type + "|" + normalizeKey(entry.type, entry.value), token);
    }
  }

  function syncCounters() {
    for (const token of Object.keys(state.vault)) {
      const parsed = S.parseToken(token);
      if (parsed.type && parsed.n > (state.counters[parsed.type] || 0)) {
        state.counters[parsed.type] = parsed.n;
      }
    }
  }

  function shieldActive() {
    return S.shieldActive(state.enabled, state.managed);
  }

  function deepScanWanted() {
    return S.deepScanPolicy(state.aiEnabled, state.imported, state.managed).wanted;
  }

  /* =====================================================================
   * 2. Deterministic scanner
   * ===================================================================== */

  // The lookbehind keeps scanning linear on huge pastes (long base64 blobs etc.).
  const EMAIL_RE =
    /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g;

  const API_KEY_PATTERNS = [
    // OpenAI (sk-..., sk-proj-...) and Anthropic (sk-ant-...). A digit is required to skip words like "sk-learn-...".
    /\bsk-(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{20,}/g,
    // AWS access key IDs (long-term AKIA, temporary ASIA).
    /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    // GitHub: ghp_, gho_, ghu_, ghs_, ghr_ and fine-grained github_pat_.
    /\bgh[pousr]_[A-Za-z0-9]{36,}/g,
    /\bgithub_pat_[A-Za-z0-9_]{22,}/g,
    // Google API keys.
    /\bAIza[0-9A-Za-z_-]{35}/g,
    // Stripe live keys, Slack tokens.
    /\b[sr]k_live_[0-9A-Za-z]{16,}/g,
    /\bxox[abprs]-[0-9A-Za-z-]{10,}/g,
    // PEM private key blocks.
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    // Password inside a connection string: scheme://user:PASSWORD@host (only the password is replaced).
    /(?<=\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:@/]+:)[^\s@/]+(?=@)/gi,
    // NAME=value where the name says it is a secret (SECRET, PASSWORD, TOKEN, API_KEY, ...).
    // The value must be 8+ characters with a digit or symbol, so "password: required" is left alone.
    /(?<=\b[A-Z0-9_.-]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIALS?)[A-Z0-9_.-]*["']?\s*[=:]\s*["']?)(?=[^\s"'#,;]*[\d!@$%^&*/+=])[^\s"'#,;]{8,}/gi
  ];

  // 13–19 digits, optionally separated by single spaces or dashes.
  const CARD_CANDIDATE_RE = /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/g;

  const PHONE_PATTERNS = [
    // International format with +, e.g. +91 98765 43210, +1 (555) 123-4567, +44 20 7946 0958
    /(?<![\w+])\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?\d{1,4}(?:[\s.-]?\d{2,5}){1,4}(?!\d)/g,
    // North America without +, e.g. (555) 123-4567, 555-123-4567
    /(?<!\w)(?:\+?1[\s.-]?)?(?:\([2-9]\d{2}\)[\s.-]?|[2-9]\d{2}[\s.-])\d{3}[\s.-]\d{4}(?!\d)/g,
    // India mobile numbers, e.g. 98765 43210, +91-9876543210, 09876543210
    /(?<!\w)(?:(?:\+91|91|0)[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)/g
  ];

  function luhnValid(digits) {
    let sum = 0;
    let double = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let n = digits.charCodeAt(i) - 48;
      if (double) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      double = !double;
    }
    return sum % 10 === 0;
  }

  function isLikelyCard(digits) {
    if (digits.length < 13 || digits.length > 19) return false;
    if (/^(\d)\1+$/.test(digits)) return false; // 0000000000000 passes Luhn but is not a card
    return luhnValid(digits);
  }

  function escapeForRegex(text) {
    return text
      .trim()
      .replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")
      .replace(/\s+/g, "\\s+");
  }

  const WORD_START = "(?<![\\p{L}\\p{N}_])";
  const WORD_END = "(?![\\p{L}\\p{N}_])";

  function getBlocklistRegex() {
    if (!blocklistDirty) return blocklistRegex;
    blocklistDirty = false;
    blocklistRegex = null;
    const words = S.effectiveBlocklist(state.blocklist, state.imported, state.managed).map(
      (e) => e.word
    );
    if (!words.length) return null;
    try {
      const parts = words.sort((a, b) => b.length - a.length).map(escapeForRegex);
      blocklistRegex = new RegExp(WORD_START + "(?:" + parts.join("|") + ")" + WORD_END, "giu");
    } catch (err) {
      blocklistRegex = null;
    }
    return blocklistRegex;
  }

  function spanRegex(text) {
    try {
      return new RegExp(WORD_START + escapeForRegex(text) + WORD_END, "giu");
    } catch (err) {
      return null;
    }
  }

  function collectMatches(text, aiSpans) {
    const found = [];
    const push = (type, priority, m) =>
      found.push({ type, priority, start: m.index, end: m.index + m[0].length, value: m[0] });

    for (const re of API_KEY_PATTERNS) {
      for (const m of text.matchAll(re)) push("API_KEY", 1, m);
    }
    for (const m of text.matchAll(EMAIL_RE)) push("EMAIL", 2, m);
    for (const m of text.matchAll(CARD_CANDIDATE_RE)) {
      if (isLikelyCard(m[0].replace(/\D/g, ""))) push("CARD", 3, m);
    }
    for (const re of PHONE_PATTERNS) {
      for (const m of text.matchAll(re)) {
        const digits = m[0].replace(/\D/g, "").length;
        if (digits >= 9 && digits <= 15) push("PHONE", 4, m);
      }
    }
    const custom = getBlocklistRegex();
    if (custom) {
      for (const m of text.matchAll(custom)) push("CUSTOM", 5, m);
    }
    if (aiSpans) {
      for (const span of aiSpans) {
        const re = spanRegex(span.text);
        if (!re) continue;
        for (const m of text.matchAll(re)) push(span.type, 6, m);
      }
    }
    return found;
  }

  function tokenFor(type, value) {
    const key = type + "|" + normalizeKey(type, value);
    const existing = keyIndex.get(key);
    if (existing) return existing;
    const n = (state.counters[type] || 0) + 1;
    state.counters[type] = n;
    const token = "[" + type + "_" + n + "]";
    state.vault[token] = { type, value };
    keyIndex.set(key, token);
    return token;
  }

  /**
   * Replaces every secret in `input` with a stable token.
   * Overlaps resolve longest-match-first, so an email beats a blocklisted word inside it.
   * `aiSpans` (optional) are validated {text, type} findings from the on-device model.
   */
  function scrub(input, aiSpans) {
    const found = collectMatches(input, aiSpans);
    if (!found.length) return { text: input, count: 0, byType: {} };

    found.sort(
      (a, b) =>
        b.end - b.start - (a.end - a.start) || a.priority - b.priority || a.start - b.start
    );

    const covered = new Uint8Array(input.length);
    const accepted = [];
    for (const m of found) {
      let clash = false;
      for (let i = m.start; i < m.end; i++) {
        if (covered[i]) {
          clash = true;
          break;
        }
      }
      if (clash) continue;
      covered.fill(1, m.start, m.end);
      accepted.push(m);
    }

    accepted.sort((a, b) => a.start - b.start);

    const byType = {};
    let out = "";
    let cursor = 0;
    for (const m of accepted) {
      out += input.slice(cursor, m.start) + tokenFor(m.type, m.value);
      cursor = m.end;
      byType[m.type] = (byType[m.type] || 0) + 1;
    }
    out += input.slice(cursor);

    state.blockedCount += accepted.length;
    return { text: out, count: accepted.length, byType };
  }

  function mergeCounts(into, from) {
    for (const type of Object.keys(from)) into[type] = (into[type] || 0) + from[type];
    return into;
  }

  function sumCounts(counts) {
    return Object.keys(counts).reduce((sum, type) => sum + counts[type], 0);
  }

  /* =====================================================================
   * 3. Deep scan (on-device Gemini Nano, reached through the service worker)
   * ===================================================================== */

  function sendAi(payload) {
    return new Promise((resolve) => {
      try {
        chrome.runtime
          .sendMessage(Object.assign({ type: "ls:ai" }, payload))
          .then(resolve, () => resolve(null));
      } catch (err) {
        resolve(null);
      }
    });
  }

  function withTimeout(promise, ms) {
    let timer = 0;
    const timeout = new Promise((resolve) => {
      timer = setTimeout(() => resolve({ ok: false, reason: "timeout" }), ms);
    });
    return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
  }

  function refreshAiStatus() {
    if (!deepScanWanted()) {
      ai.ready = false;
      return Promise.resolve();
    }
    return sendAi({ op: "status" }).then((res) => {
      ai.ready = !!res && res.status === "available";
    });
  }

  function chunkText(text, size) {
    const chunks = [];
    let current = "";
    for (const line of text.split("\n")) {
      if (current && current.length + line.length + 1 > size) {
        chunks.push(current);
        current = "";
      }
      if (line.length > size) {
        for (let i = 0; i < line.length; i += size) {
          if (current) {
            chunks.push(current);
            current = "";
          }
          chunks.push(line.slice(i, i + size));
        }
      } else {
        current += (current ? "\n" : "") + line;
      }
    }
    if (current) chunks.push(current);
    return chunks;
  }

  /**
   * The model's output is untrusted. A finding is only kept if its text really
   * appears in the chunk we sent, so nothing can be invented or injected.
   */
  function validateFindings(findings, chunk) {
    if (!Array.isArray(findings)) return [];
    const seen = new Set();
    const out = [];
    for (const f of findings) {
      if (!f || typeof f.text !== "string" || !AI_TYPES.has(f.type)) continue;
      const text = f.text.trim();
      if (text.length < 2 || text.length > 120) continue;
      if (TOKEN_TEST.test(text) || !chunk.includes(text)) continue;
      const key = f.type + "|" + text.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ text, type: f.type });
      if (out.length >= AI_MAX_SPANS) break;
    }
    return out;
  }

  async function deepScan(text) {
    const deadline = Date.now() + AI_TIMEOUT_MS;
    const spans = [];
    for (const chunk of chunkText(text, AI_CHUNK_CHARS)) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) return { ok: false, reason: "timeout", spans };
      const res = await withTimeout(sendAi({ op: "detect", text: chunk }), remaining);
      if (!res || !res.ok) {
        return { ok: false, reason: (res && res.reason) || "unavailable", spans };
      }
      spans.push(...validateFindings(res.findings, chunk));
    }
    return { ok: true, spans: spans.slice(0, AI_MAX_SPANS) };
  }

  /* =====================================================================
   * 4. Storage sync, policy and the leak-report event log
   * ===================================================================== */

  function persist() {
    try {
      const result = chrome.storage.local.set({
        vault: state.vault,
        counters: state.counters,
        blockedCount: state.blockedCount
      });
      if (result && typeof result.catch === "function") result.catch(() => {});
    } catch (err) {
      // Extension was reloaded; this tab keeps working in memory until refreshed.
    }
  }

  function siteLabel() {
    if (location.protocol === "chrome-extension:") return "LocalShield demo";
    return location.hostname || "local file";
  }

  /** Stores counts only (never values) so the popup can show a leak report. */
  function logEvent(byType) {
    const total = sumCounts(byType);
    if (!total) return;
    const entry = { t: Date.now(), site: siteLabel(), types: byType, n: total };
    try {
      chrome.storage.local
        .get({ events: [] })
        .then((items) => {
          const cutoff = Date.now() - EVENT_TTL_MS;
          const next = (Array.isArray(items.events) ? items.events : []).filter(
            (e) => e && e.t >= cutoff
          );
          next.push(entry);
          while (next.length > MAX_EVENTS) next.shift();
          return chrome.storage.local.set({ events: next });
        })
        .catch(() => {});
    } catch (err) {
      /* ignore */
    }
  }

  function mergeVault(incoming, fromChange) {
    const tokens = incoming && typeof incoming === "object" ? Object.keys(incoming) : [];
    if (tokens.length === 0) {
      // An empty vault arriving from a storage *change* means the user cleared it.
      // On the initial load it must not wipe tokens created a moment ago.
      if (fromChange) {
        state.vault = {};
        state.counters = {};
        keyIndex.clear();
      }
      return;
    }
    for (const token of tokens) {
      if (!state.vault[token] && isValidEntry(incoming[token])) {
        state.vault[token] = { type: incoming[token].type, value: incoming[token].value };
      }
    }
    rebuildKeyIndex();
    syncCounters();
  }

  function applyStored(items, fromChange) {
    if ("enabled" in items) state.enabled = items.enabled !== false;
    if ("blocklist" in items) {
      state.blocklist = S.sanitizeList(items.blocklist);
      blocklistDirty = true;
    }
    if ("importedPolicy" in items) {
      state.imported = S.sanitizePolicy(items.importedPolicy, false);
      blocklistDirty = true;
    }
    if ("aiEnabled" in items) state.aiEnabled = items.aiEnabled === true;
    if ("vault" in items) mergeVault(items.vault, fromChange);
    if ("counters" in items && items.counters && typeof items.counters === "object") {
      for (const type of Object.keys(items.counters)) {
        const n = Number(items.counters[type]) || 0;
        if (n > (state.counters[type] || 0)) state.counters[type] = n;
      }
    }
    if ("blockedCount" in items) {
      state.blockedCount = Math.max(state.blockedCount, Number(items.blockedCount) || 0);
    }
    refreshPill();
  }

  function loadManaged() {
    try {
      return chrome.storage.managed
        .get(null)
        .then((obj) => {
          state.managed = S.sanitizePolicy(obj, true);
          blocklistDirty = true;
        })
        .catch(() => {
          state.managed = null;
        });
    } catch (err) {
      state.managed = null;
      return Promise.resolve();
    }
  }

  function onStorageChanged(changes, area) {
    if (area === "managed") {
      loadManaged().then(refreshAiStatus);
      return;
    }
    if (area !== "local") return;
    const items = {};
    for (const key of Object.keys(STORAGE_DEFAULTS)) {
      if (changes[key]) items[key] = changes[key].newValue;
    }
    applyStored(items, true);
    if ("aiEnabled" in items || "importedPolicy" in items || "aiCheck" in items) {
      refreshAiStatus();
    }
  }

  /* =====================================================================
   * 5. Floating UI: toast + unmask pill (inside a shadow root for style isolation)
   * ===================================================================== */

  const UI_CSS = `
    :host { all: initial; }
    *, *::before, *::after { box-sizing: border-box; }
    .pill {
      position: fixed; right: 20px; bottom: 20px;
      display: inline-flex; align-items: center; gap: 6px;
      padding: 9px 15px; border-radius: 999px;
      border: 1px solid rgba(148, 163, 184, 0.3);
      background: rgba(14, 20, 36, 0.94); color: #e8ecf5;
      font: 600 13px/1 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      letter-spacing: 0.01em; cursor: pointer;
      box-shadow: 0 6px 24px rgba(2, 6, 23, 0.45);
      transition: transform 0.15s ease, border-color 0.15s ease, background 0.15s ease;
    }
    .pill:hover { transform: translateY(-1px); border-color: rgba(143, 168, 255, 0.7); }
    .pill:focus-visible { outline: 2px solid #8fa8ff; outline-offset: 2px; }
    .pill[aria-pressed="true"] {
      background: rgba(6, 78, 59, 0.94); border-color: rgba(52, 211, 153, 0.75); color: #d1fae5;
    }
    .pill[hidden] { display: none; }
    .toast {
      position: fixed; right: 20px; bottom: 72px; max-width: 340px;
      padding: 11px 16px; border-radius: 12px;
      background: rgba(14, 20, 36, 0.97); color: #e8ecf5;
      border: 1px solid rgba(143, 168, 255, 0.5);
      font: 500 13px/1.35 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      box-shadow: 0 8px 28px rgba(2, 6, 23, 0.5);
      opacity: 0; transform: translateY(8px); pointer-events: none;
      transition: opacity 0.2s ease, transform 0.2s ease;
    }
    .toast.show { opacity: 1; transform: translateY(0); }
    @media (prefers-reduced-motion: reduce) { .pill, .toast { transition: none; } }
  `;

  const HIGHLIGHT_NAME = "localshield-restored";
  const HIGHLIGHT_CSS =
    "::highlight(" +
    HIGHLIGHT_NAME +
    "){background-color:rgba(52,211,153,.2);" +
    "text-decoration-line:underline;text-decoration-color:#10b981;}";

  const ui = { host: null, pill: null, toast: null, toastTimer: 0 };

  function ensureUi() {
    if (ui.host && ui.host.isConnected) return;

    const host = document.createElement("div");
    host.setAttribute("data-localshield-ui", "true");
    host.style.cssText =
      "all:initial;position:fixed;right:0;bottom:0;width:0;height:0;z-index:2147483647;";
    const root = host.attachShadow({ mode: "open" });

    const style = document.createElement("style");
    style.textContent = UI_CSS;

    const pill = document.createElement("button");
    pill.type = "button";
    pill.className = "pill";
    pill.hidden = true;
    pill.setAttribute("aria-pressed", "false");
    pill.textContent = "🛡️ Unmask Replies";
    pill.addEventListener("click", () => {
      if (unmasked) maskAgain();
      else unmask();
    });

    const toast = document.createElement("div");
    toast.className = "toast";
    toast.setAttribute("role", "status");
    toast.setAttribute("aria-live", "polite");

    root.appendChild(style);
    root.appendChild(pill);
    root.appendChild(toast);
    document.documentElement.appendChild(host);

    ui.host = host;
    ui.pill = pill;
    ui.toast = toast;
  }

  /** `ms` of 0 keeps the toast up until the next one replaces it. */
  function showToast(message, ms) {
    ensureUi();
    ui.toast.textContent = message;
    ui.toast.classList.add("show");
    clearTimeout(ui.toastTimer);
    if (ms > 0) ui.toastTimer = setTimeout(() => ui.toast.classList.remove("show"), ms);
  }

  function updatePillLabel() {
    if (!ui.pill) return;
    ui.pill.textContent = unmasked ? "🛡️ Re-mask Replies" : "🛡️ Unmask Replies";
    ui.pill.setAttribute("aria-pressed", unmasked ? "true" : "false");
  }

  function refreshPill() {
    const hasTokens = Object.keys(state.vault).length > 0;
    if (!hasTokens) {
      if (unmasked) maskAgain(); // vault was cleared: stop showing restored values
      if (ui.pill) ui.pill.hidden = true;
      return;
    }
    ensureUi();
    ui.pill.hidden = false;
    updatePillLabel();
  }

  /* =====================================================================
   * 6. Local re-hydration (unmask AI replies)
   *
   * Text nodes are edited in place (never replaced or wrapped) so React, which
   * owns them, keeps working. Restored values are marked with the CSS Custom
   * Highlight API instead of extra <span> elements.
   * ===================================================================== */

  const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEXTAREA", "INPUT", "SELECT", "OPTION"]);

  let unmasked = false;
  let observer = null;
  let flushTimer = 0;
  let highlight = null;
  let highlightsOk =
    typeof CSS !== "undefined" && !!CSS.highlights && typeof Highlight === "function";
  const restored = new Map(); // Text node -> { before, after, applied: [[token, value], ...] }
  const dirty = new Set();

  // Editable boxes the person has focused or pasted into (the chat composer). These are never
  // rewritten, because the page could read the real values back out of them on send.
  // Editable boxes the person never touched (e.g. an AI-drafted email card) are restored.
  const userInputs = new WeakSet();

  function isEditableElement(el) {
    if (el.getAttribute("role") === "textbox") return true;
    const editable = el.getAttribute("contenteditable");
    return editable !== null && editable.toLowerCase() !== "false";
  }

  function rememberUserInput(node) {
    let el = node && node.nodeType === Node.ELEMENT_NODE ? node : node && node.parentElement;
    while (el) {
      if (isEditableElement(el)) userInputs.add(el);
      el = el.parentElement;
    }
  }

  document.addEventListener("focusin", (e) => rememberUserInput(e.target), true);
  document.addEventListener("beforeinput", (e) => rememberUserInput(e.target), true);

  function isExcludedElement(el) {
    if (SKIP_TAGS.has(el.tagName)) return true;
    if (el.hasAttribute("data-localshield-ui")) return true;
    return isEditableElement(el) && userInputs.has(el);
  }

  function isInsideExcluded(node) {
    let el = node.nodeType === Node.ELEMENT_NODE ? node : node.parentElement;
    while (el) {
      if (isExcludedElement(el)) return true;
      el = el.parentElement;
    }
    return false;
  }

  function startHighlights() {
    if (!highlightsOk) return;
    try {
      if (!document.getElementById("localshield-highlight-style")) {
        const style = document.createElement("style");
        style.id = "localshield-highlight-style";
        style.textContent = HIGHLIGHT_CSS;
        (document.head || document.documentElement).appendChild(style);
      }
      highlight = new Highlight();
      CSS.highlights.set(HIGHLIGHT_NAME, highlight);
    } catch (err) {
      highlightsOk = false;
      highlight = null;
    }
  }

  function stopHighlights() {
    try {
      if (highlightsOk) CSS.highlights.delete(HIGHLIGHT_NAME);
    } catch (err) {
      /* ignore */
    }
    highlight = null;
  }

  function unmaskTextNode(node) {
    const original = node.nodeValue;
    if (!original || original.indexOf("[") === -1) return;

    let out = "";
    let last = 0;
    const spans = [];
    const applied = [];
    for (const m of original.matchAll(new RegExp(TOKEN_PATTERN, "g"))) {
      const entry = state.vault[m[0]];
      if (!entry) continue;
      out += original.slice(last, m.index);
      spans.push([out.length, out.length + entry.value.length]);
      out += entry.value;
      applied.push([m[0], entry.value]);
      last = m.index + m[0].length;
    }
    if (!applied.length) return;
    out += original.slice(last);

    node.nodeValue = out;
    restored.set(node, { before: original, after: out, applied });

    if (highlight) {
      try {
        for (const [start, end] of spans) {
          const range = new Range();
          range.setStart(node, start);
          range.setEnd(node, end);
          highlight.add(range);
        }
      } catch (err) {
        /* highlighting is cosmetic; the text is already restored */
      }
    }
  }

  function unmaskWithin(root) {
    if (!root || !root.isConnected || isInsideExcluded(root)) return;
    if (root.nodeType === Node.TEXT_NODE) {
      unmaskTextNode(root);
      return;
    }
    if (root.nodeType !== Node.ELEMENT_NODE) return;

    const targets = [];
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
      acceptNode(n) {
        if (n.nodeType === Node.ELEMENT_NODE) {
          return isExcludedElement(n) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_SKIP;
        }
        return TOKEN_TEST.test(n.nodeValue) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
      }
    });
    for (let n = walker.nextNode(); n; n = walker.nextNode()) targets.push(n);
    targets.forEach(unmaskTextNode);
  }

  function pruneRestored() {
    for (const node of restored.keys()) {
      if (!node.isConnected) restored.delete(node);
    }
    if (highlight) {
      try {
        for (const range of highlight) {
          if (range.collapsed || !range.startContainer.isConnected) highlight.delete(range);
        }
      } catch (err) {
        /* ignore */
      }
    }
  }

  function scheduleFlush() {
    if (flushTimer) return;
    flushTimer = setTimeout(() => {
      flushTimer = 0;
      if (!unmasked) {
        dirty.clear();
        return;
      }
      const roots = Array.from(dirty);
      dirty.clear();
      roots.forEach(unmaskWithin);
      pruneRestored();
    }, 300);
  }

  function startObserver() {
    if (observer || !document.body) return;
    observer = new MutationObserver((records) => {
      for (const r of records) {
        if (r.type === "characterData") dirty.add(r.target);
        else r.addedNodes.forEach((n) => dirty.add(n));
      }
      scheduleFlush();
    });
    observer.observe(document.body, { childList: true, subtree: true, characterData: true });
  }

  function stopObserver() {
    if (observer) observer.disconnect();
    observer = null;
    clearTimeout(flushTimer);
    flushTimer = 0;
    dirty.clear();
  }

  function unmask() {
    if (!document.body) return;
    unmasked = true;
    startHighlights();
    unmaskWithin(document.body);
    startObserver();
    updatePillLabel();
  }

  function maskAgain() {
    unmasked = false;
    stopObserver();
    for (const [node, rec] of restored) {
      if (!node.isConnected) continue;
      if (node.nodeValue === rec.after) {
        node.nodeValue = rec.before;
      } else {
        // The page changed this node after we restored it; swap values back to tokens.
        let value = node.nodeValue;
        for (const [token, original] of rec.applied) {
          value = value.split(original).join(token);
        }
        node.nodeValue = value;
      }
    }
    restored.clear();
    stopHighlights();
    updatePillLabel();
  }

  /* =====================================================================
   * 7. Paste interception
   * ===================================================================== */

  const TEXT_INPUT_TYPES = new Set(["", "text", "search", "url", "tel", "email"]);

  function getEditableTarget(event) {
    const path = typeof event.composedPath === "function" ? event.composedPath() : [];
    let el = path[0] || event.target;
    if (el && el.nodeType === Node.TEXT_NODE) el = el.parentElement;
    if (!el || el.nodeType !== Node.ELEMENT_NODE) return null;

    if (el instanceof HTMLTextAreaElement) {
      return el.readOnly || el.disabled ? null : { kind: "field", el };
    }
    if (el instanceof HTMLInputElement) {
      const type = (el.type || "").toLowerCase();
      if (el.readOnly || el.disabled || !TEXT_INPUT_TYPES.has(type)) return null; // never touch password fields
      return { kind: "field", el };
    }
    if (el.isContentEditable) return { kind: "editable", el };
    return null;
  }

  function insertIntoField(el, text) {
    const proto =
      el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value").set;
    let start = el.value.length;
    let end = el.value.length;
    try {
      start = el.selectionStart;
      end = el.selectionEnd;
    } catch (err) {
      /* input types without selection support: append */
    }
    setter.call(el, el.value.slice(0, start) + text + el.value.slice(end)); // native setter so React notices
    try {
      el.setSelectionRange(start + text.length, start + text.length);
    } catch (err) {
      /* ignore */
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  }

  function insertIntoEditable(host, text) {
    const sel = window.getSelection();
    if (!sel) return false;
    if (!sel.rangeCount || !host.contains(sel.anchorNode)) {
      const fresh = document.createRange();
      fresh.selectNodeContents(host);
      fresh.collapse(false);
      sel.removeAllRanges();
      sel.addRange(fresh);
    }
    const range = sel.getRangeAt(0);
    range.deleteContents();
    const node = document.createTextNode(text);
    range.insertNode(node);
    range.setStartAfter(node);
    range.collapse(true);
    sel.removeAllRanges();
    sel.addRange(range);
    host.dispatchEvent(
      new InputEvent("input", { bubbles: true, inputType: "insertFromPaste", data: text })
    );
    return true;
  }

  /** After an async deep scan the editor may have lost focus or been re-rendered. */
  function resolveInsertTarget(target) {
    if (target.el.isConnected !== false) {
      if (target.kind === "editable" && target.range) {
        const sel = window.getSelection();
        if (sel && (!sel.rangeCount || !target.el.contains(sel.anchorNode))) {
          try {
            target.el.focus();
            sel.removeAllRanges();
            sel.addRange(target.range);
          } catch (err) {
            /* fall through to the current selection */
          }
        }
      } else if (target.kind === "field" && document.activeElement !== target.el) {
        target.el.focus();
      }
      return target;
    }
    const active = document.activeElement;
    if (active instanceof HTMLTextAreaElement) return { kind: "field", el: active };
    if (active && active.isContentEditable) return { kind: "editable", el: active };
    return null;
  }

  function insertScrubbed(target, text) {
    // execCommand fires real beforeinput/input events, which is what ProseMirror,
    // Quill and React-controlled textareas listen to.
    let ok = false;
    try {
      ok = document.execCommand("insertText", false, text);
    } catch (err) {
      ok = false;
    }
    if (ok) return true;
    return target.kind === "field"
      ? insertIntoField(target.el, text)
      : insertIntoEditable(target.el, text);
  }

  function finishPaste(target, text, byType, aiCount, aiNote) {
    const live = resolveInsertTarget(target);
    if (!live) {
      showToast("🛡️ LocalShield could not insert the text. Paste again.", 4000);
      return;
    }
    insertScrubbed(live, text);
    persist();
    refreshPill();
    logEvent(byType);

    const total = sumCounts(byType);
    let message;
    if (total > 0) {
      message = "🛡️ LocalShield scrubbed " + total + " secret" + (total === 1 ? "" : "s") + " locally";
      if (aiCount > 0) message += " (" + aiCount + " by deep scan)";
    } else {
      message = "🛡️ Deep scan found nothing sensitive";
    }
    if (aiNote) message += ". " + aiNote;
    showToast(message, 4000);
  }

  function aiFailureNote(reason) {
    if (reason === "timeout") return "Deep scan timed out; pattern scan only.";
    return "Deep scan unavailable; pattern scan only.";
  }

  function onPaste(event) {
    try {
      if (!shieldActive() || !event.clipboardData) return;
      const target = getEditableTarget(event);
      if (!target) return;
      rememberUserInput(event.target);

      const original = event.clipboardData.getData("text/plain");
      if (!original) return;

      const first = scrub(original);
      const wantsDeepScan =
        ai.ready &&
        deepScanWanted() &&
        original.length >= AI_MIN_CHARS &&
        original.length <= AI_MAX_CHARS;

      if (first.count === 0 && !wantsDeepScan) return; // nothing to do: let the native paste run

      event.preventDefault();
      event.stopImmediatePropagation();

      if (!wantsDeepScan) {
        finishPaste(target, first.text, first.byType, 0, "");
        return;
      }

      if (target.kind === "editable") {
        const sel = window.getSelection();
        target.range = sel && sel.rangeCount ? sel.getRangeAt(0).cloneRange() : null;
      }
      showToast("🛡️ Deep scan running on this device…", 0);

      deepScan(first.text)
        .then((result) => {
          const byType = mergeCounts({}, first.byType);
          let text = first.text;
          let aiCount = 0;
          if (result.spans.length) {
            const second = scrub(text, result.spans);
            text = second.text;
            aiCount = second.count;
            mergeCounts(byType, second.byType);
          }
          finishPaste(target, text, byType, aiCount, result.ok ? "" : aiFailureNote(result.reason));
        })
        .catch(() => {
          // Never lose the paste: fall back to what the pattern scan produced.
          finishPaste(target, first.text, first.byType, 0, aiFailureNote("error"));
        });
    } catch (err) {
      console.error("[LocalShield] paste handler error:", err);
    }
  }

  /* =====================================================================
   * 7b. Scan typed text when it is sent (Enter key or the Send button)
   * Paste is scanned above; this closes the gap for text that was typed.
   * ===================================================================== */

  const SEND_SELECTORS = [
    'button[data-testid="send-button"]',
    'button[aria-label="Send message"]',
    'button[aria-label="Send prompt"]',
    'button[aria-label*="Send" i]',
    "button.send-button"
  ];
  let sendBypass = false;
  let lastComposer = null;

  function editingHost(target) {
    if (target.kind === "editable") {
      let el = target.el;
      while (el.parentElement && el.parentElement.isContentEditable) el = el.parentElement;
      return { kind: "editable", el };
    }
    return target;
  }

  function composerText(t) {
    return t.kind === "field" ? t.el.value : t.el.innerText || "";
  }

  function hasSecrets(t) {
    return collectMatches(composerText(t)).length > 0;
  }

  /** Replaces secrets in place, one text node at a time, so paragraphs and formatting survive. */
  function scrubComposer(t) {
    const byType = {};
    if (t.kind === "field") {
      const res = scrub(t.el.value);
      if (!res.count) return byType;
      t.el.focus();
      t.el.select();
      insertScrubbed(t, res.text);
      return mergeCounts(byType, res.byType);
    }
    const walker = document.createTreeWalker(t.el, NodeFilter.SHOW_TEXT);
    const nodes = [];
    let n;
    while ((n = walker.nextNode())) nodes.push(n);
    t.el.focus();
    for (let i = nodes.length - 1; i >= 0; i--) {
      const node = nodes[i];
      if (!node.isConnected || !node.nodeValue) continue;
      const res = scrub(node.nodeValue);
      if (!res.count) continue;
      const sel = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(node);
      sel.removeAllRanges();
      sel.addRange(range);
      insertScrubbed(t, res.text);
      mergeCounts(byType, res.byType);
    }
    return byType;
  }

  function findSendButton() {
    for (const sel of SEND_SELECTORS) {
      const b = document.querySelector(sel);
      if (b && !b.disabled) return b;
    }
    return null;
  }

  function releaseSend(btn) {
    sendBypass = true;
    try {
      if (btn) {
        btn.click();
      } else if (lastComposer && lastComposer.el.isConnected) {
        lastComposer.el.dispatchEvent(
          new KeyboardEvent("keydown", {
            key: "Enter",
            code: "Enter",
            keyCode: 13,
            which: 13,
            bubbles: true,
            cancelable: true
          })
        );
      }
    } finally {
      setTimeout(() => {
        sendBypass = false;
      }, 100);
    }
  }

  /** Returns true when the send was held back (and later released once scrubbed). */
  function protectBeforeSend(t, proceed) {
    const byType = scrubComposer(t);
    const total = sumCounts(byType);
    if (!total) {
      // A secret was found but could not be replaced in place: do not let it through.
      showToast("🛡️ LocalShield found a secret it could not replace. Paste it instead, or remove it before sending.", 6000);
      return;
    }
    persist();
    refreshPill();
    logEvent(byType);
    showToast("🛡️ LocalShield scrubbed " + total + " secret" + (total === 1 ? "" : "s") + " before sending", 3000);
    setTimeout(proceed, 200);
  }

  function onSendKey(event) {
    try {
      if (sendBypass || event.key !== "Enter" || event.shiftKey || event.isComposing) return;
      if (!shieldActive()) return;
      const found = getEditableTarget(event);
      if (!found) return;
      const target = editingHost(found);
      lastComposer = target;
      if (!hasSecrets(target)) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      protectBeforeSend(target, () => releaseSend(findSendButton()));
    } catch (err) {
      console.error("[LocalShield] send handler error:", err);
    }
  }

  function onSendClick(event) {
    try {
      if (sendBypass || !event.isTrusted || !shieldActive()) return;
      const btn = event.target && event.target.closest ? event.target.closest("button") : null;
      if (!btn || !SEND_SELECTORS.some((sel) => btn.matches(sel))) return;
      const target = lastComposer && lastComposer.el.isConnected ? lastComposer : null;
      if (!target || !hasSecrets(target)) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      protectBeforeSend(target, () => releaseSend(btn));
    } catch (err) {
      console.error("[LocalShield] send click handler error:", err);
    }
  }

  document.addEventListener(
    "focusin",
    (event) => {
      const found = getEditableTarget(event);
      if (found) lastComposer = editingHost(found);
    },
    true
  );
  document.addEventListener("keydown", onSendKey, true);
  document.addEventListener("click", onSendClick, true);

  /* =====================================================================
   * 8. Boot
   * ===================================================================== */

  document.addEventListener("paste", onPaste, true);

  try {
    chrome.storage.onChanged.addListener(onStorageChanged);
    chrome.storage.local
      .get(STORAGE_DEFAULTS)
      .then((items) => {
        applyStored(items, false);
        return loadManaged();
      })
      .then(refreshAiStatus)
      .catch(() => {});
  } catch (err) {
    /* storage unavailable: defaults stay in effect (shield on, empty vault) */
  }
})();
