/*
 * LocalShield shared helpers. Loaded before content.js, popup.js, demo.js and offscreen.js.
 * Pure functions only: no DOM, no storage, no network.
 */
(() => {
  "use strict";

  if (globalThis.LocalShieldShared) return;

  const TOKEN_TYPES = [
    "EMAIL", "API_KEY", "CARD", "PHONE", "CUSTOM",
    "PERSON", "ORG", "ADDRESS", "ID", "SENSITIVE"
  ];
  const AI_TYPES = ["PERSON", "ORG", "ADDRESS", "ID", "SENSITIVE"];
  const CRITICAL_TYPES = ["API_KEY", "CARD"];

  const NOUNS = {
    EMAIL: ["email", "emails"],
    API_KEY: ["API key or secret", "API keys or secrets"],
    CARD: ["card number", "card numbers"],
    PHONE: ["phone number", "phone numbers"],
    CUSTOM: ["blocklisted word", "blocklisted words"],
    PERSON: ["name", "names"],
    ORG: ["organisation", "organisations"],
    ADDRESS: ["address", "addresses"],
    ID: ["ID", "IDs"],
    SENSITIVE: ["sensitive detail", "sensitive details"]
  };

  const TYPE_LABELS = {
    EMAIL: "Emails",
    API_KEY: "API keys & secrets",
    CARD: "Card numbers",
    PHONE: "Phone numbers",
    CUSTOM: "Blocklist words",
    PERSON: "Names",
    ORG: "Organisations",
    ADDRESS: "Addresses",
    ID: "IDs",
    SENSITIVE: "Sensitive details"
  };

  const MAX_WORD_LEN = 64;
  const MAX_WORDS = 200;

  /* ---------- lists and policy ---------- */

  function sanitizeList(list) {
    if (!Array.isArray(list)) return [];
    const seen = new Set();
    const out = [];
    for (const raw of list) {
      if (typeof raw !== "string") continue;
      const word = raw.trim().replace(/\s+/g, " ");
      if (word.length < 2 || word.length > MAX_WORD_LEN) continue;
      const key = word.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(word);
      if (out.length >= MAX_WORDS) break;
    }
    return out;
  }

  /**
   * Validates a policy object. `trusted` is true only for Chrome managed storage
   * (pushed by an IT admin). Imported policies can never enforce anything,
   * because the person importing them can also remove them.
   */
  function sanitizePolicy(p, trusted) {
    if (!p || typeof p !== "object" || Array.isArray(p)) return null;
    const known = ["orgName", "orgBlocklist", "enforceShield", "deepScan"];
    if (!known.some((k) => k in p)) return null;
    return {
      orgName: typeof p.orgName === "string" ? p.orgName.trim().slice(0, 60) : "",
      orgBlocklist: sanitizeList(p.orgBlocklist),
      enforceShield: !!trusted && p.enforceShield === true,
      deepScan: ["user", "on", "off"].includes(p.deepScan) ? p.deepScan : "user"
    };
  }

  /** Union of managed, imported and personal words. Earlier sources win the label. */
  function effectiveBlocklist(user, imported, managed) {
    const seen = new Map();
    const add = (list, source) => {
      for (const word of sanitizeList(list)) {
        const key = word.toLowerCase();
        if (!seen.has(key)) seen.set(key, { word, source });
      }
    };
    add(managed && managed.orgBlocklist, "managed");
    add(imported && imported.orgBlocklist, "imported");
    add(user, "you");
    return Array.from(seen.values());
  }

  function shieldActive(enabled, managed) {
    return !!(managed && managed.enforceShield) || enabled !== false;
  }

  function deepScanPolicy(aiEnabled, imported, managed) {
    const m = managed && managed.deepScan;
    const i = imported && imported.deepScan;
    if (m === "on" || m === "off") return { wanted: m === "on", locked: true, source: "managed" };
    if (i === "on" || i === "off") return { wanted: i === "on", locked: true, source: "imported" };
    return { wanted: !!aiEnabled, locked: false, source: "you" };
  }

  /* ---------- tokens and previews ---------- */

  function parseToken(token) {
    const m = /^\[([A-Z_]+)_(\d+)\]$/.exec(token);
    return m ? { type: m[1], n: parseInt(m[2], 10) } : { type: "", n: 0 };
  }

  function maskPreview(type, value) {
    switch (type) {
      case "EMAIL": {
        const at = value.lastIndexOf("@");
        return at < 1 ? "***" : value[0] + "***" + value.slice(at);
      }
      case "CARD": {
        const digits = value.replace(/\D/g, "");
        return "**** **** **** " + digits.slice(-4);
      }
      case "PHONE": {
        let hide = (value.match(/\d/g) || []).length - 4;
        return value.replace(/\d/g, (d) => (hide-- > 0 ? "*" : d));
      }
      case "API_KEY":
        return value.length <= 10 ? "********" : value.slice(0, 4) + "********" + value.slice(-2);
      default:
        return value.length <= 2 ? "**" : value[0] + "***" + value.slice(-1);
    }
  }

  /* ---------- leak report ---------- */

  function plural(type, n) {
    const words = NOUNS[type] || [type, type];
    return n + " " + (n === 1 ? words[0] : words[1]);
  }

  function joinNatural(parts) {
    if (parts.length <= 1) return parts.join("");
    return parts.slice(0, -1).join(", ") + " and " + parts[parts.length - 1];
  }

  function sortTypes(entries) {
    return entries.slice().sort((a, b) => {
      const ca = CRITICAL_TYPES.includes(a.type) ? 0 : 1;
      const cb = CRITICAL_TYPES.includes(b.type) ? 0 : 1;
      return ca - cb || b.count - a.count;
    });
  }

  function buildReport(events, now) {
    const list = Array.isArray(events)
      ? events.filter((e) => e && typeof e.t === "number" && e.t <= now + 60000)
      : [];

    const today = new Date(now);
    today.setHours(0, 0, 0, 0);
    const days = [];
    for (let i = 6; i >= 0; i--) {
      const start = new Date(today);
      start.setDate(start.getDate() - i);
      const end = new Date(start);
      end.setDate(end.getDate() + 1);
      days.push({
        start: start.getTime(),
        end: end.getTime(),
        label: start.toLocaleDateString(undefined, { weekday: "short" }),
        count: 0
      });
    }

    const windowStart = days[0].start;
    const typeTotals = {};
    const siteTotals = {};
    let total = 0;

    for (const ev of list) {
      if (ev.t < windowStart) continue;
      const n = Number(ev.n) || 0;
      if (n <= 0) continue;
      total += n;
      for (const d of days) {
        if (ev.t >= d.start && ev.t < d.end) {
          d.count += n;
          break;
        }
      }
      for (const type of Object.keys(ev.types || {})) {
        if (!TOKEN_TYPES.includes(type)) continue;
        typeTotals[type] = (typeTotals[type] || 0) + (Number(ev.types[type]) || 0);
      }
      const site = typeof ev.site === "string" && ev.site ? ev.site.slice(0, 80) : "unknown";
      siteTotals[site] = (siteTotals[site] || 0) + n;
    }

    const byType = sortTypes(
      Object.keys(typeTotals).map((type) => ({ type, count: typeTotals[type] }))
    );
    const sites = Object.keys(siteTotals)
      .map((site) => ({ site, count: siteTotals[site] }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);
    const recent = list
      .filter((e) => e.t >= windowStart && Number(e.n) > 0)
      .sort((a, b) => b.t - a.t)
      .slice(0, 8);

    return { total, days, byType, sites, recent, peak: Math.max(1, ...days.map((d) => d.count)) };
  }

  function headline(report) {
    if (!report.total) {
      return { title: "Nothing blocked in the last 7 days", detail: "" };
    }
    const title =
      report.total + (report.total === 1 ? " secret" : " secrets") + " blocked in the last 7 days";
    const parts = report.byType.slice(0, 3).map((e) => plural(e.type, e.count));
    return { title, detail: "Including " + joinNatural(parts) + "." };
  }

  function relativeTime(t, now) {
    const s = Math.max(0, Math.round((now - t) / 1000));
    if (s < 60) return "just now";
    if (s < 3600) return Math.floor(s / 60) + " min ago";
    if (s < 86400) return Math.floor(s / 3600) + " h ago";
    return Math.floor(s / 86400) + " d ago";
  }

  function describeEvent(ev) {
    const entries = sortTypes(
      Object.keys(ev.types || {})
        .filter((type) => TOKEN_TYPES.includes(type))
        .map((type) => ({ type, count: Number(ev.types[type]) || 0 }))
    ).filter((e) => e.count > 0);
    return joinNatural(entries.map((e) => plural(e.type, e.count)));
  }

  function reportToText(report, now) {
    const h = headline(report);
    const lines = ["LocalShield leak report", h.title + (h.detail ? ". " + h.detail : "")];
    if (report.byType.length) {
      lines.push("", "By type:");
      for (const e of report.byType) lines.push("  " + TYPE_LABELS[e.type] + ": " + e.count);
    }
    if (report.sites.length) {
      lines.push("", "By site:");
      for (const s of report.sites) lines.push("  " + s.site + ": " + s.count);
    }
    lines.push("", "Per day:");
    for (const d of report.days) lines.push("  " + d.label + ": " + d.count);
    lines.push("", "Counts only. LocalShield never records the secrets themselves.");
    return lines.join("\n");
  }

  globalThis.LocalShieldShared = Object.freeze({
    TOKEN_TYPES,
    AI_TYPES,
    CRITICAL_TYPES,
    NOUNS,
    TYPE_LABELS,
    sanitizeList,
    sanitizePolicy,
    effectiveBlocklist,
    shieldActive,
    deepScanPolicy,
    parseToken,
    maskPreview,
    buildReport,
    headline,
    relativeTime,
    describeEvent,
    reportToText
  });
})();
