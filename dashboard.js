(() => {
  "use strict";
  const S = globalThis.LocalShieldShared;
  const $ = (id) => document.getElementById(id);
  const D = { enabled: true, importedPolicy: null, events: [], blockedCount: 0, vault: {} };
  let last = null;

  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
  const flash = (t) => { $("msg").textContent = t; setTimeout(() => ($("msg").textContent = ""), 3000); };

  function hbars(box, rows, empty) {
    box.replaceChildren();
    if (!rows.length) return box.appendChild(el("div", "muted", empty));
    const max = Math.max(1, ...rows.map((r) => r.count));
    for (const r of rows) {
      const track = el("div", "track"), fill = el("div", "fill");
      fill.style.width = Math.max(4, Math.round((r.count / max) * 100)) + "%";
      track.appendChild(fill);
      const row = el("div", "hrow");
      row.append(el("span", "hl", r.label), track, el("span", "hv", String(r.count)));
      box.appendChild(row);
    }
  }

  async function render() {
    const local = await chrome.storage.local.get(D);
    let managed = null;
    try { managed = S.sanitizePolicy(await chrome.storage.managed.get(null), true); } catch (e) {}
    const imported = S.sanitizePolicy(local.importedPolicy, false);
    const now = Date.now();
    const report = S.buildReport(local.events, now);
    last = { report, now };
    const vault = local.vault && typeof local.vault === "object" ? local.vault : {};
    const tokens = Object.keys(vault);
    const on = S.shieldActive(local.enabled, managed);
    const crit = report.byType.filter((e) => S.CRITICAL_TYPES.includes(e.type)).reduce((a, e) => a + e.count, 0);
    const h = S.headline(report);

    $("dot").className = "dot" + (on ? "" : " off");
    $("state").textContent = on ? "Shield on" : "Shield paused";
    $("headline").textContent = h.title;
    $("detail").textContent = h.detail || "Paste or send a message with an email, card or key to see it here.";
    $("sAll").textContent = Math.max(local.blockedCount || 0, report.total);
    $("sWeek").textContent = report.total;
    $("sCrit").textContent = crit;
    $("sVault").textContent = tokens.length;

    $("chart").replaceChildren();
    for (const d of report.days) {
      const col = el("div", "col"), bar = el("div", "bar");
      col.title = d.label + ": " + d.count;
      bar.style.height = Math.round((d.count / report.peak) * 100) + "%";
      col.append(el("span", "", String(d.count)), bar, el("span", "", d.label));
      $("chart").appendChild(col);
    }
    hbars($("types"), report.byType.map((e) => ({ label: S.TYPE_LABELS[e.type], count: e.count })), "Nothing yet.");
    hbars($("sites"), report.sites.map((s) => ({ label: s.site, count: s.count })), "Nothing yet.");

    $("recent").replaceChildren();
    if (!report.recent.length) $("recent").appendChild(el("li", "muted", "No activity yet."));
    for (const ev of report.recent) {
      const li = el("li");
      const left = el("span"); left.append(el("strong", "", ev.site || "unknown"), el("span", "muted", "  " + S.describeEvent(ev)));
      li.append(left, el("span", "muted small", S.relativeTime(ev.t, now)));
      $("recent").appendChild(li);
    }

    $("vault").replaceChildren();
    tokens.sort((a, b) => { const x = S.parseToken(a), y = S.parseToken(b); return x.type.localeCompare(y.type) || x.n - y.n; });
    if (!tokens.length) { const tr = el("tr"); const td = el("td", "muted", "Nothing stored."); td.colSpan = 3; tr.appendChild(td); $("vault").appendChild(tr); }
    for (const t of tokens.slice(0, 100)) {
      const v = vault[t];
      if (!v || typeof v.value !== "string") continue;
      const tr = el("tr");
      const c = el("td"); c.appendChild(el("code", "", t));
      tr.append(c, el("td", "", S.TYPE_LABELS[v.type] || v.type), el("td", "muted", S.maskPreview(v.type, v.value)));
      $("vault").appendChild(tr);
    }
    $("policy").textContent = managed && managed.orgName ? "Managed by " + managed.orgName
      : imported ? (imported.orgName || "Imported policy") + ": " + imported.orgBlocklist.length + " words" : "No company policy.";
  }

  $("copy").addEventListener("click", async () => { await navigator.clipboard.writeText(S.reportToText(last.report, last.now)); flash("Report copied. It has counts only, never the secrets."); });
  $("clearVault").addEventListener("click", async () => { await chrome.storage.local.set({ vault: {}, counters: {} }); flash("Stored values cleared."); });
  $("clearHistory").addEventListener("click", async () => { await chrome.storage.local.set({ events: [] }); flash("History cleared."); });
  $("import").addEventListener("click", () => $("file").click());
  $("file").addEventListener("change", async (e) => {
    const f = e.target.files[0];
    if (!f) return;
    try {
      const p = S.sanitizePolicy(JSON.parse(await f.text()), false);
      if (!p) throw new Error("bad");
      await chrome.storage.local.set({ importedPolicy: p, aiCheck: Date.now() });
      flash("Policy imported.");
    } catch (err) { flash("Not a valid policy file."); }
    e.target.value = "";
  });
  $("removePolicy").addEventListener("click", async () => { await chrome.storage.local.remove("importedPolicy"); await chrome.storage.local.set({ aiCheck: Date.now() }); });

  chrome.storage.onChanged.addListener(render);
  render();
})();
