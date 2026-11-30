(() => {
  "use strict";
  const S = globalThis.LocalShieldShared;
  const $ = (id) => document.getElementById(id);
  const D = { enabled: true, blocklist: [], importedPolicy: null, aiEnabled: false, events: [], blockedCount: 0 };

  function flash(t) { $("msg").textContent = t; setTimeout(() => ($("msg").textContent = ""), 2500); }

  async function aiNote(wanted) {
    if (!wanted) return "";
    try {
      const r = await chrome.runtime.sendMessage({ type: "ls:ai", op: "status" });
      if (r && r.status === "available") return "Ready. Runs on this device.";
      if (r && (r.status === "downloadable" || r.status === "downloading")) return "On-device model not downloaded yet. Pattern scan still works.";
    } catch (e) {}
    return "Not available in this browser. Pattern scan still works.";
  }

  async function render() {
    const local = await chrome.storage.local.get(D);
    let managed = null;
    try { managed = S.sanitizePolicy(await chrome.storage.managed.get(null), true); } catch (e) {}
    const imported = S.sanitizePolicy(local.importedPolicy, false);
    const deep = S.deepScanPolicy(local.aiEnabled, imported, managed);
    const on = S.shieldActive(local.enabled, managed);
    const report = S.buildReport(local.events, Date.now());

    $("org").textContent = managed && managed.orgName ? "Managed by " + managed.orgName : "";
    $("dot").className = "dot" + (on ? "" : " off");
    $("state").textContent = on ? "Protecting" : "Paused";
    $("enabled").checked = on;
    $("enabled").disabled = !!(managed && managed.enforceShield);
    $("deep").checked = deep.wanted;
    $("deep").disabled = deep.locked;
    if (document.activeElement !== $("words")) $("words").value = (local.blocklist || []).join("\n");

    $("hero").textContent = Math.max(local.blockedCount || 0, report.total);
    $("sub").textContent = report.total + " in the last 7 days";
    $("cols").replaceChildren();
    for (const d of report.days) {
      const col = document.createElement("div"); col.className = "col"; col.title = d.label + ": " + d.count;
      const bar = document.createElement("div"); bar.className = "bar"; bar.style.height = Math.round((d.count / report.peak) * 100) + "%";
      const lab = document.createElement("span"); lab.textContent = d.label;
      col.append(bar, lab); $("cols").appendChild(col);
    }
    $("deepNote").textContent = (deep.locked ? "Set by " + deep.source + " policy. " : "") + (await aiNote(deep.wanted));
  }

  $("enabled").addEventListener("change", (e) => chrome.storage.local.set({ enabled: e.target.checked }));
  $("deep").addEventListener("change", (e) => chrome.storage.local.set({ aiEnabled: e.target.checked, aiCheck: Date.now() }));
  $("save").addEventListener("click", async () => {
    const words = S.sanitizeList($("words").value.split("\n"));
    await chrome.storage.local.set({ blocklist: words });
    $("words").value = words.join("\n");
    flash("Saved " + words.length);
  });
  $("open").addEventListener("click", () => { chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") }); window.close(); });
  chrome.storage.onChanged.addListener(render);
  render();
})();
