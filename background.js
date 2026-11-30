/*
 * LocalShield service worker. Relays deep-scan requests from the content script
 * to the offscreen page, where the on-device model (Gemini Nano) runs.
 * Nothing leaves the browser.
 */
const OFFSCREEN_URL = "offscreen.html";
let creating = null;

async function ensureOffscreen() {
  const existing = await chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] });
  if (existing.length) return;
  if (!creating) {
    creating = chrome.offscreen
      .createDocument({
        url: OFFSCREEN_URL,
        reasons: ["DOM_PARSER"],
        justification: "Run the on-device language model for LocalShield deep scan."
      })
      .finally(() => {
        creating = null;
      });
  }
  await creating;
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || msg.type !== "ls:ai" || sender.id !== chrome.runtime.id) return;
  (async () => {
    try {
      await ensureOffscreen();
      const res = await chrome.runtime.sendMessage({
        target: "offscreen",
        op: msg.op,
        text: msg.text
      });
      sendResponse(res || { ok: false, reason: "unavailable" });
    } catch (err) {
      sendResponse({ ok: false, reason: "unavailable" });
    }
  })();
  return true;
});
