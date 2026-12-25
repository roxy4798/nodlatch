import { saveByokConfig, loadByokConfig, clearByokConfig, describeByokEndpoint, FREE_BYOK_PRESETS } from "./runtime.js";
export function initByokUi({ $, keyStatusEl, statusEl }) {
function keyChecklistComplete() {
  return ["#key-check-limited", "#key-check-origin", "#key-check-revoke"].every(selector => $(selector)?.checked);
}
// A link alone must never pre-allow a custom origin or prefill an
// endpoint: only the visitor's own "Allow this origin" click in this
// tab (recorded in sessionStorage) counts as intent. After reload the
// query parameters are stripped from the address bar so the widened
// CSP link cannot be reshared, while the confirmed origin stays in
// page memory for this page load only.
let cspConfirmedCustomOrigin = "";
function customOriginAllowedByCsp(origin) {
  return cspConfirmedCustomOrigin === origin;
}
function updateSaveKeyState() {
  const button = $("#save-key"); if (!button) return;
  const info = describeByokEndpoint({ baseUrl: $("#router-url").value });
  const typed = $("#custom-origin-confirm")?.value.trim() || "";
  const customReady = !info.blocked && (!info.custom || (typed === info.origin && customOriginAllowedByCsp(info.origin)));
  button.disabled = !($("#api-key").value.trim() && keyChecklistComplete() && customReady);
  button.textContent = $("#key-storage-mode")?.value === "tab" ? "Save in this tab" : "Save in memory only";
}
function refreshEndpointWarning() {
  const el = $("#endpoint-warning"); if (!el) return;
  const info = describeByokEndpoint({ baseUrl: $("#router-url").value });
  el.textContent = info.custom && !customOriginAllowedByCsp(info.origin)
    ? `${info.warning} This origin is not in the page CSP allowlist yet. Type it exactly, then use “Allow this origin in CSP and reload” before pasting a key.`
    : info.warning;
  el.dataset.custom = info.custom ? "true" : "false";
  const wrap = $("#custom-origin-confirm-wrap"); if (wrap) wrap.hidden = !info.custom || info.blocked;
  const actions = $("#custom-origin-actions"); if (actions) actions.hidden = !info.custom || info.blocked;
  updateSaveKeyState();
}
function applyProviderPreset(id) {
  const preset = FREE_BYOK_PRESETS.find(item => item.id === id) || FREE_BYOK_PRESETS.at(-1);
  $("#provider-preset").value = preset.id;
  $("#router-url").value = preset.baseUrl;
  $("#model-name").value = preset.model;
  $("#provider-note").textContent = preset.note;
  const custom = $("#byok-custom"); if (custom) custom.open = preset.id === "custom";
  $("#custom-origin-confirm").value = "";
  $("#key-check-origin").checked = false;
  refreshEndpointWarning();
}
function syncProviderPreset() {
  const baseUrl = $("#router-url").value.trim();
  const model = $("#model-name").value.trim();
  const preset = FREE_BYOK_PRESETS.find(item => item.id !== "custom" && item.baseUrl === baseUrl && item.model === model);
  $("#provider-preset").value = preset?.id || "custom";
  $("#provider-note").textContent = (preset || FREE_BYOK_PRESETS.at(-1)).note;
  const custom = $("#byok-custom"); if (custom && !preset) custom.open = true;
  refreshEndpointWarning();
}
$("#provider-preset").addEventListener("change", event => applyProviderPreset(event.currentTarget.value));
["#router-url", "#model-name"].forEach(selector => $(selector).addEventListener("input", () => { $("#key-check-origin").checked = false; syncProviderPreset(); }));
["#api-key", "#custom-origin-confirm"].forEach(selector => $(selector).addEventListener("input", updateSaveKeyState));
["#key-check-limited", "#key-check-origin", "#key-check-revoke", "#key-storage-mode", "#key-auto-clear"].forEach(selector => $(selector).addEventListener("change", updateSaveKeyState));
$("#allow-custom-origin").addEventListener("click", () => {
  const info = describeByokEndpoint({ baseUrl: $("#router-url").value });
  const typed = $("#custom-origin-confirm").value.trim();
  if (info.blocked || !info.custom || typed !== info.origin) {
    keyStatusEl.textContent = `Type the exact custom origin ${info.origin || "shown above"} first. Nothing was saved or sent.`;
    return;
  }
  try { sessionStorage.setItem("nodlatch:custom-origin-intent", JSON.stringify({ origin: info.origin, router: $("#router-url").value.trim(), model: $("#model-name").value.trim() })); } catch { /* intent cannot persist; reload will fail closed */ }
  // Bind the middleware CSP widening to this click: a short-lived
  // SameSite=Strict cookie a cross-site link cannot plant. Router and
  // model stay in sessionStorage, never in the URL/history/logs.
  try { document.cookie = `nodlatch_custom_origin_intent=${encodeURIComponent(info.origin)}; Max-Age=120; Path=/; Secure; SameSite=Strict`; } catch { /* reload will fail closed */ }
  const next = new URL(location.href);
  next.searchParams.set("connect_origin", info.origin);
  next.searchParams.delete("router_url");
  next.searchParams.delete("model");
  next.hash = "ask";
  location.assign(next.toString());
});
try {
  const params = new URLSearchParams(location.search);
  const connectOrigin = params.get("connect_origin") || "";
  const queryRouterParam = params.get("router_url") || "";
  const queryModelParam = params.get("model") || "";
  if (connectOrigin || queryRouterParam || queryModelParam) {
    let intent = null;
    try { intent = JSON.parse(sessionStorage.getItem("nodlatch:custom-origin-intent") || "null"); sessionStorage.removeItem("nodlatch:custom-origin-intent"); } catch { /* fail closed below */ }
    const queryRouter = intent?.router || "";
    const queryModel = intent?.model || "";
    const info = queryRouter ? describeByokEndpoint({ baseUrl: queryRouter }) : null;
    if (!queryRouterParam && !queryModelParam && intent?.origin && intent.origin === connectOrigin && info?.custom && info.origin === connectOrigin) {
      cspConfirmedCustomOrigin = connectOrigin;
      $("#router-url").value = queryRouter;
      $("#model-name").value = queryModel;
      document.querySelector(".advanced-byok").open = true;
      $("#byok-custom").open = true;
      syncProviderPreset();
      keyStatusEl.textContent = `CSP now allows only the custom origin you confirmed: ${connectOrigin}. Paste a limited free key, type that exact origin again, and complete the checklist.`;
    } else {
      // Link-preset endpoint: never prefill, never open BYOK, never
      // treat the widened CSP as visitor intent.
      keyStatusEl.textContent = "A link tried to preset a custom model endpoint. It was ignored: nothing was prefilled, saved, or sent. Only use a custom origin you typed and confirmed yourself on this page.";
    }
    const clean = new URL(location.href);
    clean.searchParams.delete("connect_origin");
    clean.searchParams.delete("router_url");
    clean.searchParams.delete("model");
    history.replaceState(null, "", clean.toString());
  }
  const savedByok = loadByokConfig();
  if (savedByok) {
    $("#router-url").value = savedByok.baseUrl;
    $("#model-name").value = savedByok.model;
    if ($("#key-auto-clear")) $("#key-auto-clear").value = savedByok.autoClear || "after-call";
    if ($("#key-storage-mode")) $("#key-storage-mode").value = savedByok.storageMode || "memory";
    if (savedByok.confirmedOrigin) $("#custom-origin-confirm").value = savedByok.confirmedOrigin;
    syncProviderPreset();
    const savedEndpoint = describeByokEndpoint({ baseUrl: savedByok.baseUrl });
    keyStatusEl.textContent = `A key is saved ${savedByok.storageMode === "tab" ? "for this tab session" : "in page memory only"}. It will be sent only to ${savedByok.origin}. Auto-clear: ${savedByok.autoClear || "after-call"}.${savedEndpoint.custom && !customOriginAllowedByCsp(savedByok.origin) ? " This custom origin is not in the current page CSP allowlist; clear the key, type the exact origin, and use “Allow this origin in CSP and reload” before using it." : ""}`;
  }
} catch { /* session storage unavailable; local checks still work */ }

$("#save-key").addEventListener("click", () => {
  const key = $("#api-key").value.trim();
  if (!key) {
    keyStatusEl.textContent = "Paste a key first, or close this and keep using the local checks above.";
    return;
  }
  if (!keyChecklistComplete()) {
    keyStatusEl.textContent = "Complete the key safety checklist first. Nothing was saved or sent.";
    return;
  }
  try {
    const endpoint = describeByokEndpoint({ baseUrl: $("#router-url").value.trim() });
    if (endpoint.custom && !customOriginAllowedByCsp(endpoint.origin)) {
      keyStatusEl.textContent = `Custom origin ${endpoint.origin} is not in this page CSP allowlist yet. Type it exactly and use “Allow this origin in CSP and reload” before pasting a key. Nothing was saved or sent.`;
      return;
    }
    const saved = saveByokConfig({ apiKey: key, baseUrl: $("#router-url").value.trim(), model: $("#model-name").value.trim(), autoClear: $("#key-auto-clear")?.value || "after-call", storageMode: $("#key-storage-mode")?.value || "memory", confirmedOrigin: $("#custom-origin-confirm")?.value.trim() || "" });
    $("#api-key").value = "";
    refreshEndpointWarning();
    keyStatusEl.textContent = `${endpoint.custom ? "Custom endpoint saved. " : ""}Key saved ${saved.storageMode === "tab" ? "for this tab session" : "in page memory only"}. It will be sent only to ${saved.origin} for model ${saved.model}. Auto-clear: ${saved.autoClear}.`;
    statusEl.textContent = "Your model is connected. Ask me anything above; I will remember our conversation. Orders still need your exact yes.";
  } catch (error) {
    keyStatusEl.textContent = `${error.message} Key not saved.`;
  }
});

function clearKeyNow(message = "Key cleared now. The local checks above are unaffected.") {
  try { clearByokConfig(); } catch { /* storage unavailable; nothing persisted */ }
  $("#api-key").value = "";
  updateSaveKeyState();
  keyStatusEl.textContent = message;
}
$("#clear-key").addEventListener("click", () => clearKeyNow());
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) return;
  try {
    const saved = loadByokConfig();
    if (saved?.apiKey && saved.autoClear === "tab-hidden") {
      clearKeyNow("Key auto-cleared because this tab was hidden. Paste a limited free key again only if needed.");
    }
  } catch { /* storage unavailable */ }
});
refreshEndpointWarning();
}
