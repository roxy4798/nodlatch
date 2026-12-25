import { validateAgainstSchema, validateManifestDocument, validatePublicHttpsUrl } from "./schema-guard.js";
import { verifySignedManifest } from "./trust-gate.js";
// View toggle, manifest preview, WebMCP tools and tabs. Split from
// app.js so each deployed file stays reviewable on its own.
export function initViewUi(fetchWithTimeout, updateShopTotal, gate) {
(() => {
  const plain = document.querySelector("#view-plain");
  const tech = document.querySelector("#view-technical");
  const setView = (view) => {
    document.body.dataset.view = view;
    plain?.setAttribute("aria-pressed", String(view === "plain"));
    tech?.setAttribute("aria-pressed", String(view === "technical"));
  };
  plain?.addEventListener("click", () => setView("plain"));
  tech?.addEventListener("click", () => setView("technical"));
  document.querySelectorAll(".agent-view-link").forEach((l) => l.addEventListener("click", () => { setView("technical"); const av=document.querySelector("#agent-view"); if(av) av.open=true; }));
  setView(location.hash === "#agent-view" ? "technical" : "plain");
  // Role modes (Bos UI critique): one page, three clear jobs. Buyer is
  // the first visit; security and developer tools stay in the DOM but
  // out of the buyer's way. Deep links open the matching role.
  const roleButtons = [...document.querySelectorAll("[data-role]")];
  const focusStatus = document.querySelector("#focus-status");
  const roleCopy = {
    buyer: "Buyer demo: sample order, proof steps, chat. Other tools tucked away.",
    security: "Security tests: guided proof, Harbor read-only example, attack simulations, checks and records. Developer code stays tucked away.",
    developer: "Developer: MCP, manifest, keys, code and safety limits. The guided buyer proof is tucked away."
  };
  const closeStateTools = () => {
    const tools = document.querySelector("#state-tools");
    if (tools) { tools.open = false; delete tools.dataset.openReason; }
    document.querySelectorAll(".state-subfold").forEach((fold) => { fold.open = false; });
  };
  const setRole = (role) => {
    // Move/recover starts closed in Buyer, Security and Developer alike.
    // A deep link reveal below may reopen it; a role switch never does.
    closeStateTools();
    document.body.dataset.role = role;
    document.body.dataset.focus = role === "buyer" ? "simple" : "everything";
    roleButtons.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.role === role)));
    if (focusStatus) focusStatus.textContent = roleCopy[role];
  };
  const roleForHash = (hash) => {
    if (hash === "#agent-view") return "developer";
    if (["#more", "#record", "#trust-gate", "#conformance", "#registry", "#how"].includes(hash)) return "security";
    return "buyer";
  };
  const revealHash = () => {
    const role = roleForHash(location.hash);
    setRole(role);
    if (location.hash === "#agent-view") document.querySelector("#agent-view")?.setAttribute("open", "");
    if (["#more", "#record", "#trust-gate", "#conformance", "#registry"].includes(location.hash))
      document.querySelector("#more")?.setAttribute("open", "");
    // A deep link into a closed fold opens that fold and every ancestor
    // fold, so catalog/standing/move/reconcile links never land hidden.
    let node = location.hash ? document.querySelector(location.hash) : null;
    while (node) { if (node.tagName === "DETAILS") node.open = true; node = node.parentElement; }
  };
  roleButtons.forEach((b) => b.addEventListener("click", () => {
    setRole(b.dataset.role);
    const target = { buyer: "#shop-demo", security: "#guided-check", developer: "#agent-view" }[b.dataset.role];
    document.querySelector(target)?.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    if (b.dataset.role === "developer") document.querySelector("#agent-view")?.setAttribute("open", "");
  }));
  document.querySelectorAll("[data-role-link]").forEach((l) =>
    l.addEventListener("click", () => setRole(l.dataset.roleLink)));
  document.querySelectorAll('a[href="#more"]').forEach((l) =>
    l.addEventListener("click", () => { setRole("security"); document.querySelector("#more")?.setAttribute("open", ""); }));
  addEventListener("hashchange", revealHash);
  addEventListener("pageshow", () => {
    // Browsers may restore an open <details> from cache/history. Default
    // is closed again unless this URL is an explicit Move deep link.
    if (!["#state-tools", "#state-send", "#state-import", "#state-recover", "#reconcile-wizard"].includes(location.hash)
      && !location.hash.includes("move=") && !location.hash.includes("NLCTX2."))
      closeStateTools();
  });
  revealHash();
  const preview = document.querySelector("#agent-preview");
  const previewStatus = document.querySelector("#agent-preview-status");
  if (preview) {
    // Stale-while-revalidate: a verified snapshot is already in the HTML
    // at first paint, labelled Ready while syncing quietly. Live refresh
    // is bounded to 3 seconds; only a real failure becomes Offline.
    fetchWithTimeout("./agent-manifest.json", { headers: { accept: "application/json" } }, 3000)
      .then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
      .then((m) => {
        if (previewStatus) {
          previewStatus.dataset.state = "verified";
          previewStatus.textContent = "✓ Verified · live sync active — live manifest refreshed within 3 seconds.";
        }
        const net = Array.isArray(m.networks) ? m.networks[0] : null;
        preview.textContent = JSON.stringify({
          name: m.name || net?.name || "Nodlatch",
          front_man: net?.front_man || null,
          networks: Array.isArray(m.networks) ? m.networks.length : 0,
          peer_policy: m.peer_policy || null,
          allowed_peers: m.allowed_peers || [],
          mcp_endpoint: m.agent_mcp?.endpoint || null,
          full_manifest: "agent-manifest.json"
        }, null, 2);
      })
      .catch(() => {
        if (previewStatus) {
          previewStatus.dataset.state = "offline";
          previewStatus.textContent = "◇ Offline snapshot — live refresh unavailable within 3 seconds; verified snapshot remains above.";
        }
      });
  }

  const validatorRun = document.querySelector("#manifest-validator-run");
  validatorRun?.addEventListener("click", async () => {
    const input = document.querySelector("#manifest-validator-url");
    const status = document.querySelector("#manifest-validator-status");
    const list = document.querySelector("#manifest-validator-results");
    const checked = validatePublicHttpsUrl(input?.value || "");
    list.innerHTML = "";
    if (!checked.ok) {
      status.dataset.state = "offline";
      status.textContent = `✕ Blocked before fetch — ${checked.reason}`;
      return;
    }
    validatorRun.disabled = true;
    status.dataset.state = "ready";
    status.textContent = "● Ready · verifying the public manifest with a 3-second limit.";
    try {
      const response = await fetchWithTimeout(checked.url.href,
        { headers: { accept: "application/json" }, credentials: "omit", referrerPolicy: "no-referrer" }, 3000);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const text = await response.text();
      if (text.length > 262144) throw new Error("manifest exceeds 256 KB");
      const doc = JSON.parse(text);
      const report = validateManifestDocument(doc, checked.url.href);
      const rows = [...report.rules];
      if (doc?.proof) {
        try {
          const trustUrl = doc.identity?.trustUrl || `${checked.origin}/.well-known/agent-trust.json`;
          const trustChecked = validatePublicHttpsUrl(trustUrl);
          if (!trustChecked.ok) throw new Error(trustChecked.reason);
          const trustResponse = await fetchWithTimeout(trustChecked.url.href,
            { headers: { accept: "application/json" }, credentials: "omit", referrerPolicy: "no-referrer" }, 3000);
          if (!trustResponse.ok) throw new Error(`trust HTTP ${trustResponse.status}`);
          const trust = await trustResponse.json();
          const verified = await verifySignedManifest(doc, trust, { expectedOrigin: checked.origin });
          rows.push({ name: "Signature cryptographic verification", pass: verified.ok,
            detail: verified.ok ? "ECDSA P-256 proof verified against the domain trust document." : verified.why });
        } catch (error) {
          rows.push({ name: "Signature cryptographic verification", pass: false,
            detail: `◇ Offline snapshot — trust document could not be read (${error.message}); signature not verified.` });
        }
      }
      const esc = value => String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
      list.innerHTML = rows.map(row =>
        `<li data-pass="${row.pass}"><strong>${row.pass ? "✓ PASS" : "✕ FAIL"} · ${esc(row.name)}</strong><br>${esc(row.detail)}</li>`).join("");
      const passed = rows.filter(row => row.pass).length;
      status.dataset.state = passed === rows.length ? "verified" : "offline";
      status.textContent = `${passed === rows.length ? "✓ Verified" : "◇ Needs attention"} — ${passed}/${rows.length} manifest rules passed.`;
    } catch (error) {
      status.dataset.state = "offline";
      status.textContent = `◇ Offline snapshot — manifest could not be read (${error.message}). CORS or this page CSP may block that origin; no backend proxy is used.`;
    } finally { validatorRun.disabled = false; }
  });
})();

(() => {
  const context = document.modelContext || navigator.modelContext;
  if (!context?.registerTool) return;
  const reply = value => ({ content: [{ type: "text", text: JSON.stringify(value) }] });
  const items = [...document.querySelector("#shop-item").options].map(o => o.value);
  const limits = [...document.querySelector("#shop-limit").options].map(o => Number(o.value));
  let proposalPending = false;
  let lastProposalAt = 0;
  const tools = [{
    name: "propose_grocery_order",
    description: "Show the person an exact sample grocery order to approve or deny. This does not place it.",
    inputSchema: { type: "object", additionalProperties: false, required: ["item", "quantity"], properties: {
      item: { type: "string", enum: items }, quantity: { type: "integer", minimum: 1, maximum: 5 } } },
    async execute(args) {
      const checked = validateAgainstSchema(args, this.inputSchema);
      if (!checked.ok) return reply({ status: "rejected", code: "invalid_params", errors: checked.errors,
        reason: checked.errors[0].message });
      const { item, quantity } = args;
      if (proposalPending || Date.now() - lastProposalAt < 5000 || !document.querySelector("#shop-consent").hidden) return reply({ status: "rejected", reason: "A request is already waiting for the person." });
      proposalPending = true;
      lastProposalAt = Date.now();
      setTimeout(() => { proposalPending = false; }, 5000);
      document.querySelector("#custom-enabled").checked = false; document.querySelector("#custom-fields").hidden = true;
      document.querySelector("#shop-item").value = item;
      document.querySelector("#shop-qty").value = String(quantity);
      updateShopTotal();
      document.querySelector("#shop-form").requestSubmit();
      return reply({ status: "proposed", note: "Waiting for the person. The limit is theirs to set.", limitCents: Number(document.querySelector("#shop-limit").value), allowedLimits: limits });
    }
  }, {
    name: "get_decision_record",
    description: "Read this visit's approve, deny and refusal record.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true },
    async execute(args = {}) {
      const checked = validateAgainstSchema(args, this.inputSchema);
      if (!checked.ok) return reply({ status: "rejected", code: "invalid_params", errors: checked.errors });
      return reply(gate.log.map(e => ({ id: e.id, decision: e.decision, reason: e.reason })));
    }
  }];
  for (const tool of tools) { try { context.registerTool(tool); } catch (error) { console.warn(error.message); } }
})();

(() => {
  const tabs = [...document.querySelectorAll("[data-tab]")];
  tabs.forEach(tab => tab.addEventListener("click", () => {
    tabs.forEach(other => other.setAttribute("aria-pressed", String(other === tab)));
    document.querySelectorAll("[data-pane]").forEach(pane => { pane.hidden = pane.dataset.pane !== tab.dataset.tab; });
  }));
})();
}
