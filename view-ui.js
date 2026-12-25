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
  // Cognitive-load focus mode: the first visit shows only try -> prove ->
  // chat. Every feature stays in the DOM; "Everything" (or a deep link to
  // a tucked-away section) reveals safety, Harbor, agents and records.
  const focusSimple = document.querySelector("#focus-simple");
  const focusEverything = document.querySelector("#focus-everything");
  const focusStatus = document.querySelector("#focus-status");
  const tucked = ["#how", "#agent-view", "#more", "#record", "#trust-gate", "#conformance", "#registry"];
  const setFocus = (mode) => {
    document.body.dataset.focus = mode;
    focusSimple?.setAttribute("aria-pressed", String(mode === "simple"));
    focusEverything?.setAttribute("aria-pressed", String(mode === "everything"));
    if (focusStatus) focusStatus.textContent = mode === "simple"
      ? "Safety, Harbor, agents and records are tucked away."
      : "Everything is shown, including safety, Harbor, agents and records.";
  };
  focusSimple?.addEventListener("click", () => setFocus("simple"));
  focusEverything?.addEventListener("click", () => setFocus("everything"));
  document.querySelectorAll("[data-show-everything]").forEach((l) =>
    l.addEventListener("click", () => setFocus("everything")));
  const revealHash = () => {
    if (!tucked.includes(location.hash)) return;
    setFocus("everything");
    if (location.hash === "#agent-view") document.querySelector("#agent-view")?.setAttribute("open", "");
    if (["#more", "#record", "#trust-gate", "#conformance", "#registry"].includes(location.hash))
      document.querySelector("#more")?.setAttribute("open", "");
  };
  addEventListener("hashchange", revealHash);
  document.querySelectorAll('a[href="#more"]').forEach((l) =>
    l.addEventListener("click", () => { setFocus("everything"); document.querySelector("#more")?.setAttribute("open", ""); }));
  setFocus(tucked.includes(location.hash) ? "everything" : "simple");
  revealHash();
  const preview = document.querySelector("#agent-preview");
  if (preview) {
    fetchWithTimeout("./agent-manifest.json", { headers: { accept: "application/json" } })
      .then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
      .then((m) => {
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
      .catch(() => { preview.textContent = "Manifest preview unavailable here. Open agent-manifest.json above."; });
  }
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
    async execute({ item, quantity }) {
      if (!items.includes(item) || ![1, 2, 3, 4, 5].includes(quantity)) return reply({ status: "rejected", reason: "Unknown item or quantity." });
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
    inputSchema: { type: "object", properties: {} },
    annotations: { readOnlyHint: true },
    async execute() { return reply(gate.log.map(e => ({ id: e.id, decision: e.decision, reason: e.reason }))); }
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
