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
  const setRole = (role) => {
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
