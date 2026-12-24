// WebMCP fallback example. Local sample only; no adopter is claimed.
//
// Compatibility rule: WebMCP is an optional staging channel, never the
// consent channel. Feature-detect it, register propose/read tools only,
// and keep the normal visible page flow working when it is absent,
// partial, throws during registration, or changes shape.
export function detectWebMcp(doc = globalThis.document, nav = globalThis.navigator) {
  const context = doc?.modelContext || nav?.modelContext || null;
  return {
    available: Boolean(context && typeof context.registerTool === "function"),
    context,
    location: doc?.modelContext ? "document.modelContext"
      : nav?.modelContext ? "navigator.modelContext" : "none"
  };
}

export function registerWebMcpFallback({ document: doc, navigator: nav, propose, readRecord, showNormalFlow }) {
  const detected = detectWebMcp(doc, nav);
  if (!detected.available) {
    showNormalFlow?.({ reason: "webmcp_unavailable" });
    return { mode: "normal_page", registered: [], location: detected.location, approveTool: null };
  }
  const tools = [
    {
      name: "propose_grocery_order",
      description: "Stage an exact sample order for the person to approve or deny. This does not place it.",
      inputSchema: { type: "object", additionalProperties: false, required: ["item", "quantity"],
        properties: { item: { type: "string" }, quantity: { type: "integer", minimum: 1, maximum: 3 } } },
      execute: input => propose(input)
    },
    {
      name: "get_decision_record",
      description: "Read this visit's approve, deny and refusal record.",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
      annotations: { readOnlyHint: true },
      execute: () => readRecord()
    }
  ];
  const registered = [];
  for (const tool of tools) {
    try {
      detected.context.registerTool(tool);
      registered.push(tool.name);
    } catch {
      // Partial support must not break the page. Fall back visibly.
      showNormalFlow?.({ reason: "webmcp_registration_failed", tool: tool.name });
    }
  }
  return {
    mode: registered.length ? "webmcp_plus_normal_page" : "normal_page",
    registered,
    location: detected.location,
    approveTool: null // deliberately absent in every mode
  };
}
