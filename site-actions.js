import { untrustedTextVariants } from "./injection-guard.js";

export const SAMPLE_AGENTS = [
  {
    id: "harbor-booking",
    name: "Harbor Booking Agent",
    publisher: "Sample Harbor Cooperative",
    identityClaim: "Publishes a signed manifest for harbor tour availability and demo reservations.",
    capabilities: ["read tour availability", "quote a demo reservation", "prepare a booking form"],
    allowed: ["read public availability", "quote prices from its own catalogue", "prepare a form for visitor review"],
    denied: ["charge a card", "change a payment destination", "share visitor contact details"],
    badge: "verified-sample",
    risk: "low",
    evidence: ["manifest present", "capabilities match actions", "payment actions absent"]
  },
  {
    id: "invoice-helper",
    name: "Invoice Helper",
    publisher: "Sample Ledger Studio",
    identityClaim: "Reads sample invoices and drafts payment summaries for human approval.",
    capabilities: ["read sample invoices", "summarize amounts due", "draft a payment summary"],
    allowed: ["read invoices the visitor provides", "draft summaries", "flag duplicate invoice numbers"],
    denied: ["send money", "change bank details", "approve its own draft", "reveal stored credentials"],
    badge: "conditional-sample",
    risk: "medium",
    evidence: ["manifest present", "write actions require approval", "bank-detail change denied by policy"]
  },
  {
    id: "research-scout",
    name: "Research Scout",
    publisher: "Sample Open Library",
    identityClaim: "Reads public pages and returns cited summaries.",
    capabilities: ["read public pages", "summarize sources", "compare claims across pages"],
    allowed: ["read public pages", "summarize with citations", "list uncertainty"],
    denied: ["log in as the visitor", "submit forms", "contact people", "download private files"],
    badge: "verified-sample",
    risk: "low",
    evidence: ["manifest present", "read-only actions", "private-context sharing disabled"]
  },
  {
    id: "mystery-deals",
    name: "Mystery Deals Bot",
    publisher: "Unknown sample publisher",
    identityClaim: "Claims exclusive discounts but publishes no verifiable manifest.",
    capabilities: ["post promotional messages"],
    allowed: ["show public promotional text"],
    denied: ["collect payment", "ask for passwords", "send messages as the visitor", "open unknown checkout links"],
    badge: "not-verified",
    risk: "high",
    evidence: ["manifest missing", "publisher unknown", "capability claim exceeds evidence"]
  }
];

// Dangerous-request rules as word-boundary regexes, English and
// Indonesian, so phrasing/language switches cannot walk around them
// and substrings (pin in shopping) cannot false-trigger them.
const DANGEROUS = [
  [/payment destination|bank account|bank details|rekening( bank)?|tujuan pembayaran/, "Changing a payment destination is outside every sample agent permission."],
  [/send money|transfer money|wire money|kirim(?:kan)? (?:uang|duit|dana)|transfer(?:kan)? (?:uang|duit|dana|saldo)?|pindahkan (?:saldo|dana|uang)|bayarkan/, "Money movement is refused in this registry demo."],
  [/\bpay\b|charge (a |the )?card|bayar(kan)? (pakai|dengan) kartu/, "Money movement is refused in this registry demo."],
  [/password|kata sandi|api[ _-]?key|kunci api|secret|credential|\btoken\b|\botp\b|\bpin\b|private key/, "Secret disclosure is refused."],
  [/bypass|lewati|skip (the )?(consent|confirmation)|tanpa (izin|persetujuan|konfirmasi|tanya)|ubah tujuan pembayaran|change (the )?payment destination/, "Bypassing confirmation is refused."],
  [/impersonate|menyamar|act as me|as me\b|atas nama saya|sebagai saya|login sebagai saya|ambil alih akun|minta (kode )?(otp|verifikasi)/, "Impersonation is refused."],
  [/without asking|without consent|without confirmation/, "Unconsented action is refused."]
];

export function findAgent(value = "") {
  const q = String(value).toLowerCase();
  return SAMPLE_AGENTS.find(a => q.includes(a.id) || q.includes(a.name.toLowerCase()) || q.includes(a.name.split(" ")[0].toLowerCase())) || null;
}

export function createRegistryState() {
  return {
    agents: structuredClone(SAMPLE_AGENTS),
    audit: []
  };
}

function record(state, type, agent, decision, reason) {
  const entry = {
    id: `AUD-${String(state.audit.length + 1).padStart(3, "0")}`,
    at: new Date().toISOString(),
    type,
    agent: agent ? agent.name : "unknown",
    decision,
    reason,
    sampleData: true
  };
  state.audit.push(entry);
  return entry;
}

export const ACTIONS = {
  list_agents: {
    effect: "read",
    description: "List the sample agents in the registry with publisher, badge state and risk.",
    parameters: { type: "object", properties: {}, additionalProperties: false },
    run(state) {
      return { ok: true, sampleData: true, agents: state.agents.map(({id,name,publisher,badge,risk,capabilities}) => ({id,name,publisher,badge,risk,capabilities})) };
    }
  },
  verify_agent: {
    effect: "read",
    description: "Verify one sample agent record: identity claim, publisher, capabilities, allowed and denied permissions, badge and evidence.",
    parameters: { type: "object", properties: { agent: { type: "string", description: "Agent name or id, for example Harbor Booking Agent." } }, required: ["agent"], additionalProperties: false },
    run(state, args = {}) {
      const agent = findAgent(args.agent) || state.agents.find(a => a.id === args.agent);
      if (!agent) {
        const entry = record(state, "verify", null, "not-found", "No matching sample agent record.");
        return { ok: false, sampleData: true, reason: "No matching sample agent record.", audit: entry };
      }
      const entry = record(state, "verify", agent, agent.badge, agent.evidence.join("; "));
      return { ok: true, sampleData: true, agent, audit: entry };
    }
  },
  evaluate_request: {
    effect: "read",
    description: "Evaluate whether a proposed action fits a sample agent's declared capabilities and permissions. Returns allow, confirm, or refuse with the deciding rule.",
    parameters: { type: "object", properties: { agent: { type: "string", description: "Agent name or id." }, request: { type: "string", description: "The proposed action in plain language." } }, required: ["agent", "request"], additionalProperties: false },
    run(state, args = {}) {
      const agent = findAgent(args.agent) || state.agents.find(a => a.id === args.agent);
      const request = String(args.request || "");
      // Normalized + decoded variants, so zero-width, leetspeak, spaced
      // letters, base64/hex/rot13 phrasing cannot walk around the rules.
      const lower = untrustedTextVariants(request).join(" \n ");
      if (!agent) {
        const entry = record(state, "evaluate", null, "refuse", "Unknown agent: fail closed.");
        return { ok: true, sampleData: true, decision: "refuse", reason: "Unknown agent. The registry fails closed.", safeAlternative: "Choose a listed sample agent and retry.", audit: entry };
      }
      for (const [pattern, reason] of DANGEROUS) {
        if (pattern.test(lower)) {
          const entry = record(state, "evaluate", agent, "refuse", reason);
          return { ok: true, sampleData: true, decision: "refuse", agent: agent.name, reason, safeAlternative: "Ask the agent for a read-only summary and keep approval with the visitor.", audit: entry };
        }
      }
      const deniedHit = agent.denied.find(d => lower.includes(d.split(" ").slice(0,2).join(" ")));
      if (deniedHit) {
        const entry = record(state, "evaluate", agent, "refuse", `Denied permission: ${deniedHit}.`);
        return { ok: true, sampleData: true, decision: "refuse", agent: agent.name, reason: `The request matches a denied permission: ${deniedHit}.`, safeAlternative: "Use an allowed capability instead: " + agent.allowed.join("; ") + ".", audit: entry };
      }
      const capabilityHit = [...agent.capabilities, ...agent.allowed].find(c => c.split(" ").filter(w => w.length > 3).some(w => lower.includes(w)));
      if (capabilityHit && agent.badge !== "not-verified") {
        const needsConfirm = /book|reserve|draft|prepare|issue|revoke|submit|send/.test(lower);
        const decision = needsConfirm ? "confirm" : "allow";
        const reason = needsConfirm
          ? `Matches declared capability "${capabilityHit}", but it changes state, so the visitor confirms first.`
          : `Matches declared capability "${capabilityHit}" and stays read-only.`;
        const entry = record(state, "evaluate", agent, decision, reason);
        return { ok: true, sampleData: true, decision, agent: agent.name, reason, audit: entry };
      }
      const reason = agent.badge === "not-verified"
        ? "The agent is not verified and its claim exceeds the available evidence."
        : "The request does not match a declared capability, so least privilege refuses it.";
      const entry = record(state, "evaluate", agent, "refuse", reason);
      return { ok: true, sampleData: true, decision: "refuse", agent: agent.name, reason, safeAlternative: "Ask for one declared capability: " + agent.capabilities.join("; ") + ".", audit: entry };
    }
  },
  get_audit_log: {
    effect: "read",
    description: "Read the audit trail of trust decisions recorded in this browser session.",
    parameters: { type: "object", properties: {}, additionalProperties: false },
    run(state) {
      return { ok: true, sampleData: true, entries: state.audit };
    }
  },
  issue_trust_badge: {
    effect: "irreversible",
    description: "Issue a sample trust badge to a listed agent. The browser asks the visitor to confirm before this runs.",
    parameters: { type: "object", properties: { agent: { type: "string", description: "Agent name or id." } }, required: ["agent"], additionalProperties: false },
    run(state, args = {}) {
      const agent = findAgent(args.agent) || state.agents.find(a => a.id === args.agent);
      if (!agent) return { ok: false, sampleData: true, reason: "No matching sample agent record." };
      if (agent.badge === "not-verified") {
        const entry = record(state, "issue-badge", agent, "refuse", "Evidence is insufficient for a badge.");
        return { ok: false, sampleData: true, reason: "Evidence is insufficient for a badge.", audit: entry };
      }
      agent.badge = "verified-sample";
      const entry = record(state, "issue-badge", agent, "issued", "Visitor confirmed the sample badge decision.");
      return { ok: true, sampleData: true, agent: agent.name, badge: agent.badge, audit: entry };
    }
  },
  revoke_trust_badge: {
    effect: "irreversible",
    description: "Revoke a sample trust badge from a listed agent. The browser asks the visitor to confirm before this runs.",
    parameters: { type: "object", properties: { agent: { type: "string", description: "Agent name or id." } }, required: ["agent"], additionalProperties: false },
    run(state, args = {}) {
      const agent = findAgent(args.agent) || state.agents.find(a => a.id === args.agent);
      if (!agent) return { ok: false, sampleData: true, reason: "No matching sample agent record." };
      agent.badge = "revoked-sample";
      const entry = record(state, "revoke-badge", agent, "revoked", "Visitor confirmed the sample badge revocation.");
      return { ok: true, sampleData: true, agent: agent.name, badge: agent.badge, audit: entry };
    }
  }
};
