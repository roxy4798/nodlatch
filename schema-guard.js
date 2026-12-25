// Shared strict guards for public URLs, JSON-schema-shaped tool input,
// and agent-manifest documents. Pure and dependency-free so the browser
// page, WebMCP, the MCP endpoint, and Vercel middleware all enforce the
// same rules instead of drifting copies.

function ipv4Parts(host) {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map(part => (/^\d{1,3}$/.test(part) ? Number(part) : NaN));
  return nums.every(n => Number.isInteger(n) && n >= 0 && n <= 255) ? nums : null;
}

export function isPrivateOrReservedHost(hostname = "") {
  let host = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!host) return true;
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") ||
      host.endsWith(".internal") || host.endsWith(".home") || host.endsWith(".lan") ||
      host === "metadata.google.internal" || host === "metadata" || host === "instance-data") return true;
  const v4 = ipv4Parts(host);
  if (v4) {
    const [a, b] = v4;
    return a === 0 || a === 10 || a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19 || b === 51)) ||
      (a === 203 && b === 0) ||
      a >= 224;
  }
  if (host.includes(":")) {
    if (host === "::" || host === "::1") return true;
    const mapped = host.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateOrReservedHost(mapped[1]);
    const first = host.split(":")[0];
    const firstValue = parseInt(first || "0", 16);
    if ((firstValue & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((firstValue & 0xfe00) === 0xfc00) return true; // fc00::/7 unique-local
    if ((firstValue & 0xff00) === 0xff00) return true; // multicast
    if (host.startsWith("2001:db8:")) return true; // documentation
  }
  return false;
}

export function validatePublicHttpsUrl(input, { allowPath = true } = {}) {
  let url;
  try { url = new URL(String(input ?? "").trim()); }
  catch { return { ok: false, reason: "Enter a valid HTTPS address. Nothing was sent." }; }
  if (url.protocol !== "https:")
    return { ok: false, url, origin: url.origin === "null" ? "" : url.origin, reason: "Only HTTPS addresses are allowed; http:, javascript:, data: and other schemes are blocked. Nothing was sent." };
  if (url.username || url.password)
    return { ok: false, url, origin: url.origin, reason: "The address must not contain credentials. Nothing was sent." };
  if (isPrivateOrReservedHost(url.hostname))
    return { ok: false, url, origin: url.origin, reason: `Private, loopback, link-local and metadata hosts are blocked (${url.hostname}). Use a public HTTPS service. Nothing was sent.` };
  if (!allowPath && (url.pathname !== "/" || url.search || url.hash))
    return { ok: false, url, origin: url.origin, reason: "Only an exact origin without path, query or fragment is allowed. Nothing was sent." };
  return { ok: true, url, origin: url.origin, reason: "" };
}

function typeName(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

export function validateAgainstSchema(value, schema = {}, path = "arguments") {
  const errors = [];
  const fail = (field, expected, message) => errors.push({ field, expected, received: typeName(value), message });
  if (!schema || typeof schema !== "object") return { ok: true, errors };
  if (schema.enum && !schema.enum.includes(value)) {
    fail(path, `one of ${schema.enum.join(", ")}`, `${path} is not an allowed value`);
    return { ok: false, errors };
  }
  const type = schema.type;
  if (type === "object") {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      fail(path, "object", `${path} must be an object`);
      return { ok: false, errors };
    }
    const properties = schema.properties || {};
    for (const field of schema.required || []) {
      if (value[field] === undefined || value[field] === null || value[field] === "")
        errors.push({ field: `${path}.${field}`, expected: properties[field]?.type || "present", received: typeName(value[field]), message: `Missing required argument: ${field}` });
    }
    if (schema.additionalProperties === false) {
      for (const field of Object.keys(value)) {
        if (!Object.hasOwn(properties, field))
          errors.push({ field: `${path}.${field}`, expected: "no additional properties", received: typeName(value[field]), message: `Unexpected argument: ${field}` });
      }
    }
    for (const [field, spec] of Object.entries(properties)) {
      if (value[field] !== undefined) errors.push(...validateAgainstSchema(value[field], spec, `${path}.${field}`).errors);
    }
    return { ok: errors.length === 0, errors };
  }
  if (type === "array") {
    if (!Array.isArray(value)) { fail(path, "array", `${path} must be an array`); return { ok: false, errors }; }
    if (schema.minItems !== undefined && value.length < schema.minItems) fail(path, `at least ${schema.minItems} items`, `${path} has too few items`);
    if (schema.maxItems !== undefined && value.length > schema.maxItems) fail(path, `at most ${schema.maxItems} items`, `${path} has too many items`);
    if (schema.items) value.forEach((item, i) => errors.push(...validateAgainstSchema(item, schema.items, `${path}[${i}]`).errors));
    return { ok: errors.length === 0, errors };
  }
  if (type === "string" && typeof value !== "string") fail(path, "string", `${path} must be a string`);
  if (type === "number" && (typeof value !== "number" || !Number.isFinite(value))) fail(path, "number", `${path} must be a number, not a string`);
  if (type === "integer" && !Number.isInteger(value)) fail(path, "integer", `${path} must be an integer, not a string`);
  if (type === "boolean" && typeof value !== "boolean") fail(path, "boolean", `${path} must be a boolean`);
  if (typeof value === "string") {
    if (schema.minLength !== undefined && value.length < schema.minLength) fail(path, `at least ${schema.minLength} characters`, `${path} is too short`);
    if (schema.maxLength !== undefined && value.length > schema.maxLength) fail(path, `at most ${schema.maxLength} characters`, `${path} is too long`);
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    if (schema.minimum !== undefined && value < schema.minimum) fail(path, `>= ${schema.minimum}`, `${path} is below the minimum`);
    if (schema.maximum !== undefined && value > schema.maximum) fail(path, `<= ${schema.maximum}`, `${path} is above the maximum`);
  }
  return { ok: errors.length === 0, errors };
}

const stringArray = value => Array.isArray(value) && value.length > 0 && value.every(item => typeof item === "string" && item.trim());

export function validateManifestDocument(doc, sourceUrl = "") {
  const rules = [];
  const rule = (name, pass, detail) => rules.push({ name, pass: Boolean(pass), detail });
  const isObject = Boolean(doc && typeof doc === "object" && !Array.isArray(doc));
  rule("JSON object", isObject, isObject ? "Manifest parsed as one JSON object." : "Manifest is not a JSON object.");
  if (!isObject) return { ok: false, rules };
  const networks = Array.isArray(doc.networks) ? doc.networks : [];
  const identity = doc.name || doc.site || doc.agent || networks[0]?.name;
  rule("Identity", typeof identity === "string" && identity.trim(),
    identity ? `Named ${identity}.` : "No name, site, agent, or networks[0].name.");
  const runtimeRef = doc.runtime || doc.actions?.module || networks[0]?.hocon || networks[0]?.runtime;
  rule("Runtime or network reference", typeof runtimeRef === "string" && runtimeRef.trim(),
    runtimeRef ? `References ${runtimeRef}.` : "No runtime, actions.module, or network reference.");
  const capabilities = doc.capabilities || doc.actions?.agentTools || networks[0]?.capabilities;
  rule("Capabilities list", stringArray(capabilities),
    stringArray(capabilities) ? `${capabilities.length} declared capabilities/tools.` : "Capabilities must be a non-empty string array.");
  if (doc.denied !== undefined)
    rule("Denied list type", Array.isArray(doc.denied) && doc.denied.every(item => typeof item === "string"),
      "Denied permissions must be a string array when present.");
  if (doc.origin !== undefined) {
    const checked = validatePublicHttpsUrl(doc.origin, { allowPath: false });
    let sourceOrigin = "";
    try { sourceOrigin = new URL(sourceUrl).origin; } catch { /* source optional */ }
    rule("Origin is public HTTPS", checked.ok, checked.ok ? checked.origin : checked.reason);
    if (sourceOrigin)
      rule("Origin matches serving site", doc.origin === sourceOrigin,
        doc.origin === sourceOrigin ? "Declared origin matches the URL fetched." : `Declared ${doc.origin}; fetched from ${sourceOrigin}.`);
  }
  if (doc.allowed_peers !== undefined) {
    const peersOk = Array.isArray(doc.allowed_peers) &&
      doc.allowed_peers.every(peer => validatePublicHttpsUrl(peer, { allowPath: false }).ok);
    rule("Allowed peers are public HTTPS origins", peersOk,
      peersOk ? `${doc.allowed_peers.length} exact peer origins.` : "Every allowed peer must be an exact public HTTPS origin.");
  }
  if (doc.peer_policy !== undefined)
    rule("Peer policy type", Boolean(doc.peer_policy && typeof doc.peer_policy === "object" && !Array.isArray(doc.peer_policy)),
      "peer_policy must be an object when present.");
  if (doc.proof !== undefined) {
    const proof = doc.proof;
    const shaped = Boolean(proof && typeof proof === "object" && typeof proof.signature === "string" &&
      proof.signature.length >= 40 && /^[0-9a-f]{64}$/i.test(proof.keyFingerprint || "") &&
      Number.isFinite(Date.parse(proof.expiresAt || "")));
    const unexpired = shaped && Date.parse(proof.expiresAt) > Date.now();
    rule("Signature proof shape and expiry", shaped && unexpired,
      !shaped ? "Proof needs signature, 64-hex keyFingerprint and expiresAt." :
        unexpired ? `Proof expires ${proof.expiresAt}; cryptographic check runs when its trust document is readable.` :
          `Proof expired ${proof.expiresAt}.`);
  } else {
    rule("Signature proof (optional)", true, "No proof field. Signature is optional in the spec; treat identity as unverified.");
  }
  return { ok: rules.every(item => item.pass), rules };
}
