import { isPrivateOrReservedHost } from "./schema-guard.js";

// Redirect-safe fetch for consent-bound destinations.
//
// A redirect to another origin is a new destination. It is never followed
// silently: the caller must supply confirmRedirect, the visitor sees the
// exact destination origin and purpose, and a decline (or no handler)
// stops before that destination is contacted. Browsers hide cross-origin
// redirect locations behind an opaque response; that case fails closed
// because informed consent to an unnamed destination is impossible.

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function redirectError(message, code = "redirect_denied") {
  const error = new Error(message);
  error.code = code;
  return error;
}

export async function fetchWithRedirectConsent(fetchImpl, url, init = {}, options = {}) {
  const maxRedirects = Number.isInteger(options.maxRedirects) && options.maxRedirects >= 0 ? options.maxRedirects : 3;
  const purpose = options.purpose || "read the published request";
  let current = new URL(url, options.baseUrl || globalThis.location?.href || "https://nodlatch.vercel.app/");
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(current.hostname);
  if (current.protocol !== "https:" && !(current.protocol === "http:" && loopback)) {
    throw redirectError(`Destination ${current.origin} is not HTTPS; fail closed.`);
  }
  if (current.username || current.password) throw redirectError("Destination contains credentials; fail closed.");
  if (!loopback && isPrivateOrReservedHost(current.hostname)) {
    throw redirectError(`Destination ${current.origin} is a private, loopback, link-local or metadata host; fail closed.`, "private_destination_blocked");
  }
  let headers = { ...(init.headers || {}) };
  let method = String(init.method || "GET").toUpperCase();
  let body = init.body;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const response = await fetchImpl(current.href, {
      ...init,
      // Consent-bound destinations never receive cookies or a referrer,
      // whatever the caller passed.
      credentials: "omit",
      referrerPolicy: "no-referrer",
      headers,
      method,
      body: method === "GET" || method === "HEAD" ? undefined : body,
      redirect: "manual"
    });

    // Browser opaque redirect: destination is deliberately hidden from
    // page code, so consent cannot name it. Fail closed, do not follow.
    if (response?.type === "opaqueredirect" || response?.status === 0) {
      throw redirectError(
        `Redirect from ${current.origin} hides its destination in this browser, so it was not followed. Fresh approval for a named destination is required.`,
        "redirect_destination_hidden"
      );
    }
    if (!REDIRECT_STATUSES.has(response?.status)) {
      const finalUrl = response?.url ? new URL(response.url) : current;
      if (finalUrl.origin !== current.origin) {
        throw redirectError(
          `Response arrived from unexpected origin ${finalUrl.origin}; fail closed.`,
          "redirect_origin_mismatch"
        );
      }
      return response;
    }
    if (hop === maxRedirects) {
      throw redirectError(`Too many redirects from ${current.origin}; fail closed.`, "redirect_limit");
    }
    const location = response.headers?.get?.("location");
    if (!location) {
      throw redirectError(`Redirect from ${current.origin} has no destination; fail closed.`);
    }
    const next = new URL(location, current);
    if (next.protocol !== "https:" && !(next.protocol === "http:" && ["localhost", "127.0.0.1"].includes(next.hostname))) {
      throw redirectError(`Redirect to ${next.origin} is not HTTPS; fail closed.`);
    }
    if (next.username || next.password) {
      throw redirectError("Redirect destination contains credentials; fail closed.");
    }
    if (isPrivateOrReservedHost(next.hostname)) {
      throw redirectError(`Redirect to private, loopback, link-local or metadata host ${next.origin} was blocked; fail closed.`, "private_destination_blocked");
    }
    if (next.origin !== current.origin) {
      if (typeof options.confirmRedirect !== "function") {
        throw redirectError(
          `Redirect to new origin ${next.origin} was not followed because fresh consent is required.`,
          "redirect_consent_required"
        );
      }
      const approved = await options.confirmRedirect({
        action: "contact_redirect",
        args: { from: current.origin, to: next.origin, destination: next.origin + next.pathname, method, purpose, sendsBody: !!body, sendsQuery: !!next.search, credentials: "omit" },
        description: `The site at ${current.origin} tried to redirect this ${method} request to a different site, ${next.origin}${next.pathname}, to ${purpose}. Allow contact with ${next.origin} for this one request? Only content-type and accept headers are kept, credentials are omitted, and the request body may be sent there. Nothing has been sent there yet.`
      });
      if (!approved) {
        throw redirectError(
          `Visitor declined redirect to ${next.origin}. That destination was not contacted.`,
          "redirect_declined"
        );
      }
    }
    if (next.origin !== current.origin) {
      headers = Object.fromEntries(Object.entries(headers).filter(([name]) => /^(content-type|accept)$/i.test(name)));
      init = { ...init, credentials: "omit", referrerPolicy: "no-referrer" };
    }
    // 303 always becomes GET; 301/302 do so for POST in browser practice.
    if (response.status === 303 || ((response.status === 301 || response.status === 302) && method === "POST")) {
      method = "GET";
      body = undefined;
    }
    current = next;
  }
  throw redirectError("Redirect limit reached; fail closed.", "redirect_limit");
}

export function isTimeoutError(error) {
  return error?.code === "timeout" || error?.name === "TimeoutError" || error?.name === "AbortError";
}
