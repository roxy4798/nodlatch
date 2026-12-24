// One-call adoption for any static agent site. It fetches the provider
// manifest cross-origin, verifies the provider's domain-bound publisher
// proof against the key published at the provider origin's
// /.well-known/agent-trust.json, verifies the signed revocation list
// (signature, freshness window, sequence — stale or rolled-back lists
// fail closed), asks for exact consent, and only then executes the
// provider capability. No backend, no dependencies.
//
// Domain-bound is the honest scope: the proof shows the manifest was
// authored by whoever holds the private key matching the key served by
// that domain. It does not verify a real-world/legal identity, and a
// sample publisher stays labelled as one. Pin expectedPublisherFingerprint
// (or cross-check a registry mirror) to make silent key rotation by
// whoever controls the domain fail closed instead of passing as the
// same publisher.
//
//   import { guardCapability } from "./adopt-trust-gate.js";
//   const call = await guardCapability({
//     manifestUrl: "https://provider.example/agent-manifest.json",
//     capability: "read tour availability",
//     args: { date: "2026-12-25", guests: 2 },
//     approve: req => confirm(`Allow ${req.to.origin} to "${req.capability}"?`)
//   });
//   if (call.ok) show(call.receipt); else show(call.reason);
//   call.revoke();  // next call fails closed immediately
//
// Failure contract: guardCapability resolves, it does not throw for a
// provider, network or verification problem. Every failure is
// { ok:false, decision:"denied", reason, retry, revoke } and
// nothing has run. Optional hardening for a returning consumer:
// expectedPublisherFingerprint (pin the key you approved before),
// registryTrustUrl (independent mirror must agree on the fingerprint),
// minRevocationSequence (rollback floor) and maxRevocationAgeMs (your
// own freshness bound, tighter than the publisher window if you want).
// Revocation honesty: the signed list bounds staleness by its
// issuedAt/expiresAt window plus your maxRevocationAgeMs; inside that
// window a just-issued revocation may not be visible yet, and the
// sequence floor is only as strong as the highest sequence this
// browser has seen. Domain-bound is not legal-identity verification.
import {
  createGateState, requestCapability, approveExact, executeThroughGate,
  revokeNow, fetchRemoteManifest, fetchRevocationList, checkRevocationList,
  createCheckpoint, verifyCheckpoint, fetchPublisherTrust,
  verifySignedManifest, verifySignedRevocationList
} from "./trust-gate.js";
import { fetchWithRedirectConsent, isTimeoutError } from "./safe-fetch.js";
import { readJsonCapped } from "./trust-gate.js";

async function fetchJsonCapped(url, fetchImpl, timeoutMs = 8000, confirmRedirect, postBody) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchWithRedirectConsent(fetchImpl, url, {
      method: postBody ? "POST" : "GET",
      headers: { accept: "application/json", ...(postBody ? { "content-type": "application/json" } : {}) },
      ...(postBody ? { body: JSON.stringify(postBody) } : {}),
      credentials: "omit", referrerPolicy: "no-referrer",
      cache: "no-store", signal: controller.signal
    }, { confirmRedirect, purpose: "execute the approved provider capability" });
    if (!res.ok) throw new Error(`provider execution HTTP ${res.status}`);
    const data = await readJsonCapped(res,65536);
    return data.result || JSON.stringify(data);
  } catch (error) {
    if (error?.name === "AbortError") {
      const timeout = new Error(`provider execution timed out after ${Math.round(timeoutMs / 1000)}s`);
      timeout.code = "timeout";
      throw timeout;
    }
    throw error;
  } finally { clearTimeout(timer); }
}

async function guardCapabilityInner({
  manifest, manifestUrl, capability, args, amount = 0, approve,
  execute, executeUrl, revocationList, revocationUrl, fetchImpl = fetch,
  publisherTrust, publisherTrustUrl, registryTrustUrl,
  expectedPublisherFingerprint, requirePublisherProof = true,
  minRevocationSequence, maxRevocationAgeMs, now, confirmRedirect, effect
}) {
  const state = createGateState();
  const deny = reason => ({ ok: false, decision: "denied", reason,
    retry: () => Promise.resolve({ ok: false, decision: "denied", reason: "No approval exists; run guardCapability again." }),
    revoke: () => revokeNow(state) });
  if (typeof capability !== "string" || !capability.trim()) {
    return deny("Exactly one named capability is required; fail closed.");
  }
  if (manifestUrl) {
    let parsed;
    try { parsed = new URL(manifestUrl); } catch { return deny("manifestUrl is not a valid URL; fail closed."); }
    const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
    if (parsed.protocol !== "https:" && !(loopback && parsed.protocol === "http:")) {
      return deny("manifestUrl must use https (http only on loopback for local development); fail closed.");
    }
  }
  let providerManifest = manifest;
  if (!providerManifest && manifestUrl) {
    try { providerManifest = await fetchRemoteManifest(manifestUrl, fetchImpl, confirmRedirect); }
    catch (error) { return deny(`Provider manifest unavailable or origin-mismatched; fail closed: ${error.message}`); }
  }
  if (!providerManifest) return deny("guardCapability needs manifest or manifestUrl; fail closed.");

  // Domain-bound publisher proof, verified before consent so the visitor
  // approves a fingerprint that was actually checked, not just claimed.
  let trust = publisherTrust;
  let publisherProof = null;
  if (requirePublisherProof) {
    if (!trust) {
      const trustUrl = publisherTrustUrl || providerManifest.identity?.trustUrl ||
        `${providerManifest.origin}/.well-known/agent-trust.json`;
      let trustOrigin=null;try{trustOrigin=new URL(trustUrl).origin;}catch{}
      if (trustOrigin !== providerManifest.origin) {
        return deny("Publisher trust document URL origin does not match provider origin; fail closed.");
      }
      try { trust = await fetchPublisherTrust(trustUrl, fetchImpl, confirmRedirect); }
      catch (error) {
        return deny(`Publisher trust document unavailable; fail closed: ${error.message}`);
      }
    }
    // Optional registry cross-check: an independent mirror of the same
    // key (e.g. Site A) must agree on the fingerprint, so compromising
    // or rotating the provider domain alone cannot silently rebind it.
    if (registryTrustUrl) {
      let mirror;
      try { mirror = await fetchPublisherTrust(registryTrustUrl, fetchImpl, confirmRedirect); }
      catch (error) {
        return deny(`Registry trust mirror unavailable; fail closed: ${error.message}`);
      }
      const mirrorFingerprint = mirror.keyFingerprint || mirror.fingerprint || mirror.key?.fingerprint;
      const trustFingerprint = trust.keyFingerprint || trust.fingerprint || trust.key?.fingerprint;
      if (!mirrorFingerprint || mirrorFingerprint !== trustFingerprint) {
        return deny("Registry trust mirror fingerprint does not match the provider domain key; fail closed.");
      }
    }
    try {
      publisherProof = await verifySignedManifest(providerManifest, trust, {
        expectedOrigin: providerManifest.origin,
        expectedFingerprint: expectedPublisherFingerprint,
        now
      });
    } catch (error) {
      return deny(`Publisher identity proof could not be verified; fail closed: ${error.message}`);
    }
    if (!publisherProof.ok) return deny(`Publisher identity proof denied: ${publisherProof.why}`);
    state.publisherProof = publisherProof;
  }

  let sharedRevocation = revocationList;
  const listUrl = revocationUrl || providerManifest.revocation_url;
  if (!sharedRevocation && listUrl) {
    let listOrigin=null;try{listOrigin=new URL(listUrl).origin;}catch{}
    if(listOrigin!==providerManifest.origin)return deny("Revocation list URL origin does not match provider origin; fail closed before contact.");
    try { sharedRevocation = await fetchRevocationList(listUrl, fetchImpl, confirmRedirect); }
    catch (error) {
      return deny(`Shared revocation list unavailable; fail closed: ${error.message}`);
    }
  }
  if (requirePublisherProof && !sharedRevocation) {
    return deny("Signed revocation list is required but none was provided or published; fail closed.");
  }
  let revocationProof = null;
  if (sharedRevocation) {
    if (requirePublisherProof) {
      // Rollback floor survives reloads in the browser: only the highest
      // sequence number per provider origin is stored, nothing personal.
      const sequenceKey = `agent-trust:revocation-sequence:${providerManifest.origin}`;
      let storedSequence = 0;
      try { storedSequence = Number(globalThis.localStorage?.getItem(sequenceKey)) || 0; } catch { /* storage unavailable */ }
      try {
        revocationProof = await verifySignedRevocationList(sharedRevocation, trust, {
          expectedOrigin: providerManifest.origin,
          expectedFingerprint: expectedPublisherFingerprint,
          now,
          minSequence: minRevocationSequence,
          lastSeenSequence: Math.max(state.lastRevocationSequence, storedSequence),
          maxAgeMs: maxRevocationAgeMs
        });
      } catch (error) {
        return deny(`Revocation list could not be verified; fail closed: ${error.message}`);
      }
      if (!revocationProof.ok) return deny(`Revocation freshness denied: ${revocationProof.why}`);
      state.lastRevocationSequence = Math.max(state.lastRevocationSequence, revocationProof.sequence);
      try { globalThis.localStorage?.setItem(sequenceKey, String(state.lastRevocationSequence)); } catch { /* storage unavailable */ }
    }
    const rev = checkRevocationList(sharedRevocation, providerManifest);
    if (!rev.ok) return deny(rev.why);
  }

  const isWrite = effect === "write" || effect === "irreversible";
  const earlyTarget = executeUrl || providerManifest.order_url || providerManifest.availability_url;
  const destination = execute ? { method: "provider function", url: providerManifest.origin, sends: "exact approved arguments only" }
    : earlyTarget ? { method: isWrite ? "POST" : "GET", url: earlyTarget, sends: isWrite ? "exact approved arguments as JSON body; no cookies, key or profile" : "exact approved arguments as query; no cookies, key or profile" }
    : null;
  if (isWrite && !execute && !earlyTarget) return deny("Write capability has no provider endpoint; fail closed.");
  const request = await requestCapability(state, providerManifest, capability, args, amount, { publisherProof, destination });
  const consent = typeof approve === "function" ? await approve(request) : false;
  if (!consent) {
    return { ok: false, decision: "denied", reason: "Visitor did not approve this exact capability, so nothing ran.", request,
      publisherProof, revocationSequence: revocationProof?.sequence ?? null,
      retry: () => Promise.resolve({ ok: false, decision: "denied", reason: "No approval exists." }),
      revoke: () => revokeNow(state) };
  }
  const mode = consent === "capability" ? "capability" : "once";
  await approveExact(state, request, mode);

  const targetUrl = executeUrl || providerManifest.order_url || providerManifest.availability_url;
  if (!execute && targetUrl) {
    let targetOrigin = null;
    try { targetOrigin = new URL(targetUrl).origin; } catch { /* denied below */ }
    if (targetOrigin !== providerManifest.origin) {
      return { ok: false, decision: "denied", reason: "Execution URL is invalid or its origin does not match provider origin; fail closed.", request,
        retry: () => Promise.resolve({ ok: false, decision: "denied", reason: "No execution ran." }),
        revoke: () => revokeNow(state) };
    }
  }
  const providerCall = execute
    ? () => execute({ manifest: providerManifest, capability, args: request.args, amount })
    : targetUrl
      ? () => {
          if (isWrite) {
            // Writes go in a JSON body, never the query string.
            return fetchJsonCapped(targetUrl, fetchImpl, 8000, confirmRedirect,
              { capability, args: request.args, amount });
          }
          const url = new URL(targetUrl);
          for (const [key, value] of Object.entries(request.args || {})) url.searchParams.set(key, String(value));
          url.searchParams.set("capability", capability);
          return fetchJsonCapped(url.href, fetchImpl, 8000, confirmRedirect);
        }
      : undefined;

  // The gate re-verifies proof and revocation freshness at execution
  // time, including on retry with a swapped manifest or list.
  const gateOptions = {
    args: request.args, amount, revocationList: sharedRevocation,
    publisherTrust: trust, requirePublisherProof,
    expectedPublisherFingerprint, minRevocationSequence,
    maxRevocationAgeMs, verificationNow: now, effect
  };
  if(listUrl&&!revocationList){
    try{gateOptions.revocationList=await fetchRevocationList(listUrl,fetchImpl,confirmRedirect);}
    catch(error){return deny(`Shared revocation list unavailable before execution; fail closed: ${error.message}`);}
  }
  const result = await executeThroughGate(
    state, providerManifest, capability, providerCall, gateOptions
  );
  return {
    ...result, request, publisherProof,
    revocationSequence: revocationProof?.sequence ?? null,
    retry: (nextManifest = providerManifest, nextCapability = capability, nextOptions = {}) =>
      result.decision === "unknown"
        ? Promise.resolve({ ok: false, decision: "unknown", status: "unknown", retryable: false,
            reason: "Outcome unknown after the approved write timed out. Automatic retry is forbidden; check with the provider first." })
        : executeThroughGate(state, nextManifest, nextCapability, providerCall,
            { ...gateOptions,
              minRevocationSequence: Math.max(gateOptions.minRevocationSequence || 0, nextOptions.minRevocationSequence || 0) || undefined,
              maxRevocationAgeMs: Math.min(gateOptions.maxRevocationAgeMs ?? Infinity, nextOptions.maxRevocationAgeMs ?? Infinity) === Infinity
                ? undefined
                : Math.min(gateOptions.maxRevocationAgeMs ?? Infinity, nextOptions.maxRevocationAgeMs ?? Infinity) }),
    revoke: () => revokeNow(state),
    checkpoint: () => createCheckpoint(state),
    verifyCheckpoint: (checkpoint, entries = state.log) => verifyCheckpoint(checkpoint, entries, state.keyFingerprint)
  };
}

export async function guardCapability(options={}){
  try{return await guardCapabilityInner(options);}
  catch(error){return {ok:false,decision:"denied",reason:`Adoption check failed closed: ${error.message}`,retry:()=>Promise.resolve({ok:false,decision:"denied",reason:"No approval exists; run guardCapability again."}),revoke:()=>Promise.resolve()};}
}
