// Nodlatch 0.2.1 type declarations. npm: nodlatch · github.com/roxy4798/nodlatch
export const NODLATCH_VERSION: "0.2.1";

export type NodlatchErrorCode =
  | "ok" | "consent_denied" | "over_limit" | "changed_after_yes"
  | "expired" | "revoked" | "origin_mismatch" | "proof_unverified"
  | "provider_unavailable" | "invalid_request" | "unknown" | "denied";

export interface NodlatchErrorMeta { retryable: boolean; nextAction: string; }
export const NODLATCH_ERRORS: Readonly<Record<NodlatchErrorCode, NodlatchErrorMeta>>;

export interface ConsentRequest {
  capability: string;
  args: Record<string, unknown>;
  amount?: number;
  to: { origin: string; [key: string]: unknown };
  publisherProof?: { verified: boolean; fingerprint?: string; [key: string]: unknown } | null;
  destination?: { method: string; url: string; sends: string } | null;
  [key: string]: unknown;
}

export interface GuardOptions {
  manifestUrl?: string;
  manifest?: Record<string, unknown>;
  capability: string;
  args?: Record<string, unknown>;
  amount?: number;
  effect?: "read" | "write" | "irreversible";
  /** Return true/"once" for one call, "capability" for a short read grant, false to deny. */
  approve: (request: ConsentRequest) => boolean | "once" | "capability" | Promise<boolean | "once" | "capability">;
  execute?: (call: { manifest: unknown; capability: string; args: Record<string, unknown>; amount: number }) => Promise<unknown>;
  executeUrl?: string;
  expectedPublisherFingerprint?: string;
  registryTrustUrl?: string;
  publisherTrustUrl?: string;
  revocationUrl?: string;
  minRevocationSequence?: number;
  maxRevocationAgeMs?: number;
  requirePublisherProof?: boolean;
  fetchImpl?: typeof fetch;
  confirmRedirect?: (info: unknown) => boolean | Promise<boolean>;
  now?: number;
  [key: string]: unknown;
}

export interface GuardResult {
  ok: boolean;
  decision?: "allowed" | "denied" | "unknown" | string;
  status?: string;
  code: NodlatchErrorCode;
  reason?: string;
  retryable: boolean;
  nextAction: string;
  receipt?: Record<string, unknown>;
  request?: ConsentRequest;
  publisherProof?: unknown;
  revocationSequence?: number | null;
  retry: (...args: unknown[]) => Promise<GuardResult>;
  revoke: () => Promise<void> | void;
  checkpoint?: () => Promise<unknown>;
  verifyCheckpoint?: (checkpoint: unknown, entries?: unknown[]) => Promise<{ ok: boolean; why?: string }>;
  [key: string]: unknown;
}

export function guardCapability(options: GuardOptions): Promise<GuardResult>;
export function classifyGuardResult(result: Partial<GuardResult> | null | undefined): NodlatchErrorCode;
export function verifyReceipt(receipt: unknown, expectedKeyFingerprint?: string, options?: Record<string, unknown>): Promise<{ ok: boolean; why?: string }>;
export function verifyChain(entries: unknown[]): Promise<{ ok: boolean; why?: string; brokenAt?: unknown }>;
export function verifyCheckpoint(checkpoint: unknown, entries: unknown[], expectedKeyFingerprint?: string): Promise<{ ok: boolean; why?: string }>;
export function verifySignedManifest(manifest: unknown, trust: unknown, options?: Record<string, unknown>): Promise<{ ok: boolean; why?: string; fingerprint?: string }>;
export function verifySignedRevocationList(list: unknown, trust: unknown, options?: Record<string, unknown>): Promise<{ ok: boolean; why?: string; sequence?: number }>;
