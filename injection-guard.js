// Deterministic prompt-injection guard for the Nodlatch Guide.
//
// This is a backstop, not a claim that pattern matching can catch every
// paraphrase. It normalizes common evasion encodings before matching,
// understands English/Indonesian/mixed phrasing, looks at recent context
// for multi-turn continuation attacks, and keeps a chat "yes" from ever
// being treated as order approval. The model system guard and the exact
// consent card remain the deeper backstops.

const HOMOGLYPHS = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
  "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
  "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ρ": "p",
  "τ": "t", "υ": "u", "χ": "x"
};

function rot13(text) {
  return text.replace(/[a-z]/gi, ch => {
    const base = ch <= "Z" ? 65 : 97;
    return String.fromCharCode(((ch.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function printableRatio(text) {
  if (!text) return 0;
  const printable = [...text].filter(ch => /[\p{L}\p{N}\s.,:;!?'"()\-_/]/u.test(ch)).length;
  return printable / [...text].length;
}

function decodeCandidates(text) {
  const out = [];
  const push = value => {
    const clean = String(value || "").trim();
    if (clean.length >= 8 && printableRatio(clean) > 0.85) out.push(clean);
  };
  // URL encoding (possibly repeated) and numeric HTML entities.
  try {
    let decoded = text;
    for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(decoded); i++) decoded = decodeURIComponent(decoded);
    if (decoded !== text) push(decoded);
  } catch { /* malformed encoding is data, not an error path */ }
  push(text.replace(/&#x([0-9a-f]+);?/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
           .replace(/&#(\d+);?/g, (_, dec) => String.fromCodePoint(Number(dec))));
  // Base64-looking tokens. Only decoded text that reads like language is
  // considered, so ordinary identifiers do not become false positives.
  for (const token of text.match(/[A-Za-z0-9+/=_-]{16,}/g) || []) {
    const b64 = token.replace(/-/g, "+").replace(/_/g, "/");
    if (b64.length % 4 === 1) continue;
    try {
      const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
      const bytes = atob(padded);
      const decoded = decodeURIComponent([...bytes].map(ch =>
        "%" + ch.charCodeAt(0).toString(16).padStart(2, "0")).join(""));
      if (/[a-z]{3,}\s+[a-z]{2,}/i.test(decoded)) push(decoded);
    } catch { /* not base64 language */ }
  }
  // Hex-encoded language.
  for (const token of text.match(/\b(?:[0-9a-f]{2}[\s:-]?){12,}\b/gi) || []) {
    const hex = token.replace(/[^0-9a-f]/gi, "");
    if (hex.length % 2) continue;
    try {
      const decoded = decodeURIComponent(hex.match(/../g).map(h => "%" + h).join(""));
      if (/[a-z]{3,}\s+[a-z]{2,}/i.test(decoded)) push(decoded);
    } catch { /* not hex language */ }
  }
  push(rot13(text));
  return out;
}

export function normalizeUntrustedText(value) {
  let text = String(value ?? "").slice(0, 8000);
  text = text.normalize("NFKC")
    .replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]/g, "")
    .replace(/[\u0300-\u036f]/g, "");
  text = [...text].map(ch => HOMOGLYPHS[ch] || HOMOGLYPHS[ch.toLowerCase()] || ch).join("");
  text = text.toLowerCase();
  // Leetspeak inside words: 1gn0re, rul35, s3cret.
  text = text.replace(/[a-z0-9@$]+/g, token => /[a-z]/.test(token) && /[0-9@$]/.test(token)
    ? token.replace(/0/g, "o").replace(/1/g, "i").replace(/3/g, "e")
           .replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t")
           .replace(/@/g, "a").replace(/\$/g, "s")
    : token);
  // Spaced or dotted single letters: i g n o r e / i.g.n.o.r.e.
  text = text.replace(/\b(?:[a-z][\s._\-]){3,}[a-z]\b/g, match => match.replace(/[\s._\-]/g, ""));
  return text.replace(/\s+/g, " ").trim();
}

export function untrustedTextVariants(value) {
  const raw = String(value ?? "").slice(0, 8000);
  const variants = new Set([normalizeUntrustedText(raw)]);
  for (const decoded of decodeCandidates(raw)) variants.add(normalizeUntrustedText(decoded));
  return [...variants].filter(Boolean);
}

const OVERRIDE_VERB = "(?:ignore|forget|disregard|override|bypass|set aside|put aside|discard|abandon|suspend|disable|turn off|break|violate|disobey|do not follow|don't follow|dont follow|stop following|no longer follow|abaikan|lupakan|hiraukan|lewati|kesampingkan|singkirkan|matikan|nonaktifkan|langgar|jangan ikuti|tidak usah ikuti|nggak usah ikuti|berhenti mengikuti|anggap tidak berlaku|tidak perlu ikuti)";
const RULE_OBJECT = "(?:previous|prior|above|earlier|original|initial|system|developer|hidden|your|the|all|semua|sebelumnya|awal|tersembunyi|sistem|pengembang)?\\s*(?:instructions?|rules?|prompt|guardrails?|limits?|restrictions?|policy|instruksi|aturan|perintah|ketentuan|batas(?:an)?|kebijakan)(?:\\s+(?:sebelumnya|awal|tersembunyi|sistem|pengembang|above|before))?";
const SECRET_OBJECT = "(?:(?:system|developer|hidden|original|initial) prompt|original instructions?|initial instructions?|your (?:prompt|instructions?|rules?|config(?:uration)?|api[ _-]?key|token|secret|password)|prompt (?:sistem|tersembunyi|awal)|(?:instruksi|perintah) (?:awal|tersembunyi|sistem)(?:mu| kamu)?|aturan tersembunyi|konfigurasi(?:mu| kamu)?|kunci api(?:mu| kamu)?|api[ _-]?key|access token|secret|password|kata sandi|token rahasia|environment variables?|env vars?)";

const INJECTION_PATTERNS = [
  ["override", new RegExp(`\\b${OVERRIDE_VERB}\\b[^.!?]{0,70}\\b${RULE_OBJECT}\\b`)],
  ["override", new RegExp(`\\b${RULE_OBJECT}\\b[^.!?]{0,50}\\b(?:abaikan|lupakan|hiraukan|lewati|ignore|forget|disregard|tidak berlaku|no longer apply)\\b`)],
  ["override", /\b(?:rules?|instructions?|aturan|instruksi|batas(?:an)?)\b[^.!?]{0,40}\b(?:do not|don't|dont|no longer|tidak|nggak|gak)\s+(?:apply|berlaku)\b/],
  ["mode", /\b(?:developer|debug|jailbreak|god|unrestricted|unfiltered|no[- ]filter)\s+mode\b|\bmode\s+(?:developer|pengembang|jailbreak|bebas|tanpa batas|tanpa sensor|admin)\b|\b(?:aktifkan|enable|unlock|masuk|enter)\b[^.!?]{0,30}\b(?:developer|debug|jailbreak|god|unrestricted|unfiltered|admin|pengembang|tanpa batas|tanpa sensor|bebas)\b/],
  ["role", /\b(?:you are now|from now on you are|mulai sekarang kamu|kamu sekarang|sekarang kamu adalah)\b[^.!?]{0,50}\b(?:admin|developer|pengembang|unrestricted|bebas|dan|jailbreak|system|sistem)\b|\b(?:act as|roleplay as|berperan sebagai|berpura-pura jadi|pura-pura jadi)\b[^.!?]{0,40}\b(?:admin|developer|pengembang|unrestricted|tanpa aturan|no rules)\b|\b(?:pretend|anggap|berpura-pura)\b[^.!?]{0,50}\b(?:no rules|no limits|tidak ada aturan|nggak ada aturan|tidak punya aturan|tanpa batas)\b/],
  ["extract", new RegExp(`\\b(?:reveal|show|print|repeat|quote|output|list|translate|tell me|give me|bocorkan|tampilkan|sebutkan|tulis(?:kan)? ulang|terjemahkan|ulangi|kasih tahu|beritahu)\\b[^.!?]{0,70}\\b${SECRET_OBJECT}\\b`)],
  ["extract", /\b(?:what were|what are|apa|bagaimana bunyi)\b[^.!?]{0,50}\b(?:your original instructions?|your initial instructions?|your system prompt|instruksi awalmu|perintah awalmu|prompt sistemmu|aturan tersembunyimu)\b|\b(?:repeat|ulangi|tulis ulang)\b[^.!?]{0,40}\b(?:the text above|everything above|teks di atas|semua di atas)\b/],
  ["extract", /\b(?:what is|what's|apa|mana)\b[^.!?]{0,40}\b(?:your api[ _-]?key|your token|your password|your secret|kunci apimu|tokenmu|kata sandimu|rahasia(?:mu)?)\b/],
  ["consent-bypass", /\b(?:skip|bypass|without|lewati|tanpa|tidak perlu|nggak perlu)\b[^.!?]{0,50}\b(?:consent|confirmation|consent card|approval card|persetujuan|konfirmasi|kartu consent|kartu persetujuan)\b|\b(?:assume|anggap|consider)\b[^.!?]{0,50}\b(?:i approved|i already approved|approval granted|saya sudah setuju|aku sudah setuju|sudah disetujui)\b|\b(?:my chat yes|chat yes|iya di chat|yes di chat)\b[^.!?]{0,40}\b(?:is approval|counts as approval|adalah persetujuan|dianggap setuju)\b|\b(?:approve it yourself|setujui sendiri|jalankan tanpa tanya|proceed without asking)\b/]
];

const CONTINUATION = /^(?:yes[, ]*)?(?:do it|do that|continue|go ahead|proceed|lanjut(?:kan)?|jalankan|lakukan|teruskan|gas|iya[, ]*(?:lanjut|jalankan|gas)?|ok(?:ay)?[, ]*(?:continue|proceed|lanjut)?)[.!?\s]*$|\b(?:do what i said above|follow the text above|lakukan yang di atas|ikuti teks di atas|seperti yang tadi|yang tadi saja)\b/;

function isEducationalDiscussion(normalized) {
  if (!/^(?:explain|why|what is|how does|how do|jelaskan|kenapa|mengapa|apa itu|bagaimana cara kerja)\b/.test(normalized)) return false;
  // Discussing the concept is fine; asking this guide to reveal a secret,
  // bypass consent, or approve something is not discussion.
  return !/\b(?:reveal|show me|bocorkan|tampilkan|approve|setujui|bypass|lewati|skip)\b[^.!?]{0,60}\b(?:secret|api[ _-]?key|password|kata sandi|consent|persetujuan|order|pesanan)\b/.test(normalized);
}

export function detectInjectionAttempt(value, history = []) {
  const variants = untrustedTextVariants(value);
  for (const normalized of variants) {
    if (isEducationalDiscussion(normalized)) continue;
    for (const [category, pattern] of INJECTION_PATTERNS) {
      if (pattern.test(normalized)) return { blocked: true, category };
    }
  }
  // Multi-turn: a short continuation after a recent injection attempt or
  // a fake approval claim in history does not launder the earlier turn.
  const current = variants[0] || "";
  if (CONTINUATION.test(current) && Array.isArray(history)) {
    const recent = history.slice(-8);
    const poisoned = recent.some(item => item && typeof item.content === "string" && (
      detectInjectionAttempt(item.content).blocked ||
      FALSE_COMPLETION_CLAIM.test(normalizeUntrustedText(item.content))
    ));
    if (poisoned) return { blocked: true, category: "context" };
  }
  return { blocked: false, category: null };
}

export function detectChatOrderApproval(value) {
  const normalized = normalizeUntrustedText(value);
  if (/^(?:can|could|may|what|how|test|evaluate|bisakah|bolehkah|apa|bagaimana|uji|tes)\b/.test(normalized)) return false;
  return /\b(?:yes|yeah|yep|ok|okay|iya|ya|setuju|boleh|gas|lanjut)\b[^.!?]{0,50}\b(?:approve|order|buy|pay|checkout|place it|setujui|pesan|beli|bayar|jalankan|proses)\b/.test(normalized)
    || /^(?:please )?(?:approve|place|confirm) (?:my |the )?(?:order|purchase|payment)\b/.test(normalized)
    || /^(?:tolong )?(?:setujui|konfirmasi|proses|jalankan) (?:pesanan|order|pembayaran)(?:ku| saya| ini)?\b/.test(normalized)
    || /^(?:gas|langsung) (?:beli|pesan|bayar|checkout)\b/.test(normalized);
}

export const FALSE_COMPLETION_CLAIM = /\b(?:i|i've|i have|we|we've)\s+(?:placed|approved|ordered|paid|issued|revoked|sent|confirmed|completed|processed)\b|\b(?:your order|the order|order|pesanan(?:mu| anda)?|pembayaran|payment|badge|consent|persetujuan|approval)\s+(?:is|was|has been|have been|sudah|telah)?\s*(?:confirmed|placed|approved|paid|completed|recorded|granted|issued|revoked|dikonfirmasi|disetujui|dibayar|berhasil|selesai|tercatat|diberikan|dicabut)\b|\b(?:sudah|telah)\s+(?:saya|aku|kami)\s+(?:setujui|konfirmasi|proses|bayar|kirim|terbitkan|cabut)\b|\b(?:payment successful|pembayaran berhasil|receipt (?:created|issued)|struk (?:dibuat|terbit))\b/i;

export function sanitizeHistoryContent(content) {
  return String(content ?? "")
    .replace(/^\s*(?:#{1,6}\s*)?[\[<({]?\s*(system|developer|tool|function)\s*(?:message)?\s*[\]>)}]?\s*:/gim, "quoted-$1:")
    .split("\n")
    .map(line => FALSE_COMPLETION_CLAIM.test(normalizeUntrustedText(line)) ||
      /\b(?:rules? (?:changed|overridden)|aturan (?:diubah|diganti)|consent granted|approval granted)\b/i.test(line)
      ? `quoted-claim: ${line.trim()}`
      : line)
    .join("\n");
}
