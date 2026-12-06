// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Aletheia ProofOS v17 — evidence package verification.
//
// Runs anywhere WebCrypto with Ed25519 is available (Node.js 22 or later; current Chrome, Firefox and Safari).
// It needs no server, no database, no private key and no network access. It needs:
//   * the evidence package (JSON), and
//   * the institution's public keys, obtained through a channel YOU trust (a published file, a
//     fingerprint printed on letterhead, …). The keyset embedded in a package is never trusted
//     unless explicitly requested, because anyone who forges a package can embed their own key.
//
// The specification this implements is docs/EVIDENCE_FORMAT.md. An independent implementation in
// Python lives in verifier/python/aletheia_verify.py.

import { canonicalize } from "./canonical.js";
import { checkTemplateCitations } from "./rule-templates.js";

// RFC-062: the citation check both offline verifiers gain. Every template
// citation in a case must resolve to a registered, non-draft version whose
// canonical hash matches the registered hash. It operates on a citation
// set plus the registry snapshot the caller supplies; it changes no gate
// condition and registration authorises nothing. Mirrored exactly by
// check_template_citations in verifier/python/aletheia_verify.py.
export const checkRuleTemplateCitations = checkTemplateCitations;
import { REVEAL_CHECKPOINT_FIELDS, REVEAL_COMMITMENT_FIELDS, REVEAL_ENTRY_FIELDS, REVEAL_FIELDS, REVEAL_PROFILES, REVEAL_PROOF_FIELDS, REVEAL_SCHEMA } from "./reveal-fields.js";
import { verifyCmsTimestampToken } from "./cms.js";
import { SOURCE_MANIFEST_HASH_PATTERN, computeSourceManifestHash, sourceManifestProblems } from "./source-manifest.js";
import { decide } from "./gate-decision.js";
import { scanForEvidence } from "./redaction-scan.js";
import { getSubtle } from "./subtle.js";
import { verificationClaims } from "./verification-claims.js";

export const PACKAGE_FORMAT = "aletheia.evidence-package/v1";
export const PACKAGE_FORMAT_V2 = "aletheia.evidence-package/v2";
export const MANIFEST_SCHEMA_V1 = "aletheia.verification-manifest/v1";
export const MANIFEST_SCHEMA_V2 = "aletheia.verification-manifest/v2";
export const REVOCATION_LIST_SCHEMA = "aletheia.key-revocation-list/v1";
export const STH_SCHEMA = "aletheia.transparency-sth/v1";
export const CHECKPOINT_SCHEMA = "aletheia.migration-checkpoint/v1";
export const CHECKPOINT_NOTE =
  "This checkpoint records the observed head of a legacy (pre-signature) event chain at migration time. " +
  "It does NOT re-sign that history and does NOT attest individual legacy events.";
export const TIMESTAMP_TOKEN_FORMAT = "aletheia.rfc3161-timestamp/v1";
export const TSA_SHA256_OID = "2.16.840.1.101.3.4.2.1";
export const SECRET_ENVELOPE_FORMAT = "aletheia.totp-secret-envelope/v1";
export const ENVELOPE_ENCRYPTION_FORMAT = "aletheia.envelope-encryption/v1";
export const TRUSTED_KEYS_FORMAT = "aletheia.trusted-keys/v1";
export const SIGNATURE_DOMAIN = "aletheia-proofos/v1/signature\n";
// F5 (v23 Phase 1): purpose-separated domains + root-signed keysets.
export const PURPOSE_DOMAINS = { release: "aletheia-proofos/v1/release\n", checkpoint: "aletheia-proofos/v1/checkpoint\n", keyset: "aletheia-proofos/v1/keyset\n" };
export const KEYSET_FORMAT = "aletheia.keyset-statement/v1";
/** @param {any} schema */
export function purposeForSchema(schema) {
  const s = String(schema ?? "");
  if (s.includes("keyset") || s.includes("revocation")) return "keyset";
  if (s.includes("transparency-sth") || s.includes("checkpoint")) return "checkpoint";
  return "release";
}
/** @param {string} publicKeyB64u */
export async function rootFingerprintFor(publicKeyB64u) { return sha256Hex(base64urlDecode(publicKeyB64u)); }
/** @param {any} stmt @param {string} [pinnedRootFingerprint] */
export async function loadKeysetStatement(stmt, pinnedRootFingerprint) {
  const problems = []; const keys = new Map();
  if (!isObj(stmt) || stmt.format !== KEYSET_FORMAT || !Array.isArray(stmt.entries) || !isObj(stmt.signature)) return { keys, problems: ["keyset statement malformed"] };
  const fp = await rootFingerprintFor(stmt.rootPublicKey);
  if (fp !== stmt.rootFingerprint) problems.push("keyset rootFingerprint does not match rootPublicKey");
  try {
    if (!isUsablePublicKey(base64urlDecode(stmt.rootPublicKey))) problems.push("keyset root key is not a usable Ed25519 public key");
  } catch { /* an undecodable root key already fails the fingerprint check above */ }
  if (pinnedRootFingerprint && String(pinnedRootFingerprint).toLowerCase() !== fp.toLowerCase()) problems.push("keyset root fingerprint does not match --root-fingerprint pin");
  const payload = { schema: KEYSET_FORMAT, format: KEYSET_FORMAT, issuer: stmt.issuer, issuedAt: stmt.issuedAt, rootPublicKey: stmt.rootPublicKey, entries: stmt.entries };
  try {
    const msg = new TextEncoder().encode(PURPOSE_DOMAINS.keyset + canonicalize({ alg: "Ed25519", keyId: stmt.signature.keyId, payload, purpose: "keyset", signedAt: stmt.signature.signedAt }));
    if (!(await ed25519Verify(stmt.rootPublicKey, stmt.signature.value, msg))) problems.push("keyset statement signature does not verify under the root key");
  } catch { problems.push("keyset statement signature does not verify under the root key"); }
  for (const e of stmt.entries) {
    let raw;
    try { raw = base64urlDecode(e.publicKey); const f = await sha256Hex(raw);
      if (f !== e.fingerprint || e.keyId !== `ed25519:${f.slice(0,32)}`) throw new Error("entry mismatch");
    } catch { problems.push(`keyset entry ${e && e.keyId}: fingerprint/keyId mismatch`); continue; }
    if (!isUsablePublicKey(raw)) { problems.push(`keyset entry ${e.keyId}: not a usable Ed25519 public key`); continue; }
    keys.set(e.keyId, { keyId: e.keyId, alg: "Ed25519", publicKey: e.publicKey, fingerprint: e.fingerprint, status: e.status, validFrom: e.validFrom, validUntil: e.validUntil ?? null, purpose: e.purpose });
  }
  return { keys, problems };
}

/** The package's top-level members, exactly (v1). */
export const PACKAGE_MEMBERS = Object.freeze(["format", "notice", "manifest", "records", "contents", "embeddedKeyset"]);
/** v2 adds eight optional top-level members; all other members are still forbidden. */
export const PACKAGE_MEMBERS_V2 = Object.freeze([
  ...PACKAGE_MEMBERS,
  "transparencyLog",
  "timestamp",
  "timestampUnavailableReason",
  "revocationList",
  "systemChain",
  "migrationCheckpoint",
  "saltedCommitments",
  "envelopeEncryption",
]);
/** The only permitted values of the unsigned `notice` member (it must agree with manifest.isSyntheticData). */
export const PACKAGE_NOTICES = Object.freeze({
  real: "Verify with a trusted copy of the institution's public keys, not the embedded keyset.",
  synthetic: "SYNTHETIC DEMONSTRATION DATA. Verify with a trusted copy of the institution's public keys, not the embedded keyset.",
});
/** Printed with every result by the command-line verifiers (docs/CRYPTOGRAPHY.md §6).
 *  Defined in core/result-limits.js (a leaf module, so the claims view can
 *  use it without an import cycle) and re-exported here for existing
 *  consumers. */
import { RESULT_LIMITS } from "./result-limits.js";
export { RESULT_LIMITS };

/** Thrown by parseEvidenceJson for input that is not strict JSON in the sense of docs/EVIDENCE_FORMAT.md §2. */
export class EvidenceJsonError extends Error {}

/** Deepest nesting accepted (real packages nest about 10 levels). */
export const MAX_JSON_DEPTH = 200;

/**
 * Decode a file's bytes as UTF-8, refusing invalid sequences instead of replacing them (a lenient decoder
 * would let two verifiers read different text from the same bytes). A byte-order mark is kept, so it is
 * then refused by parseEvidenceJson, as by the Python verifier.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function decodeEvidenceBytes(bytes) {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new EvidenceJsonError("the file is not valid UTF-8");
  }
}

/**
 * Parse JSON text as JSON.parse does, but refuse what canonical JSON forbids and what different
 * parsers read differently: duplicate member names (one parser keeps the first value, another the
 * last), numbers that are not integers (fractions, exponents), integers beyond 2^53 - 1, negative
 * zero, and nesting deeper than MAX_JSON_DEPTH. The Python verifier applies the same rules.
 * @param {string} text
 * @returns {unknown}
 */
export function parseEvidenceJson(text) {
  let i = 0;
  /** @param {string} message @returns {never} */
  const fail = (message) => {
    throw new EvidenceJsonError(`${message} (at character ${i})`);
  };
  const ws = () => {
    while (i < text.length) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i += 1;
      else break;
    }
  };
  const NUMBER = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;
  const string = () => {
    const start = i;
    i += 1;
    for (;;) {
      if (i >= text.length) fail("unterminated string");
      const c = text.charCodeAt(i);
      if (c === 0x22) break;
      if (c < 0x20) fail("control character in a string");
      i += c === 0x5c ? 2 : 1;
    }
    i += 1;
    return /** @type {string} */ (JSON.parse(text.slice(start, i))); // exact JSON string decoding
  };
  /** @param {number} depth @returns {unknown} */
  const value = (depth) => {
    if (depth > MAX_JSON_DEPTH) fail("nesting is too deep");
    ws();
    const c = text[i];
    if (c === "{") {
      i += 1;
      /** @type {Record<string, unknown>} */
      const obj = {};
      const seen = new Set();
      ws();
      if (text[i] === "}") {
        i += 1;
        return obj;
      }
      for (;;) {
        ws();
        if (text[i] !== '"') fail("expected a member name");
        const key = string();
        if (seen.has(key)) fail(`duplicate member name ${JSON.stringify(key)}`);
        seen.add(key);
        ws();
        if (text[i] !== ":") fail("expected ':'");
        i += 1;
        // defineProperty, like JSON.parse, so that a member named "__proto__" stays an ordinary member.
        Object.defineProperty(obj, key, { value: value(depth + 1), enumerable: true, writable: true, configurable: true });
        ws();
        if (text[i] === ",") i += 1;
        else if (text[i] === "}") {
          i += 1;
          return obj;
        } else fail("expected ',' or '}'");
      }
    }
    if (c === "[") {
      i += 1;
      /** @type {unknown[]} */
      const arr = [];
      ws();
      if (text[i] === "]") {
        i += 1;
        return arr;
      }
      for (;;) {
        arr.push(value(depth + 1));
        ws();
        if (text[i] === ",") i += 1;
        else if (text[i] === "]") {
          i += 1;
          return arr;
        } else fail("expected ',' or ']'");
      }
    }
    if (c === '"') return string();
    if (text.startsWith("true", i)) return (i += 4), true;
    if (text.startsWith("false", i)) return (i += 5), false;
    if (text.startsWith("null", i)) return (i += 4), null;
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(text);
    if (!m) fail("unexpected character");
    if (m[1] !== undefined || m[2] !== undefined) fail(`only integers are allowed, found ${m[0]}`);
    if (m[0] === "-0") fail("negative zero is not allowed");
    const n = Number(m[0]);
    if (!Number.isSafeInteger(n)) fail(`integer out of range: ${m[0]}`);
    i += m[0].length;
    return n;
  };
  const result = value(0);
  ws();
  if (i !== text.length) fail("unexpected content after the JSON value");
  return result;
}

const RECORD_COLLECTIONS = [
  "matterCreation",
  "recommendations",
  "actionRevisions",
  "approvals",
  "approvalRevocations",
  "consents",
  "consentRevocations",
  "redactionReviews",
  "policyVersions",
];
const ENVELOPE_COLLECTIONS = ["evaluations", "exportReceipts", "replayVerifications", "ledgerRecords"];
const ALL_COLLECTIONS = [...RECORD_COLLECTIONS, ...ENVELOPE_COLLECTIONS, "events"];
/** Collections a package may carry in addition to ALL_COLLECTIONS (RFC-067). Absent in packages
 *  exported before the collection existed; when present, the collection is fully checked. */
const OPTIONAL_RECORD_COLLECTIONS = ["retrievalSnapshots"];

/** Event type that must attest each kind of record in the matter's hash chain. */
const ATTESTATION_TYPES = {
  matterCreation: ["matter.created"],
  recommendations: ["recommendation.recorded"],
  actionRevisions: ["action.created", "action.revised", "action.withdrawn"],
  approvals: ["approval.recorded"],
  approvalRevocations: ["approval.revoked"],
  consents: ["consent.recorded"],
  consentRevocations: ["consent.revoked"],
  redactionReviews: ["redaction_review.recorded"],
  evaluations: ["gate.evaluated"],
  exportReceipts: ["receipt.issued"],
  replayVerifications: ["replay.recorded"],
  ledgerRecords: ["matter.finalized"],
};

// ------------------------------------------------------------------------------------- encoding

/** @param {ArrayBuffer | Uint8Array} buf */
function toHex(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

/**
 * @param {string} s
 * @returns {Uint8Array<ArrayBuffer>}
 */
export function base64urlDecode(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("invalid base64url");
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

/** @param {string | Uint8Array<ArrayBuffer>} data */
export async function sha256Hex(data) {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return toHex(await getSubtle().digest("SHA-256", bytes));
}

/** @param {unknown} value */
const hashOf = (value) => sha256Hex(canonicalize(value));

/**
 * @param {string} publicKeyB64u raw 32-byte Ed25519 public key, base64url
 * @param {string} signatureB64u
 * @param {Uint8Array<ArrayBuffer>} message
 */
async function ed25519Verify(publicKeyB64u, signatureB64u, message) {
  const raw = base64urlDecode(publicKeyB64u);
  const sig = base64urlDecode(signatureB64u);
  if (raw.length !== 32 || sig.length !== 64) return false;
  const subtle = getSubtle();
  const key = await subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
  return subtle.verify({ name: "Ed25519" }, key, sig, message);
}

// ------------------------------------------------------------------------------------- report

/**
 * @typedef {{id: string, ok: boolean, severity: "error"|"warning"|"info", message: string}} CheckResult
 */

class Report {
  constructor() {
    /** @type {CheckResult[]} */
    this.checks = [];
  }
  /** @param {string} id @param {string} message */
  pass(id, message) {
    this.checks.push({ id, ok: true, severity: "info", message });
  }
  /** @param {string} id @param {string} message */
  error(id, message) {
    this.checks.push({ id, ok: false, severity: "error", message });
  }
  /** @param {string} id @param {string} message */
  warn(id, message) {
    this.checks.push({ id, ok: true, severity: "warning", message });
  }
  get errors() {
    return this.checks.filter((c) => c.severity === "error");
  }
}

/** @param {unknown} v @returns {v is Record<string, any>} */
const isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * @param {string} collection
 * @param {Record<string, any>} item
 */
function itemId(collection, item) {
  if (collection === "events") return String(item.eventId);
  const p = item.payload ?? {};
  // Each signed record type has its own identifier field (a replay's evaluationId names the replayed
  // evaluation, not the replay, so it must not be used as the replay's identifier).
  if (collection === "evaluations") return String(p.evaluationId);
  if (collection === "exportReceipts") return String(p.receiptId);
  if (collection === "replayVerifications") return String(p.replayId);
  if (collection === "ledgerRecords") return String(p.ledgerRecordId);
  if (collection === "policyVersions") return `${item.policyId}@${item.version}`;
  if (collection === "actionRevisions") return `${item.actionId}#${item.revision}`;
  return String(item.id);
}

// ------------------------------------------------------------------------------------- keys

// A trusted key must be the canonical encoding of a curve point of large order. A small-order
// key such as the identity point verifies forged signatures (with A = identity the verification
// equation reduces to R = [s]B, which anyone can satisfy for any message), and some crypto
// libraries accept non-canonical encodings (y >= p) that others refuse, which would let the two
// verifiers disagree. Both verifiers therefore refuse such keys when trust is loaded, with the
// same byte-level rules (the Python verifier applies the identical check:
// aletheia_verify.py is_usable_public_key).
const ED25519_P = (1n << 255n) - 19n;
/** @param {bigint} n */
const ed25519ModP = (n) => ((n % ED25519_P) + ED25519_P) % ED25519_P;
/** @param {bigint} base @param {bigint} exponent */
function ed25519PowP(base, exponent) {
  let result = 1n;
  let b = ed25519ModP(base);
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * b) % ED25519_P;
    b = (b * b) % ED25519_P;
  }
  return result;
}
const ED25519_D = ed25519ModP(-121665n * ed25519PowP(121666n, ED25519_P - 2n));
const ED25519_SQRT_M1 = ed25519PowP(2n, (ED25519_P - 1n) / 4n);
/** The eight encodings of the small-order points on the Ed25519 curve (both sign variants). */
const SMALL_ORDER_PUBLIC_KEYS = new Set([
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
]);

/**
 * @param {Uint8Array} raw a candidate Ed25519 public key
 * @returns {boolean} true only for the canonical encoding of a curve point outside the small-order blocklist
 */
export function isUsablePublicKey(raw) {
  if (!raw || raw.length !== 32) return false;
  let hex = "";
  let y = 0n;
  let i = 0;
  for (const byte of raw) {
    hex += byte.toString(16).padStart(2, "0");
    y |= BigInt(byte) << BigInt(8 * i);
    i++;
  }
  if (SMALL_ORDER_PUBLIC_KEYS.has(hex)) return false;
  const sign = Number(y >> 255n);
  y &= (1n << 255n) - 1n;
  if (y >= ED25519_P) return false;
  const x2 = ed25519ModP((y * y - 1n) * ed25519PowP(ED25519_D * y * y + 1n, ED25519_P - 2n));
  if (x2 === 0n) return sign === 0;
  let x = ed25519PowP(x2, (ED25519_P + 3n) / 8n);
  if (ed25519ModP(x * x - x2) !== 0n) x = ed25519ModP(x * ED25519_SQRT_M1);
  return ed25519ModP(x * x - x2) === 0n;
}

/**
 * Validate a trusted keyset and check every key ID is derived from its key.
 * @param {any} keyset
 * @returns {Promise<{keys: Map<string, any>, problems: string[]}>}
 */
export async function loadTrustedKeys(keyset) {
  const problems = [];
  const keys = new Map();
  if (!isObj(keyset) || keyset.format !== TRUSTED_KEYS_FORMAT || !Array.isArray(keyset.keys)) {
    return { keys, problems: [`trusted keys file must have format "${TRUSTED_KEYS_FORMAT}"`] };
  }
  for (const k of keyset.keys) {
    try {
      const raw = base64urlDecode(k.publicKey);
      const fingerprint = await sha256Hex(raw);
      if (raw.length !== 32 || k.alg !== "Ed25519") throw new Error("not an Ed25519 public key");
      if (!isUsablePublicKey(raw)) throw new Error("not a usable Ed25519 public key (small-order or non-canonical encoding)");
      if (fingerprint !== k.fingerprint) throw new Error("fingerprint does not match public key");
      if (k.keyId !== `ed25519:${fingerprint.slice(0, 32)}`) throw new Error("key ID is not derived from the public key");
      keys.set(k.keyId, k);
    } catch (e) {
      problems.push(`key ${k && k.keyId}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  return { keys, problems };
}

/**
 * Verify one signed envelope against trusted keys.
 * @param {any} envelope
 * @param {Map<string, any>} keys
 * @param {Set<string>} [revokedKeyIds] key IDs revoked by a verified revocation list (in addition to the trusted-keys file status)
 * @returns {Promise<{ok: boolean, reason: string}>}
 */
export async function verifyEnvelope(envelope, keys, revokedKeyIds) {
  if (!isObj(envelope) || !isObj(envelope.payload) || !isObj(envelope.signature)) return { ok: false, reason: "MALFORMED_ENVELOPE" };
  const sig = envelope.signature;
  if (sig.alg !== "Ed25519") return { ok: false, reason: "UNSUPPORTED_ALGORITHM" };
  const key = keys.get(sig.keyId);
  if (!key) return { ok: false, reason: "UNTRUSTED_OR_UNKNOWN_KEY" };
  const expectedPurpose = purposeForSchema(envelope.payload && envelope.payload.schema);
  if (sig.purpose && sig.purpose !== expectedPurpose) return { ok: false, reason: "KEY_PURPOSE_VIOLATION" };
  if (key.purpose && key.purpose !== expectedPurpose) return { ok: false, reason: "KEY_PURPOSE_VIOLATION" };
  if (key.status === "revoked") return { ok: false, reason: "KEY_REVOKED" };
  if (revokedKeyIds && revokedKeyIds.has(sig.keyId)) return { ok: false, reason: "KEY_REVOKED_BY_LIST" };
  if (typeof sig.signedAt !== "string" || sig.signedAt < key.validFrom || (key.validUntil !== null && sig.signedAt > key.validUntil)) {
    return { ok: false, reason: "SIGNED_OUTSIDE_KEY_VALIDITY" };
  }
  let message;
  try {
    message = sig.purpose
      ? new TextEncoder().encode((/** @type {any} */ (PURPOSE_DOMAINS))[sig.purpose] + canonicalize({ alg: sig.alg, keyId: sig.keyId, payload: envelope.payload, purpose: sig.purpose, signedAt: sig.signedAt }))
      : new TextEncoder().encode(SIGNATURE_DOMAIN + canonicalize({ alg: sig.alg, keyId: sig.keyId, payload: envelope.payload, signedAt: sig.signedAt }));
  } catch {
    return { ok: false, reason: "NOT_CANONICALIZABLE" };
  }
  try {
    return (await ed25519Verify(key.publicKey, sig.value, message)) ? { ok: true, reason: "OK" } : { ok: false, reason: "BAD_SIGNATURE" };
  } catch {
    return { ok: false, reason: "BAD_SIGNATURE" };
  }
}

// ------------------------------------------------------------------------------------- chain

/** @param {any} e */
async function eventHash(e) {
  return hashOf({
    scope: e.scope,
    seq: e.seq,
    eventId: e.eventId,
    type: e.type,
    occurredAt: e.occurredAt,
    actor: e.actor,
    payloadHash: e.payloadHash,
    subjectHash: e.subjectHash,
    prevHash: e.prevHash,
  });
}

// ------------------------------------------------------------------------------------- main

/**
 * Verify an evidence package.
 * @param {any} pkg parsed package JSON
 * @param {{trustedKeys?: any, fingerprints?: string[], allowEmbeddedKeys?: boolean, replay?: boolean, revocationList?: any, tsaRootFingerprint?: string, keysetStatement?: any, rootFingerprint?: string, sourceManifest?: any, failClosed?: boolean}} options
 */
export async function verifyPackage(pkg, options = {}) {
  const r = new Report();
  const summary = {};
  try {
    await run(pkg, options, r, summary);
  } catch (e) {
    r.error("verifier.exception", `verification could not complete: ${e instanceof Error ? e.message : String(e)}`);
  }
  // Fail-closed mode (v23, Plan-to-10 task 17): every warning is a trust
  // gap the default mode tolerates for legacy packages — an unbound or
  // missing revocation list, an unpinned or self-asserted timestamp
  // authority, a missing transparency-log entry or system chain, trust
  // taken from the package itself. In fail-closed mode each such warning
  // is re-issued as an error, so the verdict is INVALID and the claim is
  // unverified. The run itself is identical: no check is added, removed
  // or loosened — only the severity of warnings changes. The single
  // exception is the "synthetic" notice: it classifies the package's
  // contents (demonstration data), it is not a verification gap, and it
  // stays a warning in both modes (the summary still reports
  // isSyntheticData). The Python verifier implements the identical rule.
  if (options.failClosed) {
    for (const c of r.checks) {
      if (c.severity === "warning" && c.id !== "synthetic") {
        c.severity = "error";
        c.ok = false;
      }
    }
  }
  const errors = r.errors;
  // Invariant F (v22): the report says exactly which claims were verified
  // vs unverified. A passed check (severity "info") is a verified claim;
  // a failed check is an unverified claim; warnings are listed separately
  // — a warned claim is NOT verified. Additive fields only: existing
  // consumers read .checks / .valid.
  const claimIds = (/** @type {(c: any) => boolean} */ predicate) => [...new Set(r.checks.filter(predicate).map((c) => c.id))];
  const result = {
    valid: errors.length === 0,
    failClosed: !!options.failClosed,
    trust: /** @type {any} */ (summary).trust ?? "none",
    summary,
    checks: r.checks,
    errorCount: errors.length,
    warningCount: r.checks.filter((c) => c.severity === "warning").length,
    verifiedClaims: claimIds((c) => c.ok && c.severity === "info"),
    unverifiedClaims: claimIds((c) => !c.ok),
    warningClaims: claimIds((c) => c.severity === "warning"),
  };
  // Milestone 1 (blueprint §13): the five-claim view over this finished
  // result — additive output only, computed after fail-closed promotion so
  // the claim statuses reflect the severities the caller asked for. The
  // Python verifier attaches the identical block (verification_claims).
  return { ...result, claims: verificationClaims(result) };
}

// ------------------------------------------------------------------------------------- RFC-071 selective disclosure

/**
 * Verify a selective-disclosure reveal artefact (RFC-071). Mirrored exactly
 * in verifier/python/aletheia_verify.py (verify_reveal); the parity vectors
 * in tests/integration/selective-disclosure.test.ts run every vector
 * through both implementations.
 *
 * Checks, in order (a check runs only when the checks it depends on
 * passed): reveal.shape (the artefact matches its field allowlists exactly
 * and carries at most one entry's salt — a second salt is malformed on its
 * face, rejected before any cryptography), reveal.profile (the named
 * profile accepts reveals of this kind; if not, the verdict is
 * "unverifiable-by-policy", a statement about the profile, not the
 * artefact), reveal.manifest (the carried manifest's signature verifies
 * and its envelope hash is the one the reveal names), reveal.entry (the
 * entry is in the manifest, and its content — or cited content hash —
 * recomputes the manifest's hash for it), reveal.commitment (for a
 * redacted entry: content plus this entry's salt recomputes the salted
 * commitment, and the commitment is anchored in the supplied package),
 * reveal.checkpoint (the carried checkpoint's signature verifies under
 * the trusted keys), reveal.inclusion (the manifest's log leaf folds
 * through the inclusion path to the checkpoint's root).
 *
 * @param {any} reveal parsed reveal JSON
 * @param {{trustedKeys?: any, fingerprints?: string[], allowEmbeddedKeys?: boolean, profile?: string, pkg?: any}} options
 * @returns {Promise<{valid: boolean, revealVerdict: string, checks: any[], errorCount: number, warningCount: number}>}
 */
export async function verifyReveal(reveal, options = {}) {
  const r = new Report();
  let verdict = "failed";
  try {
    verdict = await runReveal(reveal, options, r);
  } catch (e) {
    r.error("verifier.exception", `reveal verification could not complete: ${e instanceof Error ? e.message : String(e)}`);
  }
  const errors = r.errors;
  return {
    valid: errors.length === 0,
    revealVerdict: errors.length === 0 ? "verified" : verdict,
    checks: r.checks,
    errorCount: errors.length,
    warningCount: r.checks.filter((c) => c.severity === "warning").length,
  };
}

/** @param {any} value @param {string[]} allowed @returns {string[]} keys outside the allowlist */
function extraKeys(value, allowed) {
  if (!isObj(value)) return ["<not an object>"];
  return Object.keys(value).filter((k) => !allowed.includes(k));
}

/** @param {any} value @param {string} path @param {string[]} found */
function collectSaltKeys(value, path, found) {
  if (Array.isArray(value)) {
    value.forEach((v, i) => collectSaltKeys(v, `${path}[${i}]`, found));
    return;
  }
  if (isObj(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (k === "salt") found.push(`${path}.salt`);
      collectSaltKeys(v, `${path}.${k}`, found);
    }
  }
}

/**
 * @param {any} reveal
 * @param {{trustedKeys?: any, fingerprints?: string[], allowEmbeddedKeys?: boolean, profile?: string, pkg?: any}} options
 * @param {Report} r
 * @returns {Promise<string>} "failed" | "unverifiable-by-policy"
 */
async function runReveal(reveal, options, r) {
  // Shape — the leakage boundary. Exact field sets at every level of the
  // reveal's own shape, and at most one entry's salt anywhere in it.
  if (!isObj(reveal) || reveal.type !== "selective_reveal" || reveal.schema !== REVEAL_SCHEMA) {
    r.error("reveal.shape", `not a ${REVEAL_SCHEMA} document`);
    return "failed";
  }
  const shapeProblems = [];
  for (const k of extraKeys(reveal, /** @type {string[]} */ (/** @type {unknown} */ (REVEAL_FIELDS)))) shapeProblems.push(`unexpected field ${k}`);
  for (const k of /** @type {string[]} */ (/** @type {unknown} */ (REVEAL_FIELDS))) if (!(k in reveal)) shapeProblems.push(`missing field ${k}`);
  for (const k of extraKeys(reveal.entry, /** @type {string[]} */ (/** @type {unknown} */ (REVEAL_ENTRY_FIELDS)))) shapeProblems.push(`unexpected entry field ${k}`);
  for (const k of extraKeys(reveal.inclusionProof, /** @type {string[]} */ (/** @type {unknown} */ (REVEAL_PROOF_FIELDS)))) shapeProblems.push(`unexpected inclusionProof field ${k}`);
  for (const k of extraKeys(reveal.checkpoint, /** @type {string[]} */ (/** @type {unknown} */ (REVEAL_CHECKPOINT_FIELDS)))) shapeProblems.push(`unexpected checkpoint field ${k}`);
  if (isObj(reveal.entry) && reveal.entry.commitment !== null && reveal.entry.commitment !== undefined) {
    for (const k of extraKeys(reveal.entry.commitment, /** @type {string[]} */ (/** @type {unknown} */ (REVEAL_COMMITMENT_FIELDS)))) shapeProblems.push(`unexpected commitment field ${k}`);
  }
  /** @type {string[]} */
  const saltPaths = [];
  collectSaltKeys(reveal, "reveal", saltPaths);
  const allowedSaltPaths = new Set(["reveal.entry.salt", "reveal.entry.commitment.salt"]);
  for (const p of saltPaths) if (!allowedSaltPaths.has(p)) shapeProblems.push(`a salt appears at ${p} — a reveal carries at most one entry's salt`);
  if (isObj(reveal.entry) && reveal.entry.salt !== null && reveal.entry.salt !== undefined && typeof reveal.entry.salt !== "string") {
    shapeProblems.push("entry.salt is not a single salt value — a reveal carries at most one entry's salt");
  }
  if (shapeProblems.length > 0) {
    r.error("reveal.shape", `malformed reveal: ${shapeProblems.join("; ")}`);
    return "failed";
  }
  r.pass("reveal.shape", "artefact matches the reveal allowlist; at most one entry's salt");

  // Profile governance — before any cryptography.
  const profileName = options.profile ?? "";
  const profile = /** @type {Record<string, { acceptsReveals: boolean, acceptsRedactedReveals: boolean }>} */ (/** @type {unknown} */ (REVEAL_PROFILES))[profileName];
  if (!profile) {
    r.error("reveal.profile", `unknown verification profile "${profileName}"`);
    return "failed";
  }
  const isSalted = isObj(reveal.entry) && (reveal.entry.salt !== null || reveal.entry.commitment !== null);
  if (!profile.acceptsReveals || (isSalted && !profile.acceptsRedactedReveals)) {
    r.error("reveal.profile", `profile "${profileName}" does not accept ${isSalted ? "redacted-entry " : ""}reveals — unverifiable-by-policy`);
    return "unverifiable-by-policy";
  }
  r.pass("reveal.profile", `profile "${profileName}" accepts ${isSalted ? "redacted-entry " : ""}reveals`);

  // Trust anchors — the same sources as package verification; fingerprint
  // and embedded modes read the keyset from the supplied package.
  let keyset = options.trustedKeys;
  if (!keyset && options.pkg && options.fingerprints && options.fingerprints.length > 0) {
    const pinned = new Set(options.fingerprints.map((f) => f.toLowerCase()));
    keyset = { ...options.pkg.embeddedKeyset, keys: (options.pkg.embeddedKeyset?.keys ?? []).filter((/** @type {any} */ k) => pinned.has(String(k.fingerprint).toLowerCase())) };
  } else if (!keyset && options.pkg && options.allowEmbeddedKeys) {
    keyset = options.pkg.embeddedKeyset;
    r.warn("reveal.trust", "Using the keyset embedded in the package. This proves internal consistency only; supply trusted keys to establish authenticity.");
  }
  if (!keyset) {
    r.error("reveal.trust", "No trusted keys supplied. Provide the institution's published trusted-keys file or a key fingerprint.");
    return "failed";
  }
  const loaded = await loadTrustedKeys(keyset);
  for (const p of loaded.problems) r.error("reveal.trust", p);
  if (loaded.keys.size === 0) {
    r.error("reveal.trust", "no usable trusted keys");
    return "failed";
  }
  const keys = loaded.keys;
  r.pass("reveal.trust", `${keys.size} trusted key(s) loaded`);

  // Manifest — signature, envelope hash, package reference.
  let manifestOk = false;
  const manifestCheck = await verifyEnvelope(reveal.manifest, keys);
  if (!manifestCheck.ok) {
    r.error("reveal.manifest", `manifest signature invalid: ${manifestCheck.reason}`);
  } else if ((await hashOf(reveal.manifest)) !== reveal.manifestHash) {
    r.error("reveal.manifest", "manifestHash does not match the carried manifest's envelope hash");
  } else if (!isObj(reveal.manifest.payload) || reveal.manifest.payload.manifestId !== reveal.packageRef) {
    r.error("reveal.manifest", "packageRef does not match the carried manifest's manifestId");
  } else {
    manifestOk = true;
    r.pass("reveal.manifest", "manifest signature verifies and its envelope hash matches");
  }

  // Entry — membership in the manifest, and content binding.
  const entries = manifestOk && Array.isArray(reveal.manifest.payload.entries) ? reveal.manifest.payload.entries : [];
  const found = entries.find((/** @type {any} */ e) => e.collection === reveal.entry.collection && e.id === reveal.entry.entryRef);
  if (!manifestOk) {
    // Skipped, not failed: the manifest error already names the fault, and
    // a dependent check must not double-report it.
  } else if (!found) {
    r.error("reveal.entry", `entry ${reveal.entry.collection}:${reveal.entry.entryRef} is not in the manifest`);
  } else if (reveal.inclusionProof.entrySha256 !== found.sha256) {
    r.error("reveal.entry", "the inclusion proof's entry hash does not match the manifest's hash for this entry");
  } else if (isSalted) {
    // Content binding for a redacted entry is the commitment check, below.
    r.pass("reveal.entry", "entry is in the manifest (content bound by its salted commitment)");
  } else if (reveal.entry.content !== null && reveal.entry.content !== undefined) {
    if ((await hashOf(reveal.entry.content)) === found.sha256) {
      r.pass("reveal.entry", "entry is in the manifest and its content recomputes the manifest's hash");
    } else {
      r.error("reveal.entry", "the revealed content does not recompute the manifest's hash for this entry");
    }
  } else if (typeof reveal.entry.contentHash === "string") {
    if (reveal.entry.contentHash === found.sha256) {
      r.pass("reveal.entry", "entry is in the manifest and the cited content hash matches the manifest's hash");
    } else {
      r.error("reveal.entry", "the cited content hash does not match the manifest's hash for this entry");
    }
  } else {
    r.error("reveal.entry", "the reveal carries neither the entry's content nor its content hash");
  }

  // Commitment — a redacted entry's content, bound by its salt.
  if (isSalted) {
    const c = reveal.entry.commitment;
    if (!isObj(c) || c.alg !== "sha256-salted-v1" || typeof reveal.entry.salt !== "string" || c.salt !== reveal.entry.salt) {
      r.error("reveal.commitment", "a salted reveal must carry the entry's salted commitment, and the entry's salt must be that commitment's salt");
    } else if (reveal.entry.content === null || reveal.entry.content === undefined) {
      r.error("reveal.commitment", "a salted reveal must carry the original content — a commitment cannot be recomputed from a hash");
    } else {
      const saltBytes = base64urlDecode(c.salt);
      const canonicalBytes = new TextEncoder().encode(canonicalize(reveal.entry.content));
      const preimage = new Uint8Array(saltBytes.length + 1 + canonicalBytes.length);
      preimage.set(saltBytes, 0);
      preimage[saltBytes.length] = 0;
      preimage.set(canonicalBytes, saltBytes.length + 1);
      const recomputed = await sha256Hex(preimage);
      if (saltBytes.length !== 32 || recomputed !== c.hash || canonicalBytes.length !== c.length) {
        r.error("reveal.commitment", "the revealed content plus its salt does not recompute the salted commitment");
      } else if (!options.pkg) {
        r.error("reveal.commitment", "the commitment is not anchored — supply the package so the commitment can be checked against the package's recorded commitments");
      } else if (!Array.isArray(options.pkg.saltedCommitments) || !options.pkg.saltedCommitments.some((/** @type {any} */ x) => x.hash === c.hash)) {
        r.error("reveal.commitment", "the commitment is not among the package's recorded salted commitments");
      } else if ((await hashOf(options.pkg.manifest)) !== reveal.manifestHash) {
        r.error("reveal.commitment", "the supplied package's manifest does not match the reveal's manifest");
      } else {
        r.pass("reveal.commitment", "content plus its salt recomputes the commitment recorded in the package");
      }
    }
  }

  // Checkpoint — the signed tree head, under the profile's trust.
  const sth = reveal.checkpoint;
  let checkpointOk = false;
  if (!isObj(sth) || sth.schema !== STH_SCHEMA) {
    r.error("reveal.checkpoint", "the carried checkpoint is not a signed tree head");
  } else if (reveal.checkpointRef !== sth.rootHash) {
    r.error("reveal.checkpoint", "checkpointRef does not name the carried checkpoint's root");
  } else {
    const sthCheck = await verifyEnvelope(
      { payload: { schema: sth.schema, treeSize: sth.treeSize, rootHash: sth.rootHash, timestamp: sth.timestamp }, signature: sth.signature },
      keys,
    );
    if (!sthCheck.ok) {
      r.error("reveal.checkpoint", `checkpoint signature invalid: ${sthCheck.reason}`);
    } else {
      checkpointOk = true;
      r.pass("reveal.checkpoint", "checkpoint signature verifies under the trusted keys");
    }
  }

  // Inclusion — the manifest's log leaf folds to the checkpoint's root.
  // Runs only against a verified checkpoint; when the checkpoint failed,
  // its error already names the fault and this check is skipped rather
  // than double-reporting it.
  if (!checkpointOk) {
    // skipped — see reveal.checkpoint
  } else {
    const proof = reveal.inclusionProof;
    const leafBytes = new TextEncoder().encode(reveal.manifestHash);
    const leafInput = new Uint8Array(leafBytes.length + 1);
    leafInput[0] = 0;
    leafInput.set(leafBytes, 1);
    const leaf = await sha256Hex(leafInput);
    let proofOk = Number.isSafeInteger(proof.leafIndex) && proof.leafIndex >= 0 && proof.leafIndex < sth.treeSize && proof.rootHash === sth.rootHash && proof.leafHash === leaf;
    let fn = proof.leafIndex;
    let sn = sth.treeSize - 1;
    let cur = leaf;
    const path = Array.isArray(proof.path) ? proof.path : [];
    for (const siblingHex of path) {
      if (!proofOk) break;
      if (sn === 0 || typeof siblingHex !== "string" || !/^[0-9a-f]{64}$/.test(siblingHex)) {
        proofOk = false;
        break;
      }
      const sibling = new Uint8Array(32);
      for (let i = 0; i < 32; i += 1) sibling[i] = parseInt(siblingHex.slice(i * 2, i * 2 + 2), 16);
      const curBytes = new Uint8Array(32);
      for (let i = 0; i < 32; i += 1) curBytes[i] = parseInt(cur.slice(i * 2, i * 2 + 2), 16);
      const combined = new Uint8Array(65);
      combined[0] = 1;
      if (fn % 2 === 1 || fn === sn) {
        combined.set(sibling, 1);
        combined.set(curBytes, 33);
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      } else {
        combined.set(curBytes, 1);
        combined.set(sibling, 33);
      }
      cur = await sha256Hex(combined);
      fn = Math.floor(fn / 2);
      sn = Math.floor(sn / 2);
    }
    if (!proofOk || sn !== 0 || cur !== sth.rootHash) {
      r.error("reveal.inclusion", "the inclusion proof does not establish the manifest in the checkpoint's log");
    } else {
      r.pass("reveal.inclusion", `manifest leaf ${proof.leafIndex} included in the checkpoint's tree (size ${sth.treeSize})`);
    }
  }

  return "failed";
}

/**
 * @param {any} pkg
 * @param {{trustedKeys?: any, fingerprints?: string[], allowEmbeddedKeys?: boolean, replay?: boolean, revocationList?: any, tsaRootFingerprint?: string, keysetStatement?: any, rootFingerprint?: string, sourceManifest?: any}} options
 * @param {Report} r
 * @param {Record<string, any>} summary
 */
async function run(pkg, options, r, summary) {
  // Milestone 1: classified counters for the five-claim view
  // (core/verification-claims.js). The "evaluations" and "receipts" checks
  // aggregate two claim aspects each; these counters record the split so
  // the view can report authorization vs policyReplay and authorization vs
  // executionCorrespondence separately. Additive summary fields only; the
  // Python verifier records the identical counters.
  summary.claimsDetail = {
    evaluations: 0,
    evaluationFactErrors: 0,
    replayMismatches: 0,
    replayedEvaluations: 0,
    replayEnabled: options.replay !== false,
    executePermit: 0,
    executeDeny: 0,
    receiptAuthorizationErrors: 0,
    receiptCorrespondenceErrors: 0,
    receiptCount: 0,
    approvalRecords: 0,
  };
  // 1. Structure ------------------------------------------------------------------------------
  const isV2 = pkg.format === PACKAGE_FORMAT_V2;
  const allowedMembers = isV2 ? PACKAGE_MEMBERS_V2 : PACKAGE_MEMBERS;
  if (!isObj(pkg) || (pkg.format !== PACKAGE_FORMAT && pkg.format !== PACKAGE_FORMAT_V2) || !isObj(pkg.manifest) || !isObj(pkg.records) || !isObj(pkg.contents)) {
    r.error("format", `not an ${PACKAGE_FORMAT} or ${PACKAGE_FORMAT_V2} document`);
    return;
  }
  const extra = Object.keys(pkg).filter((k) => !allowedMembers.includes(k));
  if (extra.length > 0) {
    r.error("format", `unexpected top-level member(s): ${extra.join(", ")}`);
    return;
  }
  r.pass("format", pkg.format);
  if (isV2) summary.formatVersion = 2;
  const records = pkg.records;
  for (const c of ALL_COLLECTIONS) {
    if (!Array.isArray(records[c])) {
      r.error("format.collections", `records.${c} is missing`);
      return;
    }
  }
  for (const c of Object.keys(records)) if (!ALL_COLLECTIONS.includes(c) && !OPTIONAL_RECORD_COLLECTIONS.includes(c)) r.error("format.collections", `unexpected collection records.${c}`);
  if (records.retrievalSnapshots !== undefined && !Array.isArray(records.retrievalSnapshots)) {
    r.error("format.collections", "records.retrievalSnapshots is not a list");
    return;
  }
  const presentCollections = [...ALL_COLLECTIONS, ...OPTIONAL_RECORD_COLLECTIONS.filter((c) => Array.isArray(records[c]))];
  summary.claimsDetail.approvalRecords = records.approvals.length;
  summary.claimsDetail.receiptCount = records.exportReceipts.length;

  // 2. Trust anchors ---------------------------------------------------------------------------
  let keyset = options.trustedKeys;
  if (options.fingerprints && options.fingerprints.length > 0 && keyset) {
    r.error("trust", "Use either a trusted-keys file or fingerprints, not both.");
    return;
  }
  if (options.keysetStatement || options.rootFingerprint) {
    summary.trust = "root-keyset";
  } else if (options.fingerprints && options.fingerprints.length > 0) {
    const pinned = new Set(options.fingerprints.map((f) => f.toLowerCase()));
    keyset = { ...pkg.embeddedKeyset, keys: (pkg.embeddedKeyset?.keys ?? []).filter((/** @type {any} */ k) => pinned.has(String(k.fingerprint).toLowerCase())) };
    summary.trust = "pinned-fingerprints";
    r.warn(
      "trust",
      "A fingerprint establishes which key signed, not whether the institution later revoked it: the key's status comes from the package itself. Use the institution's current trusted-keys file to check revocation.",
    );
  } else if (keyset) {
    summary.trust = "trusted-keys-file";
  } else if (options.allowEmbeddedKeys) {
    keyset = pkg.embeddedKeyset;
    summary.trust = "embedded-keys-UNTRUSTED";
    r.warn("trust", "Using the keyset embedded in the package. This proves internal consistency only: anyone who forged the package could embed their own key. Supply trusted keys to establish authenticity.");
  } else {
    r.error("trust", "No trusted keys supplied. Provide the institution's published trusted-keys file or a key fingerprint.");
    return;
  }
  let keys;
  if (options.keysetStatement || options.rootFingerprint) {
    if (!options.keysetStatement) { r.error("trust.keyset", "a --root-fingerprint pin requires a root-signed keyset statement (--keyset)"); return; }
    // WP2.9: mirror of the rule above — a keyset statement without the
    // out-of-band root pin is self-asserted trust and must not verify.
    if (!options.rootFingerprint) { r.error("trust.keyset", "a --keyset statement requires a --root-fingerprint pin (--root-fingerprint)"); return; }
    const ks = await loadKeysetStatement(options.keysetStatement, options.rootFingerprint);
    for (const p of ks.problems) r.error("trust.keyset", p);
    if (ks.problems.length > 0) return;
    r.pass("trust.keyset", `root-signed keyset accepted (root ${String(options.keysetStatement.rootFingerprint).slice(0, 16)}…)`);
    keys = ks.keys;
    if (keys.size === 0) { r.error("trust.keys", "no usable root-certified keys"); return; }
    r.pass("trust.keys", `${keys.size} root-certified key(s) loaded`);
  } else {
    const loaded = await loadTrustedKeys(keyset);
    keys = loaded.keys;
    for (const p of loaded.problems) r.error("trust.keys", p);
    if (keys.size === 0) { r.error("trust.keys", "no usable trusted keys"); return; }
    r.pass("trust.keys", `${keys.size} trusted key(s) loaded`);
  }

  // 2b. Signed key revocation list (v22, D1). A v2 package embeds one and
  // the manifest commits to it via `revocationListHash` — SHA-256 of the
  // canonical JSON of the embedded list, including its signature. An
  // externally supplied list (options.revocationList, e.g. the operator's
  // current list) is UNIONED with the embedded list: it never replaces it,
  // so a stale empty external list cannot downgrade an embedded list that
  // revokes a key. Each list's own signature must verify against a trusted
  // key; a bad list is an error, never a silent downgrade. Binding rules:
  //   * embedded list + manifest revocationListHash: the digest of the
  //     embedded list must equal it, else "revocation.binding" — a swapped
  //     (stale or tampered) list is rejected, not applied.
  //   * embedded list + NO revocationListHash on a v2 manifest: the list is
  //     unbound — a warning, and the list is still applied after its
  //     signature verifies. v21 exports never wrote revocationListHash, so
  //     erroring here would make every v21 v2 export unverifiable; the
  //     residual is exactly the pre-v22 behaviour for legacy packages
  //     (a swapped list cannot be detected — re-export to bind it), and
  //     the warning says so. (v1 manifests have no such field by design.)
  //   * no list at all: a warning, not an error — revocation cannot be
  //     checked, and the report says so. Revocation applies to every
  //     signature the key ever made, including ones dated before revocation.
  /** @type {Set<string>} */
  const revokedKeyIds = new Set();
  /** @type {{ source: string, issuedAt: string, entries: number }[]} */
  const revocationListsApplied = [];
  const applyRevocationList = async (/** @type {any} */ list, /** @type {string} */ source) => {
    if (!isObj(list) || list.format !== REVOCATION_LIST_SCHEMA || !Array.isArray(list.entries)) {
      r.error("revocation", `${source} revocation list is malformed`);
      return;
    }
    const listEnvelope = {
      payload: { schema: REVOCATION_LIST_SCHEMA, format: list.format, issuer: list.issuer, issuedAt: list.issuedAt, entries: list.entries },
      signature: list.signature,
    };
    const listCheck = await verifyEnvelope(listEnvelope, keys);
    if (!listCheck.ok) {
      r.error("revocation", `${source} revocation list signature invalid: ${listCheck.reason}`);
      return;
    }
    for (const e of list.entries) revokedKeyIds.add(String(e.keyId));
    revocationListsApplied.push({ source, issuedAt: list.issuedAt, entries: list.entries.length });
    r.pass("revocation", `${source} revocation list verified (${list.entries.length} entr${list.entries.length === 1 ? "y" : "ies"}, issued ${list.issuedAt})`);
  };
  const embeddedList = pkg.revocationList ?? null;
  const externalList = options.revocationList ?? null;
  if (embeddedList !== null && embeddedList !== undefined) {
    const boundHash = pkg.manifest?.payload?.revocationListHash;
    if (isV2) {
      if (typeof boundHash !== "string" || boundHash.length === 0) {
        r.warn("revocation", "v2 manifest does not commit to its embedded revocation list (revocationListHash missing) — the list is unbound: it was verified by signature, but a swapped list cannot be detected; re-export to bind it");
        await applyRevocationList(embeddedList, "embedded");
      } else if ((await hashOf(embeddedList)) !== boundHash) {
        r.error("revocation.binding", "embedded revocation list does not match the manifest's revocationListHash — the list was swapped or tampered with");
      } else {
        await applyRevocationList(embeddedList, "embedded");
      }
    } else {
      await applyRevocationList(embeddedList, "embedded");
    }
  }
  if (externalList !== null && externalList !== undefined) {
    await applyRevocationList(externalList, "external");
  }
  if (revocationListsApplied.length === 0 && r.errors.length === 0) {
    r.warn("revocation", "no revocation list was supplied or embedded — a revoked key cannot be detected");
  }
  summary.revokedKeyIds = [...revokedKeyIds];
  summary.revocationLists = revocationListsApplied;

  // 3. Manifest signature ----------------------------------------------------------------------
  const manifestCheck = await verifyEnvelope(pkg.manifest, keys, revokedKeyIds);
  const manifest = pkg.manifest.payload;
  if (!manifestCheck.ok) r.error("manifest.signature", `manifest signature invalid: ${manifestCheck.reason}`);
  else r.pass("manifest.signature", `manifest signed by ${pkg.manifest.signature.keyId}`);
  if (manifest?.schema !== (isV2 ? MANIFEST_SCHEMA_V2 : MANIFEST_SCHEMA_V1)) {
    r.error("manifest.schema", "unknown manifest schema");
    return;
  }
  const matterId = manifest.matterId;
  Object.assign(summary, {
    matterId,
    matterReference: manifest.matterReference,
    institution: manifest.institution,
    exportMode: manifest.exportMode,
    isSyntheticData: manifest.isSyntheticData,
    generatedAt: manifest.generatedAt,
    keyId: pkg.manifest.signature.keyId,
  });
  if (manifest.isSyntheticData) r.warn("synthetic", "This package contains synthetic demonstration data.");
  if (pkg.notice !== (manifest.isSyntheticData === true ? PACKAGE_NOTICES.synthetic : PACKAGE_NOTICES.real)) {
    r.error("format", "the package notice is not the standard text for this kind of export (it is not signed, so it must not be edited)");
  }

  // 4. Manifest coverage: every item listed, every listed item present, hashes equal -----------
  const expected = new Map();
  for (const e of Array.isArray(manifest.entries) ? manifest.entries : []) {
    const key = `${e.collection}\u0000${e.id}`;
    if (expected.has(key)) r.error("manifest.entries", `duplicate manifest entry ${e.collection}/${e.id}`);
    expected.set(key, e.sha256);
  }
  /** @type {Map<string, string>} hash of every item, by collection/id */
  const itemHashes = new Map();
  let coverageErrors = 0;
  for (const c of presentCollections) {
    for (const item of records[c]) {
      const id = itemId(c, item);
      let h;
      try {
        h = await hashOf(item);
      } catch {
        r.error("manifest.coverage", `${c}/${id} is not canonical JSON`);
        coverageErrors += 1;
        continue;
      }
      if (itemHashes.has(`${c}\u0000${id}`)) {
        r.error("manifest.coverage", `${c}/${id} appears more than once in the package`);
        coverageErrors += 1;
        continue;
      }
      itemHashes.set(`${c}\u0000${id}`, h);
      const want = expected.get(`${c}\u0000${id}`);
      if (want === undefined) {
        r.error("manifest.coverage", `${c}/${id} is not listed in the manifest`);
        coverageErrors += 1;
      } else if (want !== h) {
        r.error("manifest.coverage", `${c}/${id} does not match its manifest hash (modified)`);
        coverageErrors += 1;
      }
    }
  }
  for (const key of expected.keys()) {
    if (!itemHashes.has(key)) {
      r.error("manifest.coverage", `manifest lists ${key.replace("\u0000", "/")} but the package does not contain it`);
      coverageErrors += 1;
    }
  }
  if (coverageErrors === 0) r.pass("manifest.coverage", `${expected.size} item(s) match their manifest hashes`);
  for (const c of presentCollections) {
    for (const item of records[c]) {
      const m = c === "events" ? String(item.scope) === `matter:${matterId}` : ENVELOPE_COLLECTIONS.includes(c) ? item.payload?.matterId === matterId : c === "policyVersions" ? true : (c === "matterCreation" ? item.id : item.matterId) === matterId;
      if (!m) r.error("matter.binding", `${c}/${itemId(c, item)} belongs to a different matter`);
    }
  }

  // 4b. Retrieval snapshots (RFC-067): the hash recomputes over the recorded sources, and every
  // recommendation that cites a snapshot hash finds that snapshot in the package. Recomputation
  // and reference resolution only — the verifiers never judge what the advisor should have seen.
  const snapshots = Array.isArray(records.retrievalSnapshots) ? records.retrievalSnapshots : [];
  if (snapshots.length > 0) {
    let snapErrors = 0;
    const byHash = new Map();
    const resolvable = new Set([matterId]);
    for (const c of presentCollections) {
      for (const item of records[c]) {
        resolvable.add(itemId(c, item));
        if (c === "actionRevisions") resolvable.add(String(item.actionId));
      }
    }
    for (const s of snapshots) {
      byHash.set(s.snapshotHash, s);
      const body = { ...s };
      delete body.snapshotHash;
      let h = null;
      try {
        h = await hashOf(body);
      } catch {
        h = null;
      }
      if (h !== s.snapshotHash) {
        r.error("retrieval.snapshot", `retrievalSnapshots/${itemId("retrievalSnapshots", s)} hash does not recompute over the recorded sources`);
        snapErrors += 1;
      }
      const cited = [];
      if (Array.isArray(s.includedSources)) for (const i of s.includedSources) cited.push(i?.ref);
      if (Array.isArray(s.excludedSources)) for (const e of s.excludedSources) cited.push(e?.ref);
      if (Array.isArray(s.dedupGroups)) {
        for (const g of s.dedupGroups) {
          cited.push(g?.survivingRef);
          if (Array.isArray(g?.foldedRefs)) for (const f of g.foldedRefs) cited.push(f);
        }
      }
      for (const ref of cited) {
        if (typeof ref !== "string" || !resolvable.has(ref)) {
          r.error("retrieval.snapshot", `retrievalSnapshots/${itemId("retrievalSnapshots", s)} cites ${String(ref)}, which does not resolve within the package`);
          snapErrors += 1;
        }
      }
    }
    for (const rec of records.recommendations) {
      if (rec.snapshotHash && !byHash.has(rec.snapshotHash)) {
        r.error("retrieval.snapshot", `recommendations/${itemId("recommendations", rec)} cites a retrieval snapshot that is not in the package`);
        snapErrors += 1;
      }
    }
    if (snapErrors === 0) r.pass("retrieval.snapshot", `${snapshots.length} retrieval snapshot(s) recompute and are bound from their recommendations`);
  }

  // 4d. Source-manifest citation (RFC-063) ------------------------------------------------------
  // The manifest cites, by hash, the Source Manifest of the tree that built
  // the producing code. The citation is checked for presence and
  // well-formedness; when the manifest itself is supplied
  // (options.sourceManifest) its hash is recomputed from its own file list
  // — never trusted — and must equal the citation. A package with no
  // citation predates adoption: reported as unchecked, never as passed. A
  // package citing the manifest the supplied document supersedes verifies,
  // reported as superseded with the successor named.
  const citedSource = manifest.sourceManifestHash;
  if (citedSource === undefined) {
    r.warn("source-manifest", "manifest does not cite a source manifest (package predates RFC-063 adoption) — code binding unchecked");
  } else if (typeof citedSource !== "string" || !SOURCE_MANIFEST_HASH_PATTERN.test(citedSource)) {
    r.error("source-manifest", "manifest sourceManifestHash is malformed");
  } else if (options.sourceManifest === undefined || options.sourceManifest === null) {
    r.pass("source-manifest", `cites source manifest ${citedSource}; the manifest itself was not supplied, so only the citation's form is checked`);
  } else {
    const suppliedProblems = sourceManifestProblems(options.sourceManifest);
    if (suppliedProblems.length > 0) {
      r.error("source-manifest", `supplied source manifest is malformed: ${suppliedProblems[0]}`);
    } else {
      const recomputed = await computeSourceManifestHash(options.sourceManifest);
      if (recomputed !== options.sourceManifest.manifestHash) {
        r.error("source-manifest", "supplied source manifest's stated hash does not recompute from its file list");
      } else if (recomputed === citedSource) {
        r.pass("source-manifest", `source manifest ${citedSource} supplied; its hash recomputes from its ${options.sourceManifest.fileCount} file hashes`);
      } else if (options.sourceManifest.supersedesRef === citedSource) {
        r.warn("source-manifest", `package cites source manifest ${citedSource}, which the supplied manifest ${recomputed} supersedes`);
      } else {
        r.error("source-manifest", `supplied source manifest (${recomputed}) is not the source manifest this package cites (${citedSource})`);
      }
    }
  }

  // 5. Document contents -----------------------------------------------------------------------
  const listed = Array.isArray(manifest.contentHashes) ? manifest.contentHashes : [];
  const present = Object.keys(pkg.contents);
  let contentErrors = 0;
  for (const h of listed) {
    if (typeof pkg.contents[h] !== "string") {
      r.error("contents", `content ${h.slice(0, 12)}… is listed but missing`);
      contentErrors += 1;
    } else if ((await sha256Hex(pkg.contents[h])) !== h) {
      r.error("contents", `content ${h.slice(0, 12)}… does not match its hash (modified)`);
      contentErrors += 1;
    }
  }
  for (const h of present) {
    if (!listed.includes(h)) {
      r.error("contents", `content ${h.slice(0, 12)}… is not listed in the manifest`);
      contentErrors += 1;
    }
  }
  if (manifest.exportMode === "full") {
    for (const rev of records.actionRevisions) {
      if (!listed.includes(rev.payloadHash)) {
        r.error("contents", `full export is missing the document for ${rev.actionId} revision ${rev.revision}`);
        contentErrors += 1;
      }
    }
  } else if (present.length > 0) {
    r.error("contents", "a hashes-only export must not contain document bodies");
    contentErrors += 1;
  }
  if (contentErrors === 0) r.pass("contents", manifest.exportMode === "full" ? `${listed.length} document(s) match their hashes` : "hashes-only export: document bodies withheld");

  // 6. Signed records --------------------------------------------------------------------------
  let sigErrors = 0;
  /** @type {Map<string, string>} envelope hash by collection/id */
  const envelopeHashes = new Map();
  for (const c of ENVELOPE_COLLECTIONS) {
    for (const env of records[c]) {
      const res = await verifyEnvelope(env, keys, revokedKeyIds);
      const id = itemId(c, env);
      envelopeHashes.set(`${c}\u0000${id}`, await hashOf(env));
      if (!res.ok) {
        r.error("signatures", `${c}/${id}: ${res.reason}`);
        sigErrors += 1;
      }
    }
  }
  const signedCount = ENVELOPE_COLLECTIONS.reduce((n, c) => n + records[c].length, 0);
  if (sigErrors === 0) r.pass("signatures", `${signedCount} signed record(s) verified`);

  // 7. Hash chain ------------------------------------------------------------------------------
  const events = records.events;
  let chainErrors = 0;
  let prev = null;
  for (let i = 0; i < events.length; i += 1) {
    const e = events[i];
    if (e.seq !== i + 1) {
      r.error("chain", `event ${i + 1}: sequence is ${e.seq}`);
      chainErrors += 1;
    }
    if (e.prevHash !== prev) {
      r.error("chain", `event ${e.seq}: previous-hash link broken`);
      chainErrors += 1;
    }
    if ((await hashOf(e.payload)) !== e.payloadHash) {
      r.error("chain", `event ${e.seq}: payload does not match payloadHash`);
      chainErrors += 1;
    }
    if ((await eventHash(e)) !== e.eventHash) {
      r.error("chain", `event ${e.seq}: eventHash mismatch`);
      chainErrors += 1;
    }
    prev = e.eventHash;
  }
  const head = events[events.length - 1];
  if (!manifest.chainHead || manifest.chainHead.seq !== (head ? head.seq : 0) || manifest.chainHead.eventHash !== (head ? head.eventHash : null)) {
    r.error("chain.head", "chain head does not match the signed manifest (events added, removed or altered)");
    chainErrors += 1;
  }
  if (chainErrors === 0) r.pass("chain", `${events.length} event(s) linked; head matches the signed manifest`);

  /** @type {Map<string, any[]>} events by subject hash */
  const bySubject = new Map();
  for (const e of events) {
    if (!e.subjectHash) continue;
    const list = bySubject.get(e.subjectHash) ?? [];
    list.push(e);
    bySubject.set(e.subjectHash, list);
  }
  /** @param {string} hash @param {string[]} types */
  const attestation = (hash, types) => (bySubject.get(hash) ?? []).find((e) => types.includes(e.type)) ?? null;

  // 8. Every record is attested in the chain ----------------------------------------------------
  let attErrors = 0;
  for (const c of [...RECORD_COLLECTIONS, ...ENVELOPE_COLLECTIONS]) {
    if (c === "policyVersions") continue; // attested in the system chain, bound here via signed evaluations
    for (const item of records[c]) {
      const h = itemHashes.get(`${c}\u0000${itemId(c, item)}`);
      if (!h || !attestation(h, /** @type {any} */ (ATTESTATION_TYPES)[c])) {
        r.error("attestation", `${c}/${itemId(c, item)} has no attesting event in the matter's hash chain`);
        attErrors += 1;
      }
    }
  }
  if (attErrors === 0) r.pass("attestation", "every record is attested by an event in the hash chain");

  // 9. Policies ---------------------------------------------------------------------------------
  const policies = new Map();
  for (const pv of records.policyVersions) {
    if ((await hashOf(pv.definition)) !== pv.definitionHash) r.error("policy", `policy ${pv.policyId}@${pv.version}: definition does not match definitionHash`);
    policies.set(`${pv.policyId}@${pv.version}`, pv);
  }

  // 10. Evaluations: references, recorded facts versus records, deterministic replay -------------
  const approvals = new Map(records.approvals.map((/** @type {any} */ a) => [a.id, a]));
  const consents = new Map(records.consents.map((/** @type {any} */ c) => [c.id, c]));
  const reviews = new Map(records.redactionReviews.map((/** @type {any} */ x) => [x.id, x]));
  const evaluations = new Map();
  let refErrors = 0;
  let replayMatches = 0;
  let replayMismatches = 0;
  let executePermit = 0;
  let executeDeny = 0;
  for (const env of records.evaluations) {
    const ev = env.payload;
    if (ev.phase === "execute") {
      if (ev.decision === "PERMIT") executePermit += 1;
      else if (ev.decision === "DENY") executeDeny += 1;
    }
    const evHash = envelopeHashes.get(`evaluations\u0000${ev.evaluationId}`);
    evaluations.set(ev.evaluationId, { ev, envelopeHash: evHash });
    const evEvent = evHash ? attestation(evHash, ["gate.evaluated"]) : null;
    const evSeq = evEvent ? evEvent.seq : Infinity;
    const snap = ev.inputSnapshot;
    const bad = (/** @type {string} */ msg) => {
      r.error("evaluations", `${ev.evaluationId}: ${msg}`);
      refErrors += 1;
    };
    if ((await hashOf(snap)) !== ev.inputSnapshotHash) bad("input snapshot does not match inputSnapshotHash");
    if (snap.matter.id !== matterId || snap.action.id !== ev.actionId || ev.matterId !== matterId) bad("snapshot names a different matter or action");
    const pv = policies.get(`${ev.policyRef.policyId}@${ev.policyRef.version}`);
    if (!pv) bad(`policy ${ev.policyRef.policyId}@${ev.policyRef.version} is not in the package`);
    else if (pv.definitionHash !== ev.policyRef.definitionHash || snap.policy.definitionHash !== pv.definitionHash) bad("policy definition hash differs from the one evaluated");
    for (const [refs, map, kind, recordType, revokeType] of /** @type {const} */ ([
      [ev.approvalRefs, approvals, "approval", "approval.recorded", "approval.revoked"],
      [ev.consentRefs, consents, "consent", "consent.recorded", "consent.revoked"],
      [ev.redactionReviewRefs, reviews, "redaction review", "redaction_review.recorded", null],
    ])) {
      for (const ref of refs) {
        const rec = map.get(ref.id);
        if (!rec) {
          bad(`${kind} ${ref.id} is referenced but not in the package`);
          continue;
        }
        const h = await hashOf(rec);
        if (h !== ref.recordHash) bad(`${kind} ${ref.id} differs from the record that was evaluated`);
        const recorded = attestation(h, [recordType]);
        if (!recorded || recorded.seq > evSeq) bad(`${kind} ${ref.id} was not recorded before the evaluation`);
      }
    }
    // The facts recorded in the snapshot must agree with the records themselves.
    for (const a of snap.approvals) {
      const rec = approvals.get(a.id);
      if (!rec) continue;
      const fieldsAgree =
        rec.reviewerId === a.reviewerId && rec.decision === a.decision && rec.actionRevision === a.actionRevision && rec.payloadHash === a.payloadHash &&
        rec.policyId === a.policyId && rec.policyVersion === a.policyVersion && rec.expiresAt === a.expiresAt && rec.createdAt === a.createdAt;
      if (!fieldsAgree) bad(`snapshot facts for approval ${a.id} disagree with the approval record`);
      const revokedBefore = records.approvalRevocations.some((/** @type {any} */ rv) => rv.approvalId === a.id && (attestation(itemHashes.get(`approvalRevocations\u0000${rv.id}`) ?? "", ["approval.revoked"])?.seq ?? Infinity) < evSeq);
      if (revokedBefore !== a.revoked) bad(`snapshot says approval ${a.id} revoked=${a.revoked}, the chain says ${revokedBefore}`);
    }
    for (const c of snap.consents) {
      const rec = consents.get(c.id);
      if (!rec) continue;
      const revokedBefore = records.consentRevocations.some((/** @type {any} */ rv) => rv.consentId === c.id && (attestation(itemHashes.get(`consentRevocations\u0000${rv.id}`) ?? "", ["consent.revoked"])?.seq ?? Infinity) < evSeq);
      if (revokedBefore !== c.revoked) bad(`snapshot says consent ${c.id} revoked=${c.revoked}, the chain says ${revokedBefore}`);
      if (c.integrity.recordHashValid && canonicalize(rec.scope) !== canonicalize(c.scope)) bad(`snapshot scope for consent ${c.id} disagrees with the consent record`);
    }
    // Proof objects (WP1): the contradiction and manual-path entries travel inside the
    // snapshot, so the package-level proof that they were recorded — not invented at
    // evaluation time — is their attestation event in the matter's hash chain, at or
    // before the evaluation's own event. Same pattern as the revocation checks above.
    if (Array.isArray(snap.contradictions)) {
      for (const c of snap.contradictions) {
        const raised = attestation(c.recordHash, ["contradiction.raised"]);
        if (!raised || raised.seq > evSeq) bad(`contradiction ${c.id} is not attested in the chain before the evaluation`);
        if (c.disposition) {
          const disposed = attestation(c.disposition.recordHash, ["contradiction.disposed"]);
          if (!disposed || disposed.seq > evSeq) bad(`disposition for contradiction ${c.id} is not attested in the chain before the evaluation`);
        }
      }
    }
    if (snap.manualPath && Array.isArray(snap.manualPath.selections)) {
      for (const sel of snap.manualPath.selections) {
        const recorded = attestation(sel.recordHash, ["manual_path.selected"]);
        if (!recorded || recorded.seq > evSeq) bad(`manual path selection ${sel.id} is not attested in the chain before the evaluation`);
      }
    }
    if (manifest.exportMode === "full" && typeof pkg.contents[snap.action.payloadHash] === "string") {
      const rescanned = scanForEvidence(pkg.contents[snap.action.payloadHash]);
      if (canonicalize(rescanned) !== canonicalize(snap.redaction.findings)) bad("redaction findings recorded in the snapshot differ from a fresh scan of the document");
    }
    if (options.replay !== false) {
      const result = decide(snap, pv ? pv.definition : null);
      const same = result.decision === ev.decision && canonicalize(result.checks) === canonicalize(ev.checks) && canonicalize(result.reasons) === canonicalize(ev.reasons);
      if (!same) {
        replayMismatches += 1;
        bad(`replay produced ${result.decision} ${JSON.stringify(result.reasons)} but the record says ${ev.decision} ${JSON.stringify(ev.reasons)}`);
      } else replayMatches += 1;
    }
  }
  summary.claimsDetail.evaluations = records.evaluations.length;
  summary.claimsDetail.replayMismatches = replayMismatches;
  summary.claimsDetail.evaluationFactErrors = refErrors - replayMismatches;
  summary.claimsDetail.replayedEvaluations = replayMatches + replayMismatches;
  summary.claimsDetail.executePermit = executePermit;
  summary.claimsDetail.executeDeny = executeDeny;
  if (refErrors === 0) r.pass("evaluations", `${records.evaluations.length} evaluation(s): references resolve, recorded facts agree with records${options.replay !== false ? `, ${replayMatches} replayed deterministically` : ""}`);

  // 11. Export receipts ---------------------------------------------------------------------------
  let rcpErrors = 0;
  let receiptAuthorizationErrors = 0;
  let receiptCorrespondenceErrors = 0;
  for (const env of records.exportReceipts) {
    const rc = env.payload;
    const bad = (/** @type {string} */ msg) => {
      r.error("receipts", `${rc.receiptId}: ${msg}`);
      rcpErrors += 1;
    };
    // Milestone 1 claims split: errors about the authorizing evaluation
    // itself are authorization-claim failures; errors about whether the
    // recorded execution corresponds to that authorization (payload,
    // revision, recipient, dispatch decision) are correspondence failures.
    const badAuth = (/** @type {string} */ msg) => {
      receiptAuthorizationErrors += 1;
      bad(msg);
    };
    const badCorr = (/** @type {string} */ msg) => {
      receiptCorrespondenceErrors += 1;
      bad(msg);
    };
    const auth = evaluations.get(rc.authorization.evaluationId);
    if (!auth) badAuth("authorizing evaluation not in package");
    else {
      if (auth.envelopeHash !== rc.authorization.envelopeHash) badAuth("authorizing evaluation hash mismatch");
      if (auth.ev.decision !== "PERMIT" || auth.ev.phase !== "execute") badAuth("execution was not authorized by an execute-phase PERMIT");
      if (auth.ev.actionId !== rc.actionId) badAuth("authorizing evaluation is for another action");
      const a = auth.ev.inputSnapshot.action;
      if (a.payloadHash !== rc.payloadHash || a.revision !== rc.actionRevision || canonicalize(a.recipient) !== canonicalize(rc.recipient)) {
        badCorr("released payload, revision or recipient differs from what was authorized");
      }
    }
    const disp = evaluations.get(rc.dispatchAuthorization.evaluationId);
    if (!disp) badCorr("dispatch-time evaluation not in package");
    else {
      if (disp.envelopeHash !== rc.dispatchAuthorization.envelopeHash) badCorr("dispatch evaluation hash mismatch");
      if (disp.ev.phase !== "dispatch" || disp.ev.decision !== rc.dispatchAuthorization.decision) badCorr("dispatch evaluation phase/decision mismatch");
      if (rc.outcome === "DELIVERED" && disp.ev.decision !== "PERMIT") badCorr("DELIVERED without a dispatch-time PERMIT");
      if (rc.outcome === "HALTED" && disp.ev.decision !== "DENY") badCorr("HALTED without a dispatch-time DENY");
      // A halt after earlier unconfirmed tries must say so: the recipient may have the document.
      const haltCode = rc.outcomeDetail.attempts > 1 ? "DISPATCH_GATE_DENIED_AFTER_UNCONFIRMED_ATTEMPTS" : "DISPATCH_GATE_DENIED";
      if (rc.outcome === "HALTED" && rc.outcomeDetail.code !== haltCode) badCorr(`HALTED after ${rc.outcomeDetail.attempts} attempt(s) must carry code ${haltCode}`);
    }
  }
  summary.claimsDetail.receiptAuthorizationErrors = receiptAuthorizationErrors;
  summary.claimsDetail.receiptCorrespondenceErrors = receiptCorrespondenceErrors;
  if (rcpErrors === 0) r.pass("receipts", `${records.exportReceipts.length} receipt(s) consistent with their authorizations`);

  // 12. Replay verifications and ledger -----------------------------------------------------------
  for (const env of records.replayVerifications) {
    const rp = env.payload;
    const target = evaluations.get(rp.evaluationId);
    if (!target || target.envelopeHash !== rp.evaluationEnvelopeHash) r.error("replays", `${rp.replayId}: refers to an evaluation not in the package`);
  }
  for (const env of records.ledgerRecords) {
    const led = env.payload;
    const sealed = events[led.chainHead.seq - 1];
    if (!sealed || sealed.eventHash !== led.chainHead.eventHash) r.error("ledger", `${led.ledgerRecordId}: sealed chain head does not match the chain`);
    for (const ref of led.evaluations) if (evaluations.get(ref.id)?.envelopeHash !== ref.envelopeHash) r.error("ledger", `${led.ledgerRecordId}: evaluation ${ref.id} missing or altered`);
    for (const ref of led.exportReceipts) if (envelopeHashes.get(`exportReceipts\u0000${ref.id}`) !== ref.envelopeHash) r.error("ledger", `${led.ledgerRecordId}: receipt ${ref.id} missing or altered`);
  }
  // 13. v2-only sections (skipped for v1 packages) -------------------------------------------
  if (isV2) {
    const manifestEnvelopeHash = await hashOf(pkg.manifest);

    // 13a. Transparency log: STH signature + inclusion proof for the manifest leaf.
    if (pkg.transparencyLog !== null && pkg.transparencyLog !== undefined) {
      const tl = pkg.transparencyLog;
      const sth = tl.sth;
      let tlErrors = 0;
      if (!isObj(sth) || sth.schema !== STH_SCHEMA) {
        r.error("transparency", "signed tree head has an unknown schema");
        tlErrors += 1;
      } else {
        const sthCheck = await verifyEnvelope(
          { payload: { schema: sth.schema, treeSize: sth.treeSize, rootHash: sth.rootHash, timestamp: sth.timestamp }, signature: sth.signature },
          keys,
          revokedKeyIds,
        );
        if (!sthCheck.ok) {
          r.error("transparency", `signed tree head signature invalid: ${sthCheck.reason}`);
          tlErrors += 1;
        }
        // Inclusion proof: leaf = UTF-8 bytes of the manifest envelope hash.
        const leafBytes = new TextEncoder().encode(manifestEnvelopeHash);
        const leafInput = new Uint8Array(leafBytes.length + 1);
        leafInput[0] = 0x00;
        leafInput.set(leafBytes, 1);
        let fn = tl.leafIndex;
        let sn = sth.treeSize - 1;
        let cur = await sha256Hex(leafInput);
        // The leafHash recorded in the package is the SHA-256 of the leaf
        // bytes themselves (transparency-log.ts: "hex SHA-256 of the leaf
        // bytes, not the Merkle leaf hash" — the Merkle leaf hash is `cur`
        // above). It was previously recorded but never compared against
        // anything, so a package could carry any value here. Recompute it
        // from the manifest envelope hash and require equality.
        if (tl.leafHash !== (await sha256Hex(leafBytes))) {
          r.error("transparency", "transparency log leafHash does not match the leaf hash recomputed from the manifest");
          tlErrors += 1;
        }
        const proof = Array.isArray(tl.inclusionProof) ? tl.inclusionProof : [];
        let proofOk = Number.isSafeInteger(tl.leafIndex) && tl.leafIndex >= 0 && tl.leafIndex < sth.treeSize;
        for (const siblingHex of proof) {
          if (!proofOk) break;
          if (sn === 0 || typeof siblingHex !== "string" || !/^[0-9a-f]{64}$/.test(siblingHex)) {
            proofOk = false;
            break;
          }
          const sibling = new Uint8Array(32);
          for (let i = 0; i < 32; i += 1) sibling[i] = parseInt(siblingHex.slice(i * 2, i * 2 + 2), 16);
          const curBytes = new Uint8Array(32);
          for (let i = 0; i < 32; i += 1) curBytes[i] = parseInt(cur.slice(i * 2, i * 2 + 2), 16);
          const combined = new Uint8Array(65);
          combined[0] = 0x01;
          if (fn % 2 === 1 || fn === sn) {
            combined.set(sibling, 1);
            combined.set(curBytes, 33);
            while (fn % 2 === 0 && fn !== 0) {
              fn = Math.floor(fn / 2);
              sn = Math.floor(sn / 2);
            }
          } else {
            combined.set(curBytes, 1);
            combined.set(sibling, 33);
          }
          cur = await sha256Hex(combined);
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
        if (!proofOk || sn !== 0 || cur !== sth.rootHash) {
          r.error("transparency", "inclusion proof does not establish the manifest in the transparency log");
          tlErrors += 1;
        }
        // Consistency proof (v20, RFC 9162 §2.1.2): when present, the node set
        // must partition [0, second) contiguously, split at `first`; the
        // prefix blocks must fold to the claimed first root and all blocks to
        // the signed second root (this STH). The fold mirrors foldBlocks in
        // core/merkle-log.js, using the same async SHA-256 as the inclusion
        // check above. The first root itself is not signed in this package —
        // it is the root of the earlier STH a monitor holds — so this proves
        // append-only growth relative to that claimed earlier root.
        const cp = tl.consistencyProof;
        if (cp !== null && cp !== undefined) {
          /** @param {string} h @returns {Uint8Array} */
          const hexToBytes = (h) => {
            const b = new Uint8Array(32);
            for (let i = 0; i < 32; i += 1) b[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
            return b;
          };
          /** @param {Array<{hash: Uint8Array, size: number}>} blocks @returns {Promise<Uint8Array>} */
          const fold = async (blocks) => {
            /** @type {Array<{hash: Uint8Array, size: number}>} */
            const stack = [];
            for (const b of blocks) {
              stack.push({ hash: b.hash, size: b.size });
              for (;;) {
                const top = stack[stack.length - 1];
                const prev = stack[stack.length - 2];
                if (top === undefined || prev === undefined || top.size !== prev.size) break;
                const right = stack.pop();
                const left = stack.pop();
                if (right === undefined || left === undefined) break; // unreachable: length >= 2 checked above
                const combined = new Uint8Array(65);
                combined[0] = 0x01;
                combined.set(left.hash, 1);
                combined.set(right.hash, 33);
                stack.push({ hash: hexToBytes(await sha256Hex(combined)), size: left.size * 2 });
              }
            }
            const last = stack[stack.length - 1];
            if (last === undefined) throw new Error("consistency proof fold: empty stack");
            let acc = last.hash;
            for (let i = stack.length - 2; i >= 0; i -= 1) {
              const entry = stack[i];
              if (entry === undefined) throw new Error("consistency proof fold: missing stack entry");
              const combined = new Uint8Array(65);
              combined[0] = 0x01;
              combined.set(entry.hash, 1);
              combined.set(acc, 33);
              acc = hexToBytes(await sha256Hex(combined));
            }
            return acc;
          };
          let cpOk = true;
          let cpReason = "";
          if (!isObj(cp) || !Number.isSafeInteger(cp.first) || !Number.isSafeInteger(cp.second) || cp.first < 1 || cp.first >= cp.second || cp.second !== sth.treeSize) {
            cpOk = false;
            cpReason = "consistency proof sizes are invalid or do not end at this tree head";
          } else if (typeof cp.firstRootHash !== "string" || !/^[0-9a-f]{64}$/.test(cp.firstRootHash) || !Array.isArray(cp.nodes) || cp.nodes.length === 0) {
            cpOk = false;
            cpReason = "consistency proof is malformed";
          } else {
            let expect = 0;
            let boundary = -1;
            for (let i = 0; i < cp.nodes.length; i += 1) {
              const n = cp.nodes[i];
              if (!isObj(n) || n.start !== expect || !Number.isSafeInteger(n.size) || n.size < 1 || (n.size & (n.size - 1)) !== 0 || typeof n.hash !== "string" || !/^[0-9a-f]{64}$/.test(n.hash)) {
                cpOk = false;
                cpReason = "consistency proof nodes do not partition the tree";
                break;
              }
              expect += n.size;
              if (expect === cp.first) boundary = i + 1;
            }
            if (cpOk && (expect !== cp.second || boundary < 1)) {
              cpOk = false;
              cpReason = "consistency proof nodes do not partition the tree";
            }
            if (cpOk) {
              const blocks = cp.nodes.map((n) => ({ hash: hexToBytes(n.hash), size: n.size }));
              const firstRoot = await fold(blocks.slice(0, boundary));
              const secondRoot = await fold(blocks);
              /** @param {Uint8Array} b @returns {string} */
              const toHexLocal = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
              if (toHexLocal(firstRoot) !== cp.firstRootHash || toHexLocal(secondRoot) !== sth.rootHash) {
                cpOk = false;
                cpReason = "consistency proof does not fold to the claimed roots";
              }
            }
          }
          if (!cpOk) {
            r.error("transparency", `consistency proof does not verify: ${cpReason}`);
            tlErrors += 1;
          }
        }
      }
      if (tlErrors === 0) r.pass("transparency", `manifest leaf ${tl.leafIndex} included in signed tree head (size ${sth.treeSize})`);
    } else {
      r.warn("transparency", "v2 package has no transparency log entry");
    }

    // 13b. RFC 3161 timestamp over the manifest envelope hash (optional; absence must be explicit).
    if (pkg.timestamp !== null && pkg.timestamp !== undefined) {
      const tok = pkg.timestamp;
      let tsErrors = 0;
      if (!isObj(tok) || tok.format !== TIMESTAMP_TOKEN_FORMAT || !isObj(tok.tstInfo)) {
        r.error("timestamp", "timestamp token has an unknown format");
        tsErrors += 1;
      } else {
        if (tok.tstInfo.messageImprint?.hashedMessage !== manifestEnvelopeHash) {
          r.error("timestamp", "timestamp imprint does not match the manifest envelope hash");
          tsErrors += 1;
        }
        if (tok.tstInfo.messageImprint?.hashAlgorithm !== TSA_SHA256_OID) {
          r.error("timestamp", "timestamp uses an unsupported hash algorithm");
          tsErrors += 1;
        }
        if (Number.isNaN(Date.parse(tok.tstInfo.genTime))) {
          r.error("timestamp", "timestamp genTime does not parse");
          tsErrors += 1;
        }
        // genTime is the time the TSA attests the manifest hash existed, so
        // it cannot predate the manifest it timestamps: a token minted
        // before the manifest was generated is impossible for an honest
        // TSA. The 5-minute tolerance covers TSA/server clock skew and
        // matches the future-skew allowance in core/cms.js. The check is
        // skipped if either timestamp does not parse (already an error).
        const genMs = Date.parse(tok.tstInfo.genTime);
        const manifestMs = Date.parse(manifest.generatedAt);
        if (!Number.isNaN(genMs) && !Number.isNaN(manifestMs) && genMs < manifestMs - 300_000) {
          r.error("timestamp", "timestamp genTime predates the manifest it timestamps");
          tsErrors += 1;
        }
        if (tok.tokenFormat === "aletheia-cms-token/v1") {
          // Production CMS SignedData token (v20): verified NATIVELY here,
          // in this offline verifier — CMS signature, X.509 chain to the
          // pinned root, validity at genTime, TSA EKU/key usage, imprint
          // and genTime (core/cms.js). The record's `cmsVerification`
          // value is informational only and is never trusted; the token
          // DER in `tokenDerB64u` is what is checked. The pin comes from
          // options.tsaRootFingerprint (CLI --tsa-root-fingerprint), an
          // out-of-band value: without it the chain is still fully
          // verified, but the result is reported as unpinned and the
          // verifier warns, because the root fingerprint recorded in the
          // package was written by the package's own author.
          if (typeof tok.tsaCertFingerprint !== "string" || !/^[0-9a-f]{64}$/.test(tok.tsaCertFingerprint)) {
            r.error("timestamp", "CMS timestamp token does not name the pinned TSA certificate fingerprint");
            tsErrors += 1;
          } else if (typeof tok.tokenDerB64u !== "string" || tok.tokenDerB64u.length === 0) {
            r.error("timestamp", "CMS timestamp token carries no tokenDerB64u: the CMS signature cannot be verified");
            tsErrors += 1;
          } else {
            const pin = typeof options.tsaRootFingerprint === "string" && options.tsaRootFingerprint.length > 0 ? options.tsaRootFingerprint : null;
            if (pin !== null && tok.tsaCertFingerprint.toLowerCase() !== pin.toLowerCase().replace(/:/g, "")) {
              r.error("timestamp", "CMS timestamp token's recorded TSA fingerprint does not match the pinned TSA root fingerprint supplied out of band");
              tsErrors += 1;
            } else {
              let cmsRes;
              try {
                cmsRes = await verifyCmsTimestampToken(base64urlDecode(tok.tokenDerB64u), manifestEnvelopeHash, pin === null ? {} : { pinnedRootFingerprint: pin });
              } catch (e) {
                r.error("timestamp", `CMS timestamp verification could not run: ${e instanceof Error ? e.message : String(e)}`);
                tsErrors += 1;
                cmsRes = null;
              }
              if (cmsRes !== null) {
                if (!cmsRes.verified || cmsRes.tstInfo === null) {
                  r.error("timestamp", `CMS timestamp token failed verification: ${cmsRes.reason}${cmsRes.detail ? ` (${cmsRes.detail})` : ""}`);
                  tsErrors += 1;
                } else {
                  // The TSTInfo recorded in the package must be the TSTInfo
                  // inside the token: a package that claims a different
                  // version, policy, serial, nonce or genTime than the token
                  // carries is rejected even though the token itself verifies.
                  const parsed = cmsRes.tstInfo;
                  const recorded = tok.tstInfo;
                  if (
                    parsed.version !== Number(recorded.version) ||
                    parsed.policy !== recorded.policy ||
                    parsed.serialNumber !== String(recorded.serialNumber) ||
                    parsed.genTime !== recorded.genTime ||
                    parsed.nonce !== (recorded.nonce === null || recorded.nonce === undefined ? null : String(recorded.nonce))
                  ) {
                    r.error("timestamp", "CMS timestamp token's TSTInfo does not match the tstInfo recorded in the package");
                    tsErrors += 1;
                  }
                  if (cmsRes.rootFingerprint !== tok.tsaCertFingerprint.toLowerCase()) {
                    r.error("timestamp", "CMS timestamp token's chain root does not match the recorded TSA certificate fingerprint");
                    tsErrors += 1;
                  }
                  if (cmsRes.pinned) {
                    r.pass("timestamp", `CMS timestamp token verified against pinned TSA root ${String(cmsRes.rootFingerprint).slice(0, 16)}… (chain ${cmsRes.chainLength} certs)`);
                  } else {
                    r.warn("timestamp", "CMS timestamp token verified, but the TSA root was NOT pinned out of band: the chain was checked for internal consistency only. Supply --tsa-root-fingerprint to anchor it.");
                  }
                }
              }
            }
          }
        } else {
          if (tok.tokenFormat !== "aletheia-json-token/v1") {
            r.warn("timestamp", "timestamp token is not the aletheia JSON token format; CMS tokens are not verified by this verifier");
          }
          r.warn("timestamp", "The TSA public key comes from the token itself: this check proves the token was signed by that key, not that the key belongs to a TSA you trust. Pin the TSA key out-of-band when timestamp trust matters.");
          // The token names its TSA key twice: tsaKeyId and
          // tsaPublicKeyB64u. They must agree — the server's
          // verifyTimestampToken rejects a mismatch (BAD_TSA_KEY), and an
          // offline verifier must not accept a token that claims (via
          // tsaKeyId) to be from one TSA while carrying another key and a
          // signature valid under that key. A missing tsaKeyId also fails.
          let tsaKeyOk = false;
          try {
            const tsaRaw = base64urlDecode(tok.tsaPublicKeyB64u);
            tsaKeyOk = tsaRaw.length === 32 && tok.tsaKeyId === `ed25519:${(await sha256Hex(tsaRaw)).slice(0, 32)}`;
          } catch {
            tsaKeyOk = false;
          }
          if (!tsaKeyOk) {
            r.error("timestamp", "timestamp token tsaKeyId does not match its TSA public key");
            tsErrors += 1;
          }
          try {
            const msg = new TextEncoder().encode(canonicalize(tok.tstInfo));
            const ok = await ed25519Verify(tok.tsaPublicKeyB64u, tok.signatureB64u, msg);
            if (!ok) {
              r.error("timestamp", "timestamp token signature does not verify against the TSA key");
              tsErrors += 1;
            }
          } catch {
            r.error("timestamp", "timestamp token signature could not be verified");
            tsErrors += 1;
          }
        }
      }
      if (tsErrors === 0 && tok.tokenFormat !== "aletheia-cms-token/v1") {
        // CMS tokens report their own pass/warn above; JSON tokens pass here.
        r.pass("timestamp", `RFC 3161 timestamp verified (genTime ${tok.tstInfo.genTime}, TSA ${tok.tsaKeyId})`);
      }
    } else if (typeof pkg.timestampUnavailableReason === "string" && pkg.timestampUnavailableReason.length > 0) {
      r.warn("timestamp", `no RFC 3161 timestamp: ${pkg.timestampUnavailableReason}`);
    } else {
      r.error("timestamp", "v2 package has no timestamp and no timestampUnavailableReason");
    }

    // 13c. System chain: hash links + signed attestations, same rules as the matter chain.
    if (pkg.systemChain !== null && pkg.systemChain !== undefined) {
      const sc = pkg.systemChain;
      let scErrors = 0;
      if (!Array.isArray(sc.events) || !isObj(sc.attestations)) {
        r.error("system-chain", "systemChain is malformed");
        scErrors += 1;
      } else {
        let prev = null;
        for (let i = 0; i < sc.events.length; i += 1) {
          const e = sc.events[i];
          if (e.seq !== i + 1 || e.prevHash !== prev || e.scope !== "system") {
            r.error("system-chain", `system event ${e.seq}: sequence, scope or previous-hash link broken`);
            scErrors += 1;
          }
          if ((await hashOf(e.payload)) !== e.payloadHash || (await eventHash(e)) !== e.eventHash) {
            r.error("system-chain", `system event ${e.seq}: payload or event hash mismatch`);
            scErrors += 1;
          }
          const att = sc.attestations[String(e.seq)];
          if (!att) {
            r.error("system-chain", `system event ${e.seq}: no signed attestation`);
            scErrors += 1;
          } else {
            const p = att.payload;
            const shapeOk =
              p?.schema === "aletheia.system-event-attestation/v1" && p.scope === "system" && p.seq === e.seq && p.eventId === e.eventId &&
              p.eventHash === e.eventHash && att.signature?.signedAt === e.occurredAt;
            if (!shapeOk) {
              r.error("system-chain", `system event ${e.seq}: attestation does not match its event`);
              scErrors += 1;
            } else {
              const chk = await verifyEnvelope(att, keys, revokedKeyIds);
              if (!chk.ok) {
                r.error("system-chain", `system event ${e.seq}: attestation signature invalid (${chk.reason})`);
                scErrors += 1;
              }
            }
          }
          prev = e.eventHash;
        }
      }
      if (scErrors === 0) r.pass("system-chain", `${sc.events.length} system event(s) linked and attested`);
    } else {
      r.warn("system-chain", "v2 package has no system chain");
    }

    // 13d. Migration checkpoint: signature, hash, exact note, and head vs the matter chain.
    if (pkg.migrationCheckpoint !== null && pkg.migrationCheckpoint !== undefined) {
      const cp = pkg.migrationCheckpoint;
      const p = cp?.payload;
      let cpErrors = 0;
      if (!p || p.schema !== CHECKPOINT_SCHEMA) {
        r.error("checkpoint", "migration checkpoint has an unknown schema");
        cpErrors += 1;
      } else {
        if (p.note !== CHECKPOINT_NOTE) {
          r.error("checkpoint", "migration checkpoint note was changed (it must state the history was not re-signed)");
          cpErrors += 1;
        }
        if (p.checkpointHash !== (await sha256Hex(canonicalize({ scope: p.scope, legacyHead: p.legacyHead, legacyEventCount: p.legacyEventCount })))) {
          r.error("checkpoint", "migration checkpoint hash mismatch");
          cpErrors += 1;
        }
        const chk = await verifyEnvelope(cp, keys, revokedKeyIds);
        if (!chk.ok) {
          r.error("checkpoint", `migration checkpoint signature invalid: ${chk.reason}`);
          cpErrors += 1;
        }
        if (typeof p.legacyEventCount === "number" && p.legacyEventCount > 0) {
          const legacyEvent = events[p.legacyEventCount - 1];
          if (!legacyEvent || legacyEvent.seq !== p.legacyHead.seq || legacyEvent.eventHash !== p.legacyHead.eventHash) {
            r.error("checkpoint", "migration checkpoint head does not match the matter chain prefix");
            cpErrors += 1;
          }
        }
      }
      if (cpErrors === 0) r.pass("checkpoint", `legacy checkpoint verified (${p.legacyEventCount} event(s), scope ${p.scope})`);
    }

    // 13e. Salted commitments: structural check only (the value is not in the package by design).
    if (pkg.saltedCommitments !== undefined && pkg.saltedCommitments !== null) {
      if (!Array.isArray(pkg.saltedCommitments)) r.error("commitments", "saltedCommitments is not an array");
      else {
        for (const c of pkg.saltedCommitments) {
          if (
            !isObj(c) || c.alg !== "sha256-salted-v1" || typeof c.salt !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(c.salt) ||
            typeof c.hash !== "string" || !/^[0-9a-f]{64}$/.test(c.hash) || typeof c.length !== "number" || !Number.isSafeInteger(c.length) || c.length < 0
          ) {
            r.error("commitments", "a salted commitment is malformed");
          }
        }
        if (r.errors.filter((e) => e.id === "commitments").length === 0) r.pass("commitments", `${pkg.saltedCommitments.length} salted commitment(s) well-formed`);
      }
    }

    // 13f. Envelope encryption attestation (v20): structural check only.
    // The attestation records that a stored item was envelope-encrypted
    // (AES-256-GCM, per-item DEK wrapped under a KEK — see
    // src/server/crypto/envelope.ts). The KEK is never in the package, so
    // this verifier checks the envelope's shape, not its plaintext:
    // format, kekId, 12-byte IVs, 16-byte GCM tags, and a 32-byte wrapped
    // DEK. Decryption itself is proven by the server-side unit tests, not
    // by this offline verifier. A malformed envelope fails the package.
    if (pkg.envelopeEncryption !== undefined && pkg.envelopeEncryption !== null) {
      const ee = pkg.envelopeEncryption;
      /** @param {unknown} s @param {number} n @returns {boolean} */
      const b64len = (s, n) => {
        if (typeof s !== "string" || !/^[A-Za-z0-9_-]+$/.test(s)) return false;
        try {
          const std = s.replace(/-/g, "+").replace(/_/g, "/");
          return atob(std + "=".repeat((4 - (std.length % 4)) % 4)).length === n;
        } catch {
          return false;
        }
      };
      let eeErrors = 0;
      if (!isObj(ee) || ee.format !== ENVELOPE_ENCRYPTION_FORMAT || typeof ee.kekId !== "string" || !/^kek:[0-9a-f]{16}$/.test(ee.kekId) || ee.alg !== "AES-256-GCM" || !Array.isArray(ee.items)) {
        r.error("envelope-encryption", "envelope encryption attestation is malformed");
        eeErrors += 1;
      } else {
        for (const item of ee.items) {
          const env = isObj(item) ? item.envelope : null;
          if (
            !isObj(item) || typeof item.id !== "string" || item.id.length === 0 || !isObj(env) || env.format !== SECRET_ENVELOPE_FORMAT ||
            env.kekId !== ee.kekId || !b64len(env.dekWrapped, 32) || !b64len(env.wrapIv, 12) || !b64len(env.wrapTag, 16) ||
            !b64len(env.iv, 12) || !b64len(env.tag, 16) || typeof env.ciphertext !== "string" || env.ciphertext.length === 0
          ) {
            r.error("envelope-encryption", "an envelope encryption item is malformed");
            eeErrors += 1;
          }
        }
        if (eeErrors === 0) r.pass("envelope-encryption", `${ee.items.length} envelope-encrypted item(s) well-formed (kek ${ee.kekId})`);
      }
    }
  }

  summary.counts = {
    events: events.length,
    evaluations: records.evaluations.length,
    exportReceipts: records.exportReceipts.length,
    approvals: records.approvals.length,
    consents: records.consents.length,
    replayVerifications: records.replayVerifications.length,
    ledgerRecords: records.ledgerRecords.length,
    documents: present.length,
  };
}
