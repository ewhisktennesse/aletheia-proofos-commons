// Signed Proof Spine records: ReleaseGateEvaluation and ExportReceipt.
// (VerificationManifest, ReplayVerification and MatterLedgerRecord live in export.ts, replay.ts, ledger.ts.)

import { ENGINE, type GateDecision, type GateSnapshot } from "../../../core/gate-decision.js";
import { appendEventAsync, matterScope, type AsyncSigner } from "../events.js";
import { type Store, type TxStore } from "../db/store.js";
import type { KeyStore } from "../crypto/keystore.js";
import { recordHash } from "../crypto/hash.js";
import { envelopeHash, signPayloadForPurposeAsync, type Envelope } from "../crypto/signing.js";
import type { AsyncSigner as ReleaseSigner } from "../crypto/signer.js";
import { newId } from "../util.js";
import type { Recipient } from "../domain/actions.js";

export type EvaluationOrigin = "api" | "admin" | "scheduled-job" | "dispatcher";

/** The one schema a gate evaluation envelope may carry. */
export const GATE_EVALUATION_SCHEMA = "aletheia.release-gate-evaluation/v1" as const;

/**
 * RFC-079 type separation, enforced at the evidence-package boundary:
 * an item offered in the evaluations set of a package MUST be a signed
 * gate evaluation envelope. Anything else — above all a release
 * preflight record (type "release_preflight"), which is a rehearsal and
 * never gate evidence — is refused and the export fails closed. The
 * check is on the payload's schema tag, the same tag the verifiers key
 * on, so a preflight object cannot be dressed up as an evaluation by
 * wrapping it in an envelope shape.
 */
export function assertGateEvaluationEnvelope(item: unknown, collection: string): void {
  const payload =
    typeof item === "object" && item !== null ? (item as { payload?: unknown }).payload : undefined;
  const schema =
    typeof payload === "object" && payload !== null ? (payload as { schema?: unknown }).schema : undefined;
  if (schema !== GATE_EVALUATION_SCHEMA) {
    const offered =
      typeof payload === "object" && payload !== null && typeof (payload as { type?: unknown }).type === "string"
        ? ` (type "${String((payload as { type: unknown }).type)}")`
        : "";
    throw new Error(
      `Evidence export refused: an item in ${collection}${offered} is not a gate evaluation (schema ${String(schema)}). ` +
        "Only signed release-gate evaluations are gate evidence; preflight records are rehearsals and never enter an evidence package.",
    );
  }
}

export interface ReleaseGateEvaluation {
  schema: "aletheia.release-gate-evaluation/v1";
  evaluationId: string;
  matterId: string;
  actionId: string;
  phase: "execute" | "dispatch";
  origin: EvaluationOrigin;
  requestIdentity: { userId: string; requestId: string };
  approvalRefs: { id: string; recordHash: string }[];
  consentRefs: { id: string; recordHash: string }[];
  redactionReviewRefs: { id: string; recordHash: string }[];
  policyRef: { policyId: string; version: number; definitionHash: string };
  inputSnapshot: GateSnapshot;
  inputSnapshotHash: string;
  decision: "PERMIT" | "DENY";
  checks: GateDecision["checks"];
  reasons: string[];
  engine: { name: string; version: string };
  evaluatedAt: string;
}

export interface ExportReceipt {
  schema: "aletheia.export-receipt/v1";
  receiptId: string;
  matterId: string;
  actionId: string;
  executionId: string;
  actionRevision: number;
  payloadHash: string;
  recipient: Recipient;
  authorization: { evaluationId: string; envelopeHash: string };
  dispatchAuthorization: { evaluationId: string; envelopeHash: string; decision: "PERMIT" | "DENY" };
  transport: { kind: string; target: string };
  idempotencyKey: string;
  outcome: "DELIVERED" | "HALTED" | "FAILED";
  outcomeDetail: { code: string; attempts: number; reasons: string[]; httpStatus: number | null; responseSha256: string | null };
  executedAt: string;
  completedAt: string;
}

// ---------------------------------------------------------------------------------------------
// Async Postgres variants (v21 cutover, V18-OPS-001; sync versions DELETED
// in the full cutover). Same records, written through a Store/TxStore with
// the async event append (appendEventAsync: the attestation is signed with
// signPayloadAsync against the key service when KEY_SERVICE_URL is set,
// before the event insert). `db` must already be inside a transaction (a
// TxStore from `store.transaction`, or a Store whose caller holds the
// transaction); `eventKeys` is the matter-event signer (store.eventKeys).
// ---------------------------------------------------------------------------------------------

/** Async persistEvaluation: sign and persist a gate evaluation + chain attestation. Call inside a transaction. */
export async function persistEvaluationAsync(
  db: Store | TxStore,
  releaseSigner: ReleaseSigner,
  eventKeys: KeyStore | null,
  input: { snapshot: GateSnapshot; result: GateDecision; origin: EvaluationOrigin; requestId: string },
  opts: { asyncSigner?: AsyncSigner | null } = {},
): Promise<{ evaluationId: string; envelope: Envelope<ReleaseGateEvaluation>; envelopeHash: string }> {
  if (!db.inTransaction) throw new Error("persistEvaluationAsync must run inside a transaction");
  const s = input.snapshot;
  const payload: ReleaseGateEvaluation = {
    schema: "aletheia.release-gate-evaluation/v1",
    evaluationId: newId("gev"),
    matterId: s.matter.id,
    actionId: s.action.id,
    phase: s.phase,
    origin: input.origin,
    requestIdentity: { userId: s.requester.userId, requestId: input.requestId },
    approvalRefs: s.approvals.map((a) => ({ id: a.id, recordHash: a.recordHash })),
    consentRefs: s.consents.map((c) => ({ id: c.id, recordHash: c.recordHash })),
    redactionReviewRefs: s.redaction.reviews.map((r) => ({ id: r.id, recordHash: r.recordHash })),
    policyRef: { policyId: s.policy.policyId, version: s.policy.version, definitionHash: s.policy.definitionHash },
    inputSnapshot: s,
    inputSnapshotHash: recordHash(s),
    decision: input.result.decision,
    checks: input.result.checks,
    reasons: input.result.reasons,
    engine: { ...ENGINE },
    evaluatedAt: s.evaluatedAt,
  };
  const envelope = await signPayloadForPurposeAsync(releaseSigner, payload, s.evaluatedAt, "release");
  const hash = envelopeHash(envelope);
  await db.run(
    "INSERT INTO gate_evaluations (id, matter_id, action_id, phase, origin, decision, envelope_json, envelope_hash, evaluated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    payload.evaluationId,
    payload.matterId,
    payload.actionId,
    payload.phase,
    payload.origin,
    payload.decision,
    JSON.stringify(envelope),
    hash,
    payload.evaluatedAt,
  );
  await appendEventAsync(db, {
    scope: matterScope(payload.matterId),
    type: "gate.evaluated",
    actor: { kind: input.origin === "api" || input.origin === "admin" ? "user" : "system", userId: s.requester.userId },
    occurredAt: payload.evaluatedAt,
    subjectHash: hash,
    payload: { evaluationId: payload.evaluationId, actionId: payload.actionId, phase: payload.phase, origin: payload.origin, decision: payload.decision, reasons: payload.reasons, envelopeHash: hash },
  }, { eventKeys, asyncSigner: opts.asyncSigner ?? null });
  return { evaluationId: payload.evaluationId, envelope, envelopeHash: hash };
}

/** Async issueReceipt: sign and persist the receipt for a protected release. Call inside a transaction. */
export async function issueReceiptAsync(
  db: Store | TxStore,
  releaseSigner: ReleaseSigner,
  eventKeys: KeyStore | null,
  receipt: Omit<ExportReceipt, "schema" | "receiptId">,
  opts: { asyncSigner?: AsyncSigner | null } = {},
): Promise<{ envelope: Envelope<ExportReceipt>; envelopeHash: string }> {
  if (!db.inTransaction) throw new Error("issueReceiptAsync must run inside a transaction");
  const payload: ExportReceipt = { schema: "aletheia.export-receipt/v1", receiptId: newId("rcp"), ...receipt };
  const envelope = await signPayloadForPurposeAsync(releaseSigner, payload, payload.completedAt, "release");
  const hash = envelopeHash(envelope);
  await db.run(
    "INSERT INTO export_receipts (id, execution_id, matter_id, action_id, outcome, envelope_json, envelope_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    payload.receiptId,
    payload.executionId,
    payload.matterId,
    payload.actionId,
    payload.outcome,
    JSON.stringify(envelope),
    hash,
    payload.completedAt,
  );
  await appendEventAsync(db, {
    scope: matterScope(payload.matterId),
    type: "receipt.issued",
    actor: { kind: "system", userId: null },
    occurredAt: payload.completedAt,
    subjectHash: hash,
    payload: { receiptId: payload.receiptId, executionId: payload.executionId, actionId: payload.actionId, outcome: payload.outcome, envelopeHash: hash },
  }, { eventKeys, asyncSigner: opts.asyncSigner ?? null });
  return { envelope, envelopeHash: hash };
}
