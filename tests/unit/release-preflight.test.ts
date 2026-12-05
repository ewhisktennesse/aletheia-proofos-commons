// Unit tests for RFC-079 Release Preflight records: the pure record
// layer (check mapping, blocker derivation, record assembly, freshness)
// and the evidence-package type-separation guard. The PG behaviour
// (run/list against a real database) is covered by
// tests/integration/release-preflight-pg.test.ts.

import { test } from "node:test";
import assert from "node:assert/strict";
import { decide, type GateSnapshot } from "../../core/gate-decision.js";
import { defaultPolicyDefinition } from "../../core/policy.js";
import { recordHash } from "../../src/server/crypto/hash.js";
import {
  buildPreflightRecord,
  mapCheckResults,
  predictedBlockersFor,
  preflightState,
  PREFLIGHT_TYPE,
} from "../../src/server/proofspine/preflight-pg.js";
import { assertGateEvaluationEnvelope, GATE_EVALUATION_SCHEMA } from "../../src/server/proofspine/records.js";

const T0 = "2026-11-20T15:00:00.000Z";
const LATER = "2026-11-21T15:00:00.000Z";
const policy = defaultPolicyDefinition();

function baseSnapshot(): GateSnapshot {
  return {
    schema: "aletheia.gate-input/v1",
    phase: "execute",
    evaluatedAt: T0,
    requester: { userId: "usr_cw", active: true, roles: ["caseworker"], tenantId: "default" },
    matter: { id: "mat_1", status: "open", tenantId: "default" },
    action: {
      id: "act_1",
      type: "send_client_notice",
      status: "submitted",
      revision: 2,
      payloadHash: "a".repeat(64),
      payloadIntact: true,
      recipient: { kind: "client", name: "Client", address: "client@example.invalid" },
      proposedBy: "usr_cw",
    },
    policy: { policyId: "release-policy", version: 1, definitionHash: "f".repeat(64), active: true, integrityVerified: true, activatedAt: "2026-11-01T00:00:00.000Z" },
    approvals: [
      {
        id: "apr_1",
        recordHash: "1".repeat(64),
        integrity: { recordHashValid: true, chainEventPresent: true },
        actionId: "act_1",
        actionRevision: 2,
        payloadHash: "a".repeat(64),
        policyId: "release-policy",
        policyVersion: 1,
        reviewerId: "usr_rv",
        reviewerActive: true,
        reviewerRoles: ["reviewer"],
        decision: "approve",
        createdAt: "2026-11-20T14:00:00.000Z",
        expiresAt: LATER,
        revoked: false,
      },
    ],
    consents: [],
    redaction: {
      findings: [{ category: "phone", fingerprint: "phone#1" }],
      reviews: [
        {
          id: "rdr_1",
          recordHash: "2".repeat(64),
          integrity: { recordHashValid: true, chainEventPresent: true },
          actionId: "act_1",
          actionRevision: 2,
          payloadHash: "a".repeat(64),
          reviewerId: "usr_rv",
          reviewerActive: true,
          reviewerRoles: ["reviewer"],
          decision: "cleared",
          acknowledgedFingerprints: ["phone#1"],
          createdAt: "2026-11-20T14:30:00.000Z",
        },
      ],
    },
    execution: { executionId: null, status: null },
  };
}

// ------------------------------------------------------------- positive

test("preflight (positive): check mapping turns a PERMIT decision into all-pass results with no blockers", () => {
  const result = decide(baseSnapshot(), policy);
  assert.equal(result.decision, "PERMIT");
  const mapped = mapCheckResults(result.checks);
  assert.equal(mapped.length, result.checks.length);
  assert.ok(mapped.every((c) => c.result === "pass" && c.reasons.length === 0));
  assert.deepEqual(mapped.map((c) => c.check), result.checks.map((c) => c.id));
  assert.deepEqual(predictedBlockersFor(result), []);
});

test("preflight (positive): the assembled record carries the preflight type, both ids, and the snapshot hash", () => {
  const snapshot = baseSnapshot();
  const result = decide(snapshot, policy);
  const record = buildPreflightRecord({
    snapshot,
    policy: { policyId: "release-policy", version: 1 },
    result,
    requesterId: "usr_cw",
    releaseProfileRef: null,
    preflightId: "preflight_test",
  });
  assert.equal(record.type, PREFLIGHT_TYPE);
  assert.equal(record.type, "release_preflight");
  assert.equal(record.notAnAuthorization, true);
  assert.equal(record.matterId, "mat_1");
  assert.equal(record.actionId, "act_1");
  assert.equal(record.tenantId, "default");
  assert.equal(record.releaseProfileRef, null);
  assert.deepEqual(record.policy, { policyId: "release-policy", version: 1 });
  assert.equal(record.predictedDecision, "PERMIT");
  assert.equal(record.evaluatedSnapshotHash, recordHash(snapshot));
  assert.equal(record.createdBy, "usr_cw");
  assert.equal(record.createdAt, T0);
});

test("preflight (positive): a named release profile reference is recorded verbatim", () => {
  const snapshot = baseSnapshot();
  const record = buildPreflightRecord({
    snapshot,
    policy: { policyId: "release-policy", version: 3 },
    result: decide(snapshot, policy),
    requesterId: "usr_cw",
    releaseProfileRef: "profile_partner-notices",
    preflightId: "preflight_test2",
  });
  assert.equal(record.releaseProfileRef, "profile_partner-notices");
  assert.deepEqual(record.policy, { policyId: "release-policy", version: 3 });
});

// ------------------------------------------------------------- negative

test("preflight (negative): a DENY decision maps failed checks to blocks carrying their codes, and blockers are the DENY reasons", () => {
  const snapshot = baseSnapshot();
  snapshot.approvals = [];
  const result = decide(snapshot, policy);
  assert.equal(result.decision, "DENY");
  const mapped = mapCheckResults(result.checks);
  const approvals = mapped.find((c) => c.check === "approvals");
  assert.ok(approvals);
  assert.equal(approvals.result, "block");
  assert.deepEqual(approvals.reasons, [result.checks.find((c) => c.id === "approvals")?.code]);
  assert.deepEqual(predictedBlockersFor(result), result.reasons);
  assert.ok(predictedBlockersFor(result).length > 0);
});

test("preflight (negative): predictedBlockersFor never reports blockers for a PERMIT, even if reasons are present", () => {
  assert.deepEqual(predictedBlockersFor({ decision: "PERMIT", reasons: ["SOME_CODE"] }), []);
});

// ------------------------------------------------------------- boundary

test("preflight (boundary): an empty check list maps to an empty result list", () => {
  assert.deepEqual(mapCheckResults([]), []);
});

test("preflight (boundary): freshness is current only on an exact hash match", () => {
  const record = { evaluatedSnapshotHash: "sha256:abc" };
  assert.equal(preflightState(record, "sha256:abc"), "current");
  assert.equal(preflightState(record, "sha256:abd"), "expired");
  assert.equal(preflightState(record, ""), "expired");
});

test("preflight (boundary): an unrebuilt snapshot (null hash) is expired, never current", () => {
  assert.equal(preflightState({ evaluatedSnapshotHash: "sha256:abc" }, null), "expired");
});

// ------------------------------------------------------------- adversarial

test("preflight (adversarial): the export guard refuses a preflight record offered as gate evidence", () => {
  const snapshot = baseSnapshot();
  const record = buildPreflightRecord({
    snapshot,
    policy: { policyId: "release-policy", version: 1 },
    result: decide(snapshot, policy),
    requesterId: "usr_cw",
    releaseProfileRef: null,
    preflightId: "preflight_adv",
  });
  // Bare record, and the same record dressed in an envelope shape: both refused.
  assert.throws(() => assertGateEvaluationEnvelope(record, "evaluations"), /not a gate evaluation/);
  assert.throws(() => assertGateEvaluationEnvelope({ payload: record, signature: { keyId: "k" } }, "evaluations"), /not a gate evaluation/);
});

test("preflight (adversarial): the export guard accepts a real gate evaluation envelope and refuses everything else", () => {
  const envelope = {
    payload: { schema: GATE_EVALUATION_SCHEMA, evaluationId: "gev_1", decision: "PERMIT" },
    signature: { keyId: "k" },
  };
  assert.doesNotThrow(() => assertGateEvaluationEnvelope(envelope, "evaluations"));
  for (const bad of [null, undefined, 42, "evaluation", {}, { payload: null }, { payload: { schema: "aletheia.export-receipt/v1" } }, { payload: { type: "release_preflight" } }]) {
    assert.throws(() => assertGateEvaluationEnvelope(bad, "evaluations"), /not a gate evaluation/);
  }
});
