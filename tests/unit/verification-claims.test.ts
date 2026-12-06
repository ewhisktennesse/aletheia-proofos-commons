// Unit tests for the Milestone 1 five-claim verification view
// (core/verification-claims.js, blueprint §13). The view is a pure function
// over a finished verifier result; these tests drive it with synthetic
// result objects so every status rule is exercised deterministically,
// without a package or a server. Cross-implementation parity with the
// Python mirror (verification_claims in verifier/python/aletheia_verify.py)
// is asserted on real packages in
// tests/integration/verification-claims.test.ts.

import { test } from "node:test";
import assert from "node:assert/strict";
import { verificationClaims } from "../../core/verification-claims.js";

type Check = { id: string; ok: boolean; severity: "info" | "warning" | "error"; message: string };
const pass = (id: string): Check => ({ id, ok: true, severity: "info", message: "" });
const warn = (id: string): Check => ({ id, ok: true, severity: "warning", message: "" });
const fail = (id: string): Check => ({ id, ok: false, severity: "error", message: "" });

function result(checks: Check[], detail: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) {
  return {
    valid: !checks.some((c) => !c.ok),
    trust: "trusted-keys-file",
    summary: { exportMode: "full", claimsDetail: detail },
    checks,
    ...extra,
  } as any;
}

const HEALTHY_DETAIL = {
  evaluations: 2,
  evaluationFactErrors: 0,
  replayMismatches: 0,
  replayedEvaluations: 2,
  replayEnabled: true,
  executePermit: 1,
  executeDeny: 0,
  receiptAuthorizationErrors: 0,
  receiptCorrespondenceErrors: 0,
  receiptCount: 1,
  approvalRecords: 1,
};

const HEALTHY_CHECKS: Check[] = [
  pass("format"),
  pass("manifest.signature"),
  pass("contents"),
  pass("chain"),
  pass("evaluations"),
  pass("revocation"),
  pass("receipts"),
  pass("policy"),
];

test("healthy result: four claims VERIFIED, substantiveCorrectness never established", () => {
  const claims = verificationClaims(result(HEALTHY_CHECKS, HEALTHY_DETAIL));
  assert.equal(claims.integrity.status, "VERIFIED");
  assert.equal(claims.authorization.status, "VERIFIED");
  assert.equal(claims.executionCorrespondence.status, "VERIFIED");
  assert.equal(claims.policyReplay.status, "VERIFIED");
  assert.equal(claims.substantiveCorrectness.status, "NOT_ESTABLISHED");
  assert.equal(claims.substantiveCorrectness.reviewAttestationPresent, true);
  assert.ok(claims.policyReplay.findings.some((f: string) => f.startsWith("replay: verified — 2 of 2")));
  assert.ok(claims.trustAssumptions[0] === "trust mode: trusted-keys-file");
  assert.equal(claims.verificationLimitations.length, 3);
});

test("substantiveCorrectness is NOT_ESTABLISHED even for a fully failed package, and attestation reflects records only", () => {
  const claims = verificationClaims(result([fail("contents")], { ...HEALTHY_DETAIL, approvalRecords: 0 }));
  assert.equal(claims.integrity.status, "FAILED");
  assert.equal(claims.substantiveCorrectness.status, "NOT_ESTABLISHED");
  assert.equal(claims.substantiveCorrectness.reviewAttestationPresent, false);
});

test("F013 shape: trust failure before any signature check leaves every claim INDETERMINATE", () => {
  const claims = verificationClaims(result([pass("format"), pass("format.collections"), fail("trust.keys")], {}));
  for (const block of [claims.integrity, claims.authorization, claims.executionCorrespondence, claims.policyReplay]) {
    assert.equal(block.status, "INDETERMINATE");
    assert.ok(block.findings.some((f: string) => f.startsWith("trust: failed")));
  }
  assert.equal(claims.substantiveCorrectness.status, "NOT_ESTABLISHED");
});

test("trust failure AFTER signatures were checked: detected failures stand, verified claims cap at INDETERMINATE", () => {
  // A bad external revocation list fails the trust section but the run
  // continued: contents verified, one signature failed.
  const claims = verificationClaims(
    result([pass("format"), fail("trust"), pass("manifest.signature"), pass("contents"), fail("signatures")], HEALTHY_DETAIL),
  );
  assert.equal(claims.integrity.status, "FAILED"); // the signature failure is a fact
  // No NO_ANCHOR demotion: the anchor existed, the run completed.
  assert.ok(!claims.integrity.findings.some((f: string) => f.startsWith("trust: failed")));
});

test("embedded-keys trust caps every VERIFIED claim at INDETERMINATE but never hides a failure", () => {
  const capped = verificationClaims(result(HEALTHY_CHECKS, HEALTHY_DETAIL, { trust: "embedded-keys-UNTRUSTED" }));
  assert.equal(capped.integrity.status, "INDETERMINATE");
  assert.equal(capped.authorization.status, "INDETERMINATE");
  assert.equal(capped.executionCorrespondence.status, "INDETERMINATE");
  assert.equal(capped.policyReplay.status, "INDETERMINATE");
  const failed = verificationClaims(result([...HEALTHY_CHECKS, fail("contents")], HEALTHY_DETAIL, { trust: "embedded-keys-UNTRUSTED" }));
  assert.equal(failed.integrity.status, "FAILED");
});

test("F023 shape: a package whose only execute decision is DENY has authorization FAILED with integrity intact", () => {
  const claims = verificationClaims(
    result(HEALTHY_CHECKS, { ...HEALTHY_DETAIL, executePermit: 0, executeDeny: 1, receiptCount: 0 }),
  );
  assert.equal(claims.authorization.status, "FAILED");
  assert.ok(claims.authorization.findings.some((f: string) => f.includes("every recorded execute-phase decision was DENY")));
  assert.equal(claims.integrity.status, "VERIFIED");
  assert.equal(claims.executionCorrespondence.status, "VERIFIED");
  assert.ok(claims.executionCorrespondence.findings.some((f: string) => f.includes("vacuous")));
});

test("replay mismatch fails authorization AND policyReplay, not the fact-agreement claim split", () => {
  const claims = verificationClaims(
    result(HEALTHY_CHECKS, { ...HEALTHY_DETAIL, replayMismatches: 1, evaluationFactErrors: 0 }),
  );
  assert.equal(claims.authorization.status, "FAILED");
  assert.equal(claims.policyReplay.status, "FAILED");
  assert.ok(claims.policyReplay.findings.some((f: string) => f.startsWith("replay: failed — 1 of 2")));
});

test("recorded-fact disagreement fails authorization but leaves policyReplay to the replay evidence", () => {
  const claims = verificationClaims(
    result([fail("evaluations"), pass("revocation"), pass("receipts")], { ...HEALTHY_DETAIL, evaluationFactErrors: 1 }),
  );
  assert.equal(claims.authorization.status, "FAILED");
  // Replay itself reproduced every decision; the failure is factual
  // disagreement with the records, so policyReplay stays VERIFIED.
  assert.equal(claims.policyReplay.status, "VERIFIED");
});

test("receipt errors split: authorization errors fail authorization only; correspondence errors fail correspondence only", () => {
  const authOnly = verificationClaims(result(HEALTHY_CHECKS, { ...HEALTHY_DETAIL, receiptAuthorizationErrors: 1 }));
  assert.equal(authOnly.authorization.status, "FAILED");
  assert.equal(authOnly.executionCorrespondence.status, "VERIFIED");
  const corrOnly = verificationClaims(result(HEALTHY_CHECKS, { ...HEALTHY_DETAIL, receiptCorrespondenceErrors: 1 }));
  assert.equal(corrOnly.authorization.status, "VERIFIED");
  assert.equal(corrOnly.executionCorrespondence.status, "FAILED");
});

test("revocation failure fails authorization; revocation warning caps it at INDETERMINATE", () => {
  const failed = verificationClaims(result([...HEALTHY_CHECKS.filter((c) => c.id !== "revocation"), fail("revocation")], HEALTHY_DETAIL));
  assert.equal(failed.authorization.status, "FAILED");
  const warned = verificationClaims(result([...HEALTHY_CHECKS.filter((c) => c.id !== "revocation"), warn("revocation")], HEALTHY_DETAIL));
  assert.equal(warned.authorization.status, "INDETERMINATE");
});

test("F018 shape: hashes-only export caps authorization at INDETERMINATE and states the limit", () => {
  const claims = verificationClaims(result(HEALTHY_CHECKS, HEALTHY_DETAIL, { summary: { exportMode: "hashes-only", claimsDetail: HEALTHY_DETAIL } }));
  assert.equal(claims.authorization.status, "INDETERMINATE");
  assert.ok(claims.authorization.findings.some((f: string) => f.startsWith("contents: document bodies were withheld")));
  assert.ok(claims.verificationLimitations.some((l: string) => l.startsWith("contents: document bodies were withheld")));
  // Other claims are unaffected by the disclosure mode.
  assert.equal(claims.executionCorrespondence.status, "VERIFIED");
  assert.equal(claims.policyReplay.status, "VERIFIED");
});

test("replay disabled: policyReplay NOT_EVALUATED with the reason stated; authorization rests on recorded facts", () => {
  const claims = verificationClaims(result(HEALTHY_CHECKS, { ...HEALTHY_DETAIL, replayEnabled: false, replayedEvaluations: 0 }));
  assert.equal(claims.policyReplay.status, "NOT_EVALUATED");
  assert.ok(claims.policyReplay.findings.some((f: string) => f.startsWith("replay: not evaluated")));
  assert.equal(claims.authorization.status, "VERIFIED");
});

test("F022/F028 shape: a structurally invalid package fails integrity and leaves the rest NOT_EVALUATED", () => {
  const claims = verificationClaims(result([fail("format")], {}));
  assert.equal(claims.integrity.status, "FAILED");
  assert.equal(claims.authorization.status, "NOT_EVALUATED");
  assert.equal(claims.executionCorrespondence.status, "NOT_EVALUATED");
  assert.equal(claims.policyReplay.status, "NOT_EVALUATED");
});

test("F026/F027 honesty: the omission limit is stated on every result, verified or not", () => {
  for (const checks of [HEALTHY_CHECKS, [fail("format")]]) {
    const claims = verificationClaims(result(checks, HEALTHY_DETAIL));
    assert.ok(
      claims.verificationLimitations.some((l: string) => l.includes("does not establish that the institution disclosed every relevant event")),
    );
  }
});

test("warning inside an integrity check demotes integrity to INDETERMINATE, never to VERIFIED", () => {
  const claims = verificationClaims(result([...HEALTHY_CHECKS, warn("timestamp")], HEALTHY_DETAIL));
  assert.equal(claims.integrity.status, "INDETERMINATE");
  assert.equal(claims.authorization.status, "VERIFIED");
});

test("policy failure fails policyReplay even when replay reproduced the recorded decisions", () => {
  const claims = verificationClaims(result([...HEALTHY_CHECKS.filter((c) => c.id !== "policy"), fail("policy")], HEALTHY_DETAIL));
  assert.equal(claims.policyReplay.status, "FAILED");
  assert.equal(claims.authorization.status, "VERIFIED");
});
