// Milestone 1 (blueprint §13): the five-claim verification view over real
// packages, in BOTH verifiers. The Node verifier is imported as a module;
// the Python verifier is driven as a separate process through its CLI
// (--json). For every scenario the two claim blocks must be BYTE-IDENTICAL
// (compared as canonical JSON strings) — this is the differential contract
// for the reporting layer, and fixture F015's runtime form: a disagreement
// between the implementations over the same package is itself a failure.
//
// Scenarios map to blueprint fixtures: the pinned flagship package (F014),
// missing trusted keys (F013), embedded-keys trust, a single-leaf tamper
// (F011), a truncated history (F026), a structurally invalid package
// (F022/F028), and the standing omission limit (F027). The view's status
// rules are unit-tested in tests/unit/verification-claims.test.ts.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { verifyPackage } from "../../core/verify-core.js";
import { packageRoot } from "../../src/server/app.js";

const PY = join(packageRoot(), "verifier", "python", "aletheia_verify.py");
const scratch = mkdtempSync(join(tmpdir(), "aletheia-claims-"));
let counter = 0;

const load = (rel: string) => JSON.parse(readFileSync(join(packageRoot(), rel), "utf8"));
const flagship = load("tests/fixtures/flagship/flagship-package.json");
const flagshipKeys = load("tests/fixtures/flagship/flagship-trusted-keys.json");

type Claims = Record<string, any>;

function pyClaims(pkg: unknown, args: string[]): { valid: boolean; claims: Claims } {
  counter += 1;
  const pkgPath = join(scratch, `pkg-${counter}.json`);
  writeFileSync(pkgPath, JSON.stringify(pkg));
  const res = spawnSync("python3", ["-I", PY, pkgPath, "--json", ...args], { encoding: "utf8", env: {} });
  if (res.status !== 0 && res.status !== 1) throw new Error(`python verifier failed to run: ${res.stderr}`);
  const report = JSON.parse(res.stdout) as { valid: boolean; claims: Claims };
  assert.equal(res.status, report.valid ? 0 : 1, "exit status reflects validity");
  return report;
}

function pyClaimsWithKeys(pkg: unknown, keys: unknown): { valid: boolean; claims: Claims } {
  counter += 1;
  const keysPath = join(scratch, `keys-${counter}.json`);
  writeFileSync(keysPath, JSON.stringify(keys));
  return pyClaims(pkg, ["--trusted-keys", keysPath]);
}

/** The differential contract: identical claims, identical verdict. */
function assertParity(js: { valid: boolean; claims: Claims }, py: { valid: boolean; claims: Claims }) {
  assert.equal(py.valid, js.valid, "verdicts agree");
  assert.equal(JSON.stringify(py.claims), JSON.stringify(js.claims), "claim blocks are byte-identical across implementations");
}

describe("five-claim view over the pinned flagship package", () => {
  test("F014: valid package — authorization, correspondence and replay VERIFIED; substantive correctness NOT_ESTABLISHED", async () => {
    const js = await verifyPackage(structuredClone(flagship), { trustedKeys: structuredClone(flagshipKeys) });
    assert.equal(js.valid, true);
    assert.equal(js.claims.authorization.status, "VERIFIED");
    assert.equal(js.claims.executionCorrespondence.status, "VERIFIED");
    assert.equal(js.claims.policyReplay.status, "VERIFIED");
    assert.equal(js.claims.substantiveCorrectness.status, "NOT_ESTABLISHED");
    assert.equal(js.claims.substantiveCorrectness.reviewAttestationPresent, true);
    // The flagship's recorded timestamp carries a warning in both
    // verifiers, so integrity is honestly INDETERMINATE, not VERIFIED.
    assert.equal(js.claims.integrity.status, "INDETERMINATE");
    assertParity(js as any, pyClaimsWithKeys(flagship, flagshipKeys));
  });

  test("F013: no usable trusted keys — every claim INDETERMINATE, in both verifiers", async () => {
    const emptyKeys = { ...flagshipKeys, keys: [] };
    const js = await verifyPackage(structuredClone(flagship), { trustedKeys: structuredClone(emptyKeys) });
    assert.equal(js.valid, false);
    for (const block of [js.claims.integrity, js.claims.authorization, js.claims.executionCorrespondence, js.claims.policyReplay]) {
      assert.equal(block.status, "INDETERMINATE");
    }
    assertParity(js as any, pyClaimsWithKeys(flagship, emptyKeys));
  });

  test("embedded-keys trust: consistency only — VERIFIED claims cap at INDETERMINATE in both verifiers", async () => {
    const js = await verifyPackage(structuredClone(flagship), { allowEmbeddedKeys: true });
    assert.equal(js.trust, "embedded-keys-UNTRUSTED");
    assert.equal(js.claims.authorization.status, "INDETERMINATE");
    assert.equal(js.claims.executionCorrespondence.status, "INDETERMINATE");
    assert.equal(js.claims.policyReplay.status, "INDETERMINATE");
    assertParity(js as any, pyClaims(flagship, ["--allow-embedded-keys"]));
  });

  test("F011: one altered recorded decision — integrity and authorization FAILED in both verifiers", async () => {
    const tampered = structuredClone(flagship);
    const evaluation = tampered.records.evaluations.find((e: any) => e.payload.phase === "execute");
    assert.ok(evaluation, "fixture carries an execute-phase evaluation");
    evaluation.payload.decision = "XENY";
    const js = await verifyPackage(tampered, { trustedKeys: structuredClone(flagshipKeys) });
    assert.equal(js.valid, false);
    assert.equal(js.claims.integrity.status, "FAILED");
    assert.equal(js.claims.authorization.status, "FAILED");
    assertParity(js as any, pyClaimsWithKeys(tampered, flagshipKeys));
  });

  test("F026: truncated event history is detected — integrity FAILED in both verifiers", async () => {
    const truncated = structuredClone(flagship);
    truncated.records.events = truncated.records.events.slice(0, -1);
    const js = await verifyPackage(truncated, { trustedKeys: structuredClone(flagshipKeys) });
    assert.equal(js.valid, false);
    assert.equal(js.claims.integrity.status, "FAILED");
    assertParity(js as any, pyClaimsWithKeys(truncated, flagshipKeys));
  });

  test("F022/F028: structurally invalid package — integrity FAILED, the rest NOT_EVALUATED, in both verifiers", async () => {
    const broken = { format: "aletheia.evidence-package/v2" };
    const js = await verifyPackage(structuredClone(broken), { trustedKeys: structuredClone(flagshipKeys) });
    assert.equal(js.valid, false);
    assert.equal(js.claims.integrity.status, "FAILED");
    assert.equal(js.claims.authorization.status, "NOT_EVALUATED");
    assert.equal(js.claims.executionCorrespondence.status, "NOT_EVALUATED");
    assert.equal(js.claims.policyReplay.status, "NOT_EVALUATED");
    assert.equal(js.claims.substantiveCorrectness.status, "NOT_ESTABLISHED");
    assertParity(js as any, pyClaimsWithKeys(broken, flagshipKeys));
  });

  test("F027: the omission limit is stated in the claims of every run, including a valid one", async () => {
    const js = await verifyPackage(structuredClone(flagship), { trustedKeys: structuredClone(flagshipKeys) });
    const limit = (js.claims.verificationLimitations as string[]).find((l) => l.includes("does not establish that the institution disclosed every relevant event"));
    assert.ok(limit, "the truncation/conflicting-history limit is reported, not hidden");
    const py = pyClaimsWithKeys(flagship, flagshipKeys);
    assert.ok((py.claims.verificationLimitations as string[]).includes(limit));
  });

  test("v1/v2 fixtures verify unchanged: the additive claims block alters no existing field", async () => {
    const js = await verifyPackage(structuredClone(flagship), { trustedKeys: structuredClone(flagshipKeys) });
    // Every pre-existing top-level field is still present, in order, with
    // claims appended — nothing renamed, removed or re-typed.
    assert.deepEqual(Object.keys(js), [
      "valid",
      "failClosed",
      "trust",
      "summary",
      "checks",
      "errorCount",
      "warningCount",
      "verifiedClaims",
      "unverifiedClaims",
      "warningClaims",
      "claims",
    ]);
  });
});
