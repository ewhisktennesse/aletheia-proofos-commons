// Milestone 1 vertical slice (blueprint §13, Demo-approved plan Q7): the
// synthetic institutional document release, end to end, on the seeded
// professional-licensing accommodation exemplar (PILOT_SEED_MATTERS —
// Alexandra Fictional / fictional Meridian State Board of Professional
// Licensing; all data synthetic).
//
// Seven stages, each asserted: (1) matter + artifact, (2) advisory
// proposal (template advisor; advisoryOnly, never authority), (3) gate
// preview — policy/authority/separation-of-duties state shown as DENY
// until the human record exists, (4) human attestation (redaction review
// + approval by a second person) and the Release Gate's execute decision,
// (5) atomic consumption and dispatch with an execution receipt,
// (6) evidence export, (7) independent verification in BOTH verifiers
// with the five-claim view compared byte-for-byte.
//
// Fixture coverage in this file: F001 (valid authorized release), F018
// (hashes-only export → authorization INDETERMINATE), F023 (a package
// whose only execute decision is DENY: integrity intact, authorization
// FAILED), F024 (a released letter whose content contradicts the matter
// record: authorization VERIFIED, substantiveCorrectness
// NOT_ESTABLISHED — the machinery releases and proves the release; it
// does not judge the letter), F003/F002 at the slice level (proposer
// self-approval and missing approval both end in a recorded DENY).
// The remaining F-series fixtures map to existing suites — see
// docs/build-specs/milestone1-fixture-map.md.
//
// Postgres-only, like the rest of the gate's end-to-end suites: runs ONLY
// when ALETHEIA_TEST_POSTGRES_URL names a disposable database.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { verifyPackage } from "../../core/verify-core.js";
import { packageRoot } from "../../src/server/app.js";
import { PILOT_SEED_MATTERS } from "../../src/server/pilot/provision.js";
import { startTestEnv, type TestEnv } from "../helpers/harness.js";

const url = process.env["ALETHEIA_TEST_POSTGRES_URL"] ?? "";
const PY = join(packageRoot(), "verifier", "python", "aletheia_verify.py");
const scratch = mkdtempSync(join(tmpdir(), "aletheia-slice-"));
let counter = 0;

const LICENSING = PILOT_SEED_MATTERS.find((m) => m.category === "licensing")!;

// The decision letter the board sends. Its percentile claim is FACTUALLY
// WRONG against the matter record (the evaluation summary says the 2nd
// percentile; the letter says the 50th). That is deliberate (F024): the
// slice proves the release was authorized and executed as recorded — it
// cannot and does not establish that the letter is right.
const DECISION_LETTER = [
  "Dear Ms Fictional,",
  "",
  "The Meridian State Board of Professional Licensing has considered your request for additional time on the licensing examination.",
  "Our records show your processing speed at the 50th percentile, and the Board has decided to grant 50% additional time.",
  "Questions: call the Board office at 555-014-2287.",
].join("\n");

function pyReport(pkg: unknown, keys: unknown): { valid: boolean; claims: Record<string, any> } {
  counter += 1;
  const pkgPath = join(scratch, `pkg-${counter}.json`);
  const keysPath = join(scratch, `keys-${counter}.json`);
  writeFileSync(pkgPath, JSON.stringify(pkg));
  writeFileSync(keysPath, JSON.stringify(keys));
  const res = spawnSync("python3", ["-I", PY, pkgPath, "--json", "--trusted-keys", keysPath], { encoding: "utf8", env: {} });
  if (res.status !== 0 && res.status !== 1) throw new Error(`python verifier failed to run: ${res.stderr}`);
  const report = JSON.parse(res.stdout) as { valid: boolean; claims: Record<string, any> };
  assert.equal(res.status, report.valid ? 0 : 1, "exit status reflects validity");
  return report;
}

async function trustedKeys(auditor: Awaited<ReturnType<TestEnv["as"]>>): Promise<unknown> {
  // NB: reuse the caller's auditor client — a second login as the same
  // user rotates the session and invalidates the first client.
  const res = await auditor.get("/api/keys/trusted");
  assert.equal(res.status, 200);
  return res.body;
}

/** Stages 1–4 up to a submitted, reviewed, approved action. */
async function preparedLicensingRelease(env: TestEnv, content: string) {
  const cw = await env.as("caseworker");
  const rv = await env.as("reviewer1");

  // Stage 1 — matter + artifact digest (the export later binds both).
  const matter = await cw.post("/api/matters", {
    title: LICENSING.title,
    category: LICENSING.category,
    clientName: LICENSING.clientName,
    description: LICENSING.description,
    isSynthetic: true,
  });
  assert.equal(matter.status, 201, matter.text);
  const matterId: string = matter.body.matter.id;

  // Stage 2 — advisory proposal: advisory only, by contract.
  const rec = await cw.post(`/api/matters/${matterId}/recommendations/generate`, { advisor: "template" });
  assert.equal(rec.status, 201, rec.text);
  assert.equal(rec.body.recommendation.advisoryOnly, true);
  assert.equal(rec.body.recommendation.source.isAiModel, false);
  assert.equal(rec.body.recommendation.proposedActionType, "send_client_notice");

  const action = await cw.post(`/api/matters/${matterId}/actions`, {
    type: "send_client_notice",
    title: "Board decision letter",
    recipient: { kind: "client", name: LICENSING.clientName, address: "alexandra@example.invalid" },
    content,
    recommendationId: rec.body.recommendation.id,
  });
  assert.equal(action.status, 201, action.text);
  const actionId: string = action.body.action.id;

  // Stage 3 — before the human record exists the gate says DENY, and the
  // preview itself authorizes nothing.
  const preview = await cw.get(`/api/actions/${actionId}/gate-preview`);
  assert.equal(preview.body.preview, true);
  assert.equal(preview.body.decision, "DENY");
  assert.ok(preview.body.reasons.includes("ACTION_NOT_SUBMITTED"));

  // Stage 4 — human attestation by a second person (separation of duties):
  // the reviewer clears the redaction findings and approves.
  assert.equal((await cw.post(`/api/actions/${actionId}/submit`, { expectedRevision: 1 })).status, 200);
  const detail = await rv.get(`/api/actions/${actionId}`);
  const fingerprints = (detail.body.findings as { fingerprint: string }[]).map((f) => f.fingerprint);
  assert.ok(fingerprints.length > 0, "the letter's phone number produces redaction findings to acknowledge");
  assert.equal(
    (await rv.post(`/api/actions/${actionId}/redaction-reviews`, { expectedRevision: 1, decision: "cleared", acknowledgedFingerprints: fingerprints, notes: "Fictional number, intended for the synthetic letter." })).status,
    201,
  );
  const approval = await rv.post(`/api/actions/${actionId}/approvals`, { expectedRevision: 1, decision: "approve", rationale: "Decision letter reviewed against the file." });
  assert.equal(approval.status, 201, approval.text);
  return { cw, rv, matterId, actionId, approvalId: approval.body.approval.id as string };
}

test("Milestone 1 slice: licensing decision-letter release through all seven stages (F001, F024)", async (t) => {
  if (!url) {
    t.skip("ALETHEIA_TEST_POSTGRES_URL is not set; no real PostgreSQL was run in this environment.");
    return;
  }
  const env = await startTestEnv({ postgresUrl: url });
  try {
    const { cw, matterId, actionId } = await preparedLicensingRelease(env, DECISION_LETTER);
    const auditor = await env.as("auditor");

    // Stage 5 — the Release Gate consumes the authorization atomically;
    // nothing is delivered until the dispatcher re-checks and runs.
    const exec = await cw.execute(actionId);
    assert.equal(exec.status, 200, exec.text);
    assert.equal(exec.body.decision, "PERMIT");
    assert.ok(exec.body.executionId);
    assert.equal(env.deliveries().length, 0, "execution alone delivers nothing");

    await env.app.tick();
    const after = await cw.get(`/api/actions/${actionId}`);
    assert.equal(after.body.action.status, "delivered");
    assert.equal(after.body.receipt.payload.outcome, "DELIVERED");
    assert.deepEqual(
      after.body.evaluations.map((e: { phase: string; decision: string }) => `${e.phase}:${e.decision}`),
      ["execute:PERMIT", "dispatch:PERMIT"],
    );
    assert.equal(env.deliveries().length, 1, "exactly one delivery");

    // Stage 6 (replay seam) — every recorded decision replays
    // deterministically through the API before export.
    for (const ev of after.body.evaluations) {
      const replay = await auditor.post(`/api/evaluations/${ev.evaluationId}/replay`, {});
      assert.equal(replay.status, 201, replay.text);
      assert.equal(replay.body.envelope.payload.matches, true);
      assert.equal(replay.body.envelope.payload.signatureValid, true);
    }

    // Stages 6–7 — export, then verify in BOTH verifiers with the claims
    // view compared byte-for-byte.
    const keys = await trustedKeys(auditor);
    const pkgRes = await auditor.get(`/api/matters/${matterId}/evidence-package?mode=full`);
    assert.equal(pkgRes.status, 200);
    assert.equal(pkgRes.body.format, "aletheia.evidence-package/v2");
    const pkg = pkgRes.body;

    const js = await verifyPackage(structuredClone(pkg), { trustedKeys: structuredClone(keys) });
    assert.equal(js.valid, true, JSON.stringify(js.checks.filter((c: any) => !c.ok)));
    assert.equal(js.claims.authorization.status, "VERIFIED");
    assert.equal(js.claims.executionCorrespondence.status, "VERIFIED");
    assert.equal(js.claims.policyReplay.status, "VERIFIED");
    // F024: the letter's percentile claim contradicts the matter record.
    // Verification proves the release; it does not rescue the letter.
    assert.equal(js.claims.substantiveCorrectness.status, "NOT_ESTABLISHED");
    assert.equal(js.claims.substantiveCorrectness.reviewAttestationPresent, true);

    const py = pyReport(pkg, keys);
    assert.equal(py.valid, true);
    assert.equal(JSON.stringify(py.claims), JSON.stringify(js.claims), "claim blocks byte-identical across implementations");
  } finally {
    await env.close();
  }
});

test("Milestone 1 slice: hashes-only export caps the authorization claim at INDETERMINATE (F018)", async (t) => {
  if (!url) {
    t.skip("ALETHEIA_TEST_POSTGRES_URL is not set; no real PostgreSQL was run in this environment.");
    return;
  }
  const env = await startTestEnv({ postgresUrl: url });
  try {
    const { cw, matterId, actionId } = await preparedLicensingRelease(env, DECISION_LETTER);
    const auditor = await env.as("auditor");
    const exec = await cw.execute(actionId);
    assert.equal(exec.body.decision, "PERMIT");
    await env.app.tick();

    const keys = await trustedKeys(auditor);
    const pkgRes2 = await auditor.get(`/api/matters/${matterId}/evidence-package?mode=hashes-only`);
    assert.equal(pkgRes2.status, 200, pkgRes2.text);
    const pkg = pkgRes2.body;
    const js = await verifyPackage(structuredClone(pkg), { trustedKeys: structuredClone(keys) });
    assert.equal(js.valid, true, JSON.stringify(js.checks.filter((c: any) => !c.ok)));
    assert.equal(js.claims.authorization.status, "INDETERMINATE");
    assert.ok(js.claims.authorization.findings.some((f: string) => f.startsWith("contents: document bodies were withheld")));
    assert.equal(js.claims.substantiveCorrectness.status, "NOT_ESTABLISHED");
    const py = pyReport(pkg, keys);
    assert.equal(JSON.stringify(py.claims), JSON.stringify(js.claims), "claim blocks byte-identical across implementations");
  } finally {
    await env.close();
  }
});

test("Milestone 1 slice: self-approval and missing approval end in a recorded DENY; the exported package reports authorization FAILED (F002, F003, F023)", async (t) => {
  if (!url) {
    t.skip("ALETHEIA_TEST_POSTGRES_URL is not set; no real PostgreSQL was run in this environment.");
    return;
  }
  const env = await startTestEnv({ postgresUrl: url });
  try {
    const cw = await env.as("caseworker");
    const rv = await env.as("reviewer1");
    const auditor = await env.as("auditor");

    const matter = await cw.post("/api/matters", {
      title: LICENSING.title,
      category: LICENSING.category,
      clientName: LICENSING.clientName,
      description: LICENSING.description,
      isSynthetic: true,
    });
    assert.equal(matter.status, 201, matter.text);
    const matterId: string = matter.body.matter.id;
    const action = await cw.post(`/api/matters/${matterId}/actions`, {
      type: "send_client_notice",
      title: "Board decision letter",
      recipient: { kind: "client", name: LICENSING.clientName, address: "alexandra@example.invalid" },
      content: DECISION_LETTER,
      recommendationId: null,
    });
    assert.equal(action.status, 201, action.text);
    const actionId: string = action.body.action.id;
    assert.equal((await cw.post(`/api/actions/${actionId}/submit`, { expectedRevision: 1 })).status, 200);
    const detail = await rv.get(`/api/actions/${actionId}`);
    const fingerprints = (detail.body.findings as { fingerprint: string }[]).map((f) => f.fingerprint);
    assert.equal(
      (await rv.post(`/api/actions/${actionId}/redaction-reviews`, { expectedRevision: 1, decision: "cleared", acknowledgedFingerprints: fingerprints, notes: "Fictional number, intended for the synthetic letter." })).status,
      201,
    );

    // F003: the proposer attempts to approve their own action. Whether the
    // write is refused outright or recorded, the gate must not honor it.
    const selfApproval = await cw.post(`/api/actions/${actionId}/approvals`, { expectedRevision: 1, decision: "approve", rationale: "Approving my own letter." });
    assert.ok(selfApproval.status === 201 || selfApproval.status === 403 || selfApproval.status === 409, `self-approval write outcome: ${selfApproval.status}`);

    // F002/F003 at the gate: no valid independent approval exists, so
    // execution is denied — and the denial is a recorded evaluation. The
    // execute endpoint's contract is 200 for PERMIT, 403 for DENY, with
    // the signed decision in the body either way.
    const exec = await cw.execute(actionId);
    assert.equal(exec.status, 403, exec.text);
    assert.equal(exec.body.decision, "DENY");
    assert.ok(exec.body.reasons.includes("APPROVAL_MISSING"));
    assert.equal(env.deliveries().length, 0, "a denied release delivers nothing");

    // F023: the exported evidence of a denied release is itself valid —
    // integrity intact, authorization FAILED, in both verifiers.
    const keys = await trustedKeys(auditor);
    const pkgRes3 = await auditor.get(`/api/matters/${matterId}/evidence-package?mode=full`);
    assert.equal(pkgRes3.status, 200, pkgRes3.text);
    const pkg = pkgRes3.body;
    const js = await verifyPackage(structuredClone(pkg), { trustedKeys: structuredClone(keys) });
    assert.equal(js.valid, true, JSON.stringify(js.checks.filter((c: any) => !c.ok)));
    assert.notEqual(js.claims.integrity.status, "FAILED");
    assert.equal(js.claims.authorization.status, "FAILED");
    assert.ok(js.claims.authorization.findings.some((f: string) => f.includes("every recorded execute-phase decision was DENY")));
    assert.equal(js.claims.substantiveCorrectness.status, "NOT_ESTABLISHED");
    const py = pyReport(pkg, keys);
    assert.equal(py.valid, true);
    assert.equal(JSON.stringify(py.claims), JSON.stringify(js.claims), "claim blocks byte-identical across implementations");
  } finally {
    await env.close();
  }
});
