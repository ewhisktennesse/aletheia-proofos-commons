// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// Milestone 1 (blueprint §13, backlog AP013): the five-claim verification view.
//
// A PURE function over a finished verifier result (the object returned by
// verifyPackage in core/verify-core.js). It adds no check, removes none, and
// never alters the underlying `valid` verdict: it groups the findings the
// verifier already produced into the five claim blocks that must be reported
// separately — integrity, authorization, executionCorrespondence,
// policyReplay — and states the fifth, substantiveCorrectness, the only way
// a cryptographic verifier may state it: NOT_ESTABLISHED. A verification
// result must not collapse these distinctions into a single indicator.
//
// Status vocabulary (blueprint doc 1 §13): VERIFIED / FAILED / INDETERMINATE /
// NOT_EVALUATED / NOT_APPLICABLE. INDETERMINATE lives ONLY in this reporting
// layer (Milestone 0 reconciliation, Q3): the gate and the verifier checks
// stay binary and fail-closed. This view uses INDETERMINATE where the
// evidence supplied to the verifier cannot establish a claim either way —
// no independent trust anchor, trust taken from the package itself,
// revocation state unchecked, or document bodies withheld by the export.
//
// The split of the two aggregated verifier sections is a reporting split
// over the same check outputs (reconciliation §3): the "evaluations" check
// aggregates reference/fact errors and replay mismatches, and the "receipts"
// check aggregates authorization-binding and correspondence errors. The
// verifiers therefore record the classified counts in
// summary.claimsDetail (additive; computed identically in both
// implementations) and this view consumes them.
//
// Mirrored exactly in verifier/python/aletheia_verify.py
// (verification_claims). The two implementations are differential-tested
// for byte-identical claim blocks over the same verifier results.

import { RESULT_LIMITS } from "./result-limits.js";

/** Check ids whose findings establish (or refute) the integrity claim. */
const INTEGRITY_IDS = Object.freeze([
  "format",
  "format.collections",
  "manifest.schema",
  "manifest.signature",
  "manifest.entries",
  "manifest.coverage",
  "contents",
  "signatures",
  "chain",
  "chain.head",
  "attestation",
  "matter.binding",
  "retrieval.snapshot",
  "source-manifest",
  "commitments",
  "envelope-encryption",
  "transparency",
  "timestamp",
  "system-chain",
  "checkpoint",
  "ledger",
  "revocation.binding",
  "verifier.exception",
]);

const TRUST_IDS = Object.freeze(["trust", "trust.keys", "trust.keyset"]);

const LIMIT_OMISSION =
  "An internally consistent evidence package does not establish that the institution disclosed every relevant event: " +
  "a truncated or conflicting history is detectable only where externally trusted checkpoint evidence is available.";
const LIMIT_INFORMATIONAL =
  "Some recorded fields are informational and are not trusted by the verifiers (for example the recorded CMS verification " +
  "summary, and salted-commitment values whose committed contents are not in the package by design).";
const ASSUMPTION_PROVENANCE =
  "Gate snapshots are built by the server from database state inside the gate transaction, never supplied by the client; " +
  "the recorded inputs the verifier replays are trusted to have that provenance.";
const FINDING_NO_ANCHOR = "trust: failed — no independent trust anchor could be established, so no claim can be established from this run";
const FINDING_EMBEDDED = "trust: embedded keys — trust was taken from the package itself, so this run establishes internal consistency only";
const FINDING_NO_RECEIPTS = "receipts: none in this package — execution correspondence is vacuous";
const FINDING_DENY_ONLY = "evaluations: every recorded execute-phase decision was DENY — no authorization was granted";
const FINDING_REPLAY_DISABLED = "replay: not evaluated — deterministic replay was disabled for this verification run";
const FINDING_DISCLOSURE =
  "contents: document bodies were withheld by this export (hashes-only), so recorded findings about document content could not be independently re-derived";

/**
 * Worst outcome per check id: "failed" if any entry failed, else "warning"
 * if any entry warned, else "verified" if any entry passed as info, else
 * undefined (the check did not run).
 * @param {any[]} checks
 * @returns {Map<string, string>}
 */
function outcomes(checks) {
  const map = new Map();
  for (const c of checks) {
    const prev = map.get(c.id);
    const cur = !c.ok ? "failed" : c.severity === "warning" ? "warning" : "verified";
    if (prev === "failed" || cur === "failed") map.set(c.id, "failed");
    else if (prev === "warning" || cur === "warning") map.set(c.id, "warning");
    else map.set(c.id, "verified");
  }
  return map;
}

/**
 * Build the five-claim view over a verifier result.
 * @param {{checks: any[], trust: string, summary: any}} result a verifyPackage result
 * @returns {any} the claims block (additive output; key order is part of the cross-implementation contract)
 */
export function verificationClaims(result) {
  const checks = Array.isArray(result?.checks) ? result.checks : [];
  const summary = result?.summary ?? {};
  const detail = summary.claimsDetail ?? {};
  const oc = outcomes(checks);
  const has = (/** @type {string} */ id) => oc.has(id);
  const out = (/** @type {string} */ id) => oc.get(id);

  const evaluationFactErrors = detail.evaluationFactErrors ?? 0;
  const replayMismatches = detail.replayMismatches ?? 0;
  const replayedEvaluations = detail.replayedEvaluations ?? 0;
  const evaluationsCount = detail.evaluations ?? 0;
  const replayEnabled = detail.replayEnabled !== false;
  const executePermit = detail.executePermit ?? 0;
  const executeEvaluations = (detail.executePermit ?? 0) + (detail.executeDeny ?? 0);
  const receiptAuthorizationErrors = detail.receiptAuthorizationErrors ?? 0;
  const receiptCorrespondenceErrors = detail.receiptCorrespondenceErrors ?? 0;
  const receiptCount = detail.receiptCount ?? 0;
  const approvalRecords = detail.approvalRecords ?? 0;

  // Trust gates on every claim: a run that could not establish an
  // independent trust anchor establishes nothing; a run that took its trust
  // from the package itself establishes internal consistency only. A
  // detected failure still stands in both cases (an inconsistency is a
  // fact about the package's internal consistency).
  const trustFailed = TRUST_IDS.some((id) => out(id) === "failed");
  const trustAborted = trustFailed && !has("manifest.signature");
  const embeddedTrust = result?.trust === "embedded-keys-UNTRUSTED";

  /** @param {readonly string[]} ids @returns {{status: string, findings: string[]}} */
  const byIds = (ids) => {
    /** @type {string[]} */
    const findings = [];
    let failed = false;
    let warned = false;
    let verified = false;
    for (const id of ids) {
      const o = out(id);
      if (o === undefined) continue;
      findings.push(`${id}: ${o}`);
      if (o === "failed") failed = true;
      else if (o === "warning") warned = true;
      else verified = true;
    }
    const status = failed ? "FAILED" : warned ? "INDETERMINATE" : verified ? "VERIFIED" : "NOT_EVALUATED";
    return { status, findings };
  };

  /** @param {{status: string, findings: string[]}} block @param {boolean} applyCap */
  const cap = (block, applyCap) => {
    if (!applyCap) return block;
    if (block.status === "VERIFIED") block.status = "INDETERMINATE";
    return block;
  };

  // ---- integrity -----------------------------------------------------------
  const integrity = byIds(INTEGRITY_IDS);
  if (trustAborted) {
    integrity.findings.push(FINDING_NO_ANCHOR);
    if (integrity.status !== "FAILED") integrity.status = "INDETERMINATE";
  } else if (embeddedTrust) {
    integrity.findings.push(FINDING_EMBEDDED);
    cap(integrity, true);
  }

  // ---- authorization ---------------------------------------------------------
  const authorization = { status: "NOT_EVALUATED", findings: /** @type {string[]} */ ([]) };
  if (has("evaluations")) authorization.findings.push(`evaluations: ${out("evaluations")}`);
  if (has("revocation")) authorization.findings.push(`revocation: ${out("revocation")}`);
  if (receiptAuthorizationErrors > 0) authorization.findings.push("receipts.authorization: failed");
  const authorizationFailed =
    evaluationFactErrors > 0 ||
    replayMismatches > 0 ||
    receiptAuthorizationErrors > 0 ||
    out("revocation") === "failed" ||
    (executeEvaluations > 0 && executePermit === 0);
  if (executeEvaluations > 0 && executePermit === 0) authorization.findings.push(FINDING_DENY_ONLY);
  if (trustAborted) {
    authorization.findings.push(FINDING_NO_ANCHOR);
    authorization.status = "INDETERMINATE";
  } else if (authorizationFailed) {
    authorization.status = "FAILED";
  } else if (executePermit > 0 || out("evaluations") === "verified") {
    authorization.status = "VERIFIED";
    if (out("revocation") === "warning") authorization.status = "INDETERMINATE";
    if (summary.exportMode !== undefined && summary.exportMode !== "full") {
      authorization.findings.push(FINDING_DISCLOSURE);
      authorization.status = "INDETERMINATE";
    }
    if (embeddedTrust) {
      authorization.findings.push(FINDING_EMBEDDED);
      authorization.status = "INDETERMINATE";
    }
  } else if (embeddedTrust) {
    authorization.findings.push(FINDING_EMBEDDED);
    authorization.status = "INDETERMINATE";
  }

  // ---- executionCorrespondence ------------------------------------------------
  const correspondence = { status: "NOT_EVALUATED", findings: /** @type {string[]} */ ([]) };
  if (has("receipts")) correspondence.findings.push(`receipts: ${out("receipts")}`);
  if (receiptCorrespondenceErrors > 0) correspondence.findings.push("receipts.correspondence: failed");
  if (trustAborted) {
    correspondence.findings.push(FINDING_NO_ANCHOR);
    correspondence.status = "INDETERMINATE";
  } else if (receiptCorrespondenceErrors > 0) {
    correspondence.status = "FAILED";
  } else if (out("receipts") === "verified") {
    correspondence.status = "VERIFIED";
    if (receiptCount === 0) correspondence.findings.push(FINDING_NO_RECEIPTS);
    if (embeddedTrust) {
      correspondence.findings.push(FINDING_EMBEDDED);
      correspondence.status = "INDETERMINATE";
    }
  } else if (embeddedTrust) {
    correspondence.findings.push(FINDING_EMBEDDED);
    correspondence.status = "INDETERMINATE";
  }

  // ---- policyReplay -------------------------------------------------------------
  const policyReplay = { status: "NOT_EVALUATED", findings: /** @type {string[]} */ ([]) };
  if (has("policy")) policyReplay.findings.push(`policy: ${out("policy")}`);
  if (has("replays")) policyReplay.findings.push(`replays: ${out("replays")}`);
  if (!replayEnabled) {
    policyReplay.findings.push(FINDING_REPLAY_DISABLED);
  } else if (evaluationsCount > 0) {
    policyReplay.findings.push(
      replayMismatches > 0
        ? `replay: failed — ${replayMismatches} of ${evaluationsCount} recorded decision(s) did not reproduce from their recorded inputs`
        : `replay: verified — ${replayedEvaluations} of ${evaluationsCount} recorded decision(s) reproduced deterministically`,
    );
  }
  if (trustAborted) {
    policyReplay.findings.push(FINDING_NO_ANCHOR);
    policyReplay.status = "INDETERMINATE";
  } else if (out("policy") === "failed" || out("replays") === "failed" || replayMismatches > 0) {
    policyReplay.status = "FAILED";
  } else if (!replayEnabled || evaluationsCount === 0) {
    policyReplay.status = "NOT_EVALUATED";
  } else if (out("policy") === "warning" || out("replays") === "warning") {
    policyReplay.status = "INDETERMINATE";
  } else {
    policyReplay.status = "VERIFIED";
    if (embeddedTrust) {
      policyReplay.findings.push(FINDING_EMBEDDED);
      policyReplay.status = "INDETERMINATE";
    }
  }

  /** @type {string[]} */
  const trustAssumptions = [`trust mode: ${result?.trust ?? "none"}`, ASSUMPTION_PROVENANCE];
  /** @type {string[]} */
  const verificationLimitations = [RESULT_LIMITS, LIMIT_OMISSION, LIMIT_INFORMATIONAL];
  if (summary.exportMode !== undefined && summary.exportMode !== "full") {
    verificationLimitations.push(FINDING_DISCLOSURE);
  }

  return {
    integrity,
    authorization,
    executionCorrespondence: correspondence,
    policyReplay,
    substantiveCorrectness: { status: "NOT_ESTABLISHED", reviewAttestationPresent: approvalRecords > 0 },
    trustAssumptions,
    verificationLimitations,
  };
}
