# Build spec — five-claim verification view (Milestone 1)

Status: implemented. Blueprint §13 / backlog AP013, built under the
Milestone 0 reconciliation plan (Demo-approved 2026-12-05, Q1–Q7).

## What was built

A pure reporting function over a finished verification result, in both
verifiers, in the same change:

- `core/verification-claims.js` — `verificationClaims(result)`, imported by
  `core/verify-core.js`, which attaches the result as `claims` on the
  object `verifyPackage` returns.
- `verification_claims(result)` in `verifier/python/aletheia_verify.py`,
  attached identically by `verify_package`.

The output is **additive only**: no existing field of the verification
result changed, was renamed, or was removed; the v1 and v2 fixtures verify
unchanged. Both command-line verifiers print the five blocks in text mode
and include them in `--json` output.

## The five blocks

| Block | Meaning |
|---|---|
| `integrity` | The package's records are authentic (trusted signatures verify), complete against the signed manifest, internally consistent, and hash-chain sound. |
| `authorization` | The recorded gate decisions were justified by the recorded facts: approvals valid, unrevoked, unexpired, revision- and policy-bound, from someone other than the proposer, and deterministic replay reproduces the recorded execute-phase decisions. At least one execute-phase PERMIT must exist for VERIFIED. |
| `executionCorrespondence` | Every execution receipt corresponds to the authorization it cites: same action, payload digest, revision and recipient, and the dispatch-time decision matches the recorded outcome. |
| `policyReplay` | The recorded policy was available to the verifier and every recorded decision reproduced deterministically from its recorded inputs. |
| `substantiveCorrectness` | Always `{status: "NOT_ESTABLISHED", reviewAttestationPresent: boolean}`. Verification proves provenance, authorization and correspondence — never that a released document's contents are true, lawful or wise. `reviewAttestationPresent` reports only whether human approval records exist in the package. |

Statuses are `VERIFIED`, `FAILED`, `INDETERMINATE`, `NOT_EVALUATED`
(blueprint §13.2). `INDETERMINATE` exists only in this reporting layer:
the gate still decides PERMIT/DENY and the package verdict is still
valid/invalid. The view also emits `trustAssumptions` and
`verificationLimitations` (which always include the verifiers' standing
limits text and the omission limit: an internally consistent package does
not establish that every relevant event was disclosed).

## How the split is computed

Findings are derived only from check ids, outcomes, severities and
classified counters — never from message text (the two implementations'
messages differ in places). Because the `evaluations` and `receipts`
checks each aggregate two claim aspects, both verifiers record a
`summary.claimsDetail` counter object while verifying:

- evaluations: fact-agreement errors vs replay mismatches are counted
  separately; execute-phase PERMIT/DENY counts are recorded;
- receipts: errors about the authorizing evaluation itself
  (authorization) vs errors about payload/recipient/dispatch
  correspondence are counted separately.

Trust gates every claim: if trust failed before any signature was checked
(missing or unusable trusted keys), all four established-claims report
INDETERMINATE. If trust came from the package's own embedded keys, VERIFIED
caps at INDETERMINATE (internal consistency only). A detected failure
always stands. A hashes-only export caps `authorization` at INDETERMINATE
because recorded findings about withheld document bodies cannot be
independently re-derived.

The two implementations are differential-tested for byte-identical claim
blocks over the same packages (`tests/integration/verification-claims.test.ts`),
and the status rules are unit-tested with synthetic results
(`tests/unit/verification-claims.test.ts`). The mobile verifier is out of
scope: it is a device verify-only provider and does not emit the package
report.

## Fixture map — blueprint F001–F028

Where each blueprint conformance fixture is proven. "New" = added by
Milestone 1; everything else already existed and is cited, not rebuilt.

| Fixture | Expected | Proven by |
|---|---|---|
| F001 valid release → Permit | Permit | New: `milestone1-document-release-slice.test.ts` (seven-stage slice); `workflow.test.ts`; `postgres-gate.test.ts` |
| F002 missing approval → Deny | Deny | New: slice test 3; `gate-decision.test.ts` (APPROVAL_MISSING); `postgres-gate.test.ts`; `acceptance-attacks.test.ts` |
| F003 self-approval → Deny | Deny | New: slice test 3; `gate-decision.test.ts` (APPROVAL_SELF_APPROVAL); Appendix C suite |
| F004 revoked approval → Deny | Deny | `gate-decision.test.ts` (APPROVAL_REVOKED); `postgres-gate.test.ts`; `cross-implementation.test.ts` |
| F005 expired authority → Deny | Deny | `gate-decision.test.ts` (APPROVAL_EXPIRED, APPROVAL_NOT_YET_VALID) |
| F006 modified document digest → Deny | Deny | `gate-decision.test.ts` (ACTION_PAYLOAD_INTEGRITY_FAILURE; APPROVAL_STALE for approval-side digest) |
| F007 modified policy version → Deny | Deny | `gate-decision.test.ts` (APPROVAL_POLICY_VERSION_MISMATCH, APPROVAL_PREDATES_POLICY_ACTIVATION); policy integrity check |
| F008 unauthorized tenant → Deny | Deny | `gate-decision.test.ts` (REQUESTER_NOT_AUTHORIZED); pg tenant-RLS tests in the integration suite (a non-member cannot see or execute another tenant's action) |
| F009 AI attempts direct execution → Deny | Deny | Appendix C / `tests/adversarial/advisor-boundary-v22.test.ts`; advisor contract tests (advisoryOnly) |
| F010 duplicate execution → existing outcome | Reject/return existing | `postgres-gate.test.ts` (idempotent replay); dispatcher idempotency tests |
| F011 altered manifest → verification failure | Failure | New: `verification-claims.test.ts` (altered recorded decision); `whole-package-tamper.test.ts` (leaf-by-leaf corpus); `evidence-tamper.test.ts` |
| F012 invalid signature → verification failure | Failure | `whole-package-tamper.test.ts`; `evidence-tamper.test.ts`; crypto-adversarial suite |
| F013 missing trusted key → INDETERMINATE | Indeterminate claim | New: `verification-claims.test.ts` + unit tests (reporting layer only, per Q3) |
| F014 valid offline package → success | Success | New: `verification-claims.test.ts` (pinned flagship); both CLI verifiers |
| F015 Node/Python disagreement → blocking | Blocking | New: byte-identical claims assertions in `verification-claims.test.ts` and the slice test; `check:differential`; whole-package differential driver |
| F016 unauthorized destination substitution → Deny | Deny | `gate-decision.test.ts` (RECIPIENT_NOT_PERMITTED); receipt correspondence errors in both verifiers (post-hoc detection) |
| F017 approval bound to earlier revision → Deny | Deny | `gate-decision.test.ts` (APPROVAL_STALE for revision and for content) |
| F018 redacted evidence, insufficient disclosure → INDETERMINATE claim | Indeterminate claim | New: slice test 2 (hashes-only export caps authorization) |
| F019 concurrent consumption → at most one success | At most one | `postgres-gate.test.ts` (10-way concurrent execute: exactly 1 PERMIT); multiprocess dispatcher tests |
| F020 external outcome unavailable → execution uncertain | Uncertain receipt | Dispatcher outcome tests (`review-findings.test.ts`, `v19-fault-injection.test.ts`): unconfirmed attempts are receipt-carried, never silently delivered |
| F021 revocation information modified → verification failure | Failure | `evidence-export-v2.test.ts` (revocation-list swap rejected via revocation.binding in both verifiers) |
| F022 unsupported protocol version → explicit unsupported result | Explicit result | New: `verification-claims.test.ts` (integrity FAILED, other claims NOT_EVALUATED); strict-parser tests in both verifiers |
| F023 cryptographically valid but unauthorized → split claims | integrity ok / authorization FAILED | New: slice test 3 (DENY-only package) + unit tests |
| F024 authorized but factually wrong → split claims | authorization VERIFIED / substantiveCorrectness NOT_ESTABLISHED | New: slice test 1 (decision letter contradicts the matter record) + unit tests |
| F025 authorization changes during preparation → re-evaluate/deny | Halt | `acceptance-attacks.test.ts` (dispatcher re-checks and halts after post-execution revocation; revocation racing execution) |
| F026 truncation → detected where checkpoint evidence permits | Detection + stated limit | New: `verification-claims.test.ts` (truncated event history fails integrity); checkpoint tests |
| F027 conflicting histories → detection limit stated | Limit reported | New: the omission limit is asserted present in `claims.verificationLimitations` in both verifiers |
| F028 oversized/malformed package → safe rejection | Safe rejection | New: `verification-claims.test.ts` (structurally invalid package); strict-parser and fuzz-adjacent tests in both verifiers |

## Deliberately not done

- No gate outcome INDETERMINATE (Q3): the fail-closed PERMIT/DENY collapse
  is a safety property of the gate and both verifiers.
- No wire-type renames (Q1): the execution receipt stays `ExportReceipt`;
  documentation vocabulary only.
- No governance packs or signed delegation assertions (Q4): deferred per
  the reconciliation plan (RFC-098 territory).
