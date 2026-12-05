# Build spec — RFC-079 Release Preflight: Non-Authoritative Gate Evaluation Records

Status: built under the Abstraction Tranche integration run (2026-12-04).
Source spec: `docs/rfcs/079-release-preflight-evaluations.md` (once the
registration PR lands; staged copy in the tranche staging area).

## What this builds

A durable dress rehearsal of the release gate. Running a preflight
evaluates an action with the gate's own snapshot builder and the pure
`decide()` function, and records the outcome as a **preflight record** —
a type the evidence-package builder is forbidden to consume as gate
evidence. Staff can see exactly what would block a release, fix it, and
rehearse again. A preflight confers no authority, writes no
`gate_evaluations` row, signs no evaluation envelope, and changes no
matter or action state.

## Design decisions (and where the spec sketch was reconciled)

1. **Postgres-only, like the gate.** The release gate is Postgres-only
   (v21 cutover): `previewGateAsync` → `previewGatePg` runs
   `buildSnapshotPg` + `decide()` inside a SERIALIZABLE transaction and
   records nothing. A preflight runs the same snapshot + decide inside a
   PG transaction and inserts one row into `release_preflights`. With no
   Postgres gate attached, creation and reads fail with the gate's own
   503 (`POSTGRES_GATE_UNAVAILABLE`) — fail-closed, no record, exactly
   the gate preview's behaviour without PG.
2. **Snapshot hash.** `evaluatedSnapshotHash` is `recordHash` over the
   canonical snapshot the `decide()` consumed — the same hash a real
   evaluation persists as `inputSnapshotHash`.
3. **Staleness at read.** A record's state is computed when it is read:
   the current snapshot is rebuilt with the record's own `evaluatedAt`
   pinned (so the comparison measures state change, not clock drift) and
   its hash compared to the stored one. Mismatch ⇒ the record displays
   **expired**. If the snapshot cannot be rebuilt (Postgres unavailable,
   action gone, chain unverifiable) the record also displays expired:
   unverifiable is never displayed as current.
4. **Type separation, enforced in the package builder.** Gate evaluation
   envelopes carry `schema: "aletheia.release-gate-evaluation/v1"`;
   preflight records carry `type: "release_preflight"` in their own
   table and are never signed envelopes. `assertGateEvaluationEnvelope`
   (exported from `src/server/proofspine/records.ts`) is called over
   every item of the evaluations set in
   `src/server/proofspine/export.ts`: any item whose payload schema is
   not the gate-evaluation schema — a preflight object included — throws
   and the export fails closed. Unit-tested both ways (preflight-shaped
   object rejected, real envelope accepted). The offline verifiers are
   unchanged: preflights never enter evidence packages, and this guard
   is the server-side proof.
5. **`actionId` carried alongside `matterId`.** The spec sketch has no
   `actionId`, but the gate evaluates actions; the record carries both.
6. **`releaseProfileRef`** is a nullable string recorded verbatim
   (RFC-084 profiles are rank 9, not yet built). Null means the matter's
   current release policy; the policy's id and version, taken from the
   snapshot the rehearsal consumed, are recorded either way.
7. **Check results.** Mapped from `decide()`'s `Check[]`: a passed check
   → `{ result: "pass", reasons: [] }`; a failed check →
   `{ result: "block", reasons: [<code>] }`. The current engine emits no
   warning-carrying checks, so `"warn"` exists in the record schema
   (per the RFC) but is never produced by the current `decide()`.
   `predictedBlockers` is the decision's reasons list on a DENY, and
   empty when the rehearsal would permit — displayed as "no blockers
   predicted", never as an approval.
8. **Access.** Gate preview today is `GET
   /api/actions/:actionId/gate-preview` with access `matters.read` plus
   the action's matter wall (`requireActionMatter`). Preflight run and
   history mirror it exactly: `matters.read` + the same wall. No new
   permission pair is introduced.
9. **Copy.** No surface calls a preflight "approved". The outcome is
   phrased as predicted blockers or "no blockers predicted".

## Schema

Migration pair **SQLite 024 / PG 029** (`release_preflights`): id
(`preflight_<uuid>`), tenant_id, matter_id, action_id,
release_profile_ref (nullable), policy_id, policy_version,
predicted_decision, check_results (JSON), predicted_blockers (JSON),
evaluated_snapshot_hash, created_by, created_at. Append-only: no update
or delete path exists in code.

## Surface

- API: `POST /api/actions/:actionId/preflights` (run; 201),
  `GET /api/actions/:actionId/preflights` (history with computed state).
- Console: a preflight panel on the action page (run button + history
  with current/expired state), EN/ES. Mobile: none (the RFC assigns no
  mobile surface); the shared locale strings are regenerated as usual.

## Tests

- Unit (`tests/unit/release-preflight.test.ts`): check-result mapping
  (positive), predicted blockers on DENY vs PERMIT (positive/negative),
  record assembly (type tag, both ids, hash binding, profile ref),
  staleness state function (current / changed / unverifiable), and the
  export guard (preflight rejected, real envelope accepted, garbage
  rejected).
- Integration (`tests/integration/release-preflight-pg.test.ts`,
  Postgres-gated like the other gate suites): a rehearsal on a
  releasable fixture predicts PERMIT and writes exactly one preflight
  row and **no** gate_evaluations / executions / outbox rows; a
  rehearsal on an unapproved fixture predicts DENY with blockers; a
  record reads back `current`, then `expired` after the underlying
  approval is revoked; a PERMIT-predicting preflight confers nothing —
  after the approval is revoked, a real execution still DENYs.
