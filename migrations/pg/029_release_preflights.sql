-- SPDX-License-Identifier: MPL-2.0
-- Release Preflight records (RFC-079): a durable, non-authoritative
-- dress rehearsal of the release gate. A preflight row records what the
-- gate's own snapshot + decide() produced for an action at a moment in
-- time — check results, predicted blockers, and the hash of the exact
-- snapshot evaluated — under the distinct type "release_preflight".
-- Mirrors migrations/024_release_preflights.sql.
--
-- A preflight is not a gate evaluation: it is never signed, never
-- written to gate_evaluations, never satisfies an approval, and the
-- evidence-package builder refuses any object of this type offered as
-- gate evidence (assertGateEvaluationEnvelope, records.ts). The table
-- is append-only; staleness is computed at read time by comparing the
-- stored evaluated_snapshot_hash against a rebuilt snapshot, never by
-- updating the row.
--
-- Migration numbering: SQLite 024 / PG 029 — the next pair above every
-- claim in the migration claim map (main to 018/023, clause batches at
-- 019-020 / 024-025, RFC-075 programme at 021/026, RFC-076 at 022/027,
-- RFC-077 at 023/028). The merge coordinator re-verifies at merge time.
CREATE TABLE IF NOT EXISTS release_preflights (
  id                      TEXT PRIMARY KEY,
  tenant_id               TEXT NOT NULL,
  matter_id               TEXT NOT NULL REFERENCES matters(id),
  action_id               TEXT NOT NULL,
  release_profile_ref     TEXT,
  policy_id               TEXT NOT NULL,
  policy_version          INTEGER NOT NULL,
  predicted_decision      TEXT NOT NULL,
  check_results           TEXT NOT NULL,
  predicted_blockers      TEXT NOT NULL,
  evaluated_snapshot_hash TEXT NOT NULL,
  created_by              TEXT NOT NULL REFERENCES users(id),
  created_at              TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS release_preflights_action ON release_preflights(action_id, created_at);
CREATE INDEX IF NOT EXISTS release_preflights_matter ON release_preflights(matter_id, created_at);
