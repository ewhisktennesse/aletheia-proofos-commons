// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Release Preflight records (RFC-079): a durable dress rehearsal of the
// release gate, on PostgreSQL — the gate is PG-only, so a preflight is
// too. Running one executes the gate's own snapshot builder and the pure
// decide() inside a SERIALIZABLE transaction (the same inputs a real
// evaluation would consume) and records the outcome in
// `release_preflights`. It writes NO gate_evaluations row, signs NO
// evaluation envelope, inserts NO execution or outbox row, and changes
// no action or matter state. The gate never reads this table.
//
// Type separation: a preflight record carries type "release_preflight"
// end to end (record, API, UI) — never the gate evaluation schema — and
// the evidence-package builder refuses any object of this type offered
// as gate evidence (assertGateEvaluationEnvelope in records.ts).
//
// Staleness: a record's state is computed at read time. The current
// snapshot is rebuilt with the record's own evaluatedAt pinned — so the
// comparison measures state change, not clock drift — and its hash is
// compared to the stored evaluatedSnapshotHash. A mismatch displays the
// record as expired; so does any failure to rebuild (Postgres down,
// action gone, chain unverifiable): unverifiable is never current.

import { decide, type Check, type GateDecision, type GateSnapshot } from "../../../core/gate-decision.js";
import type { PgGateDeps } from "./execution-pg.js";
import { buildSnapshotPg, resolveActionTenantContextPg, type PgActivePolicy } from "./snapshot-pg.js";
import { recordHash } from "../crypto/hash.js";
import { newId } from "../util.js";

/** The distinct type tag a preflight carries end to end. Never a gate evaluation schema. */
export const PREFLIGHT_TYPE = "release_preflight" as const;

export type PreflightCheckResultValue = "pass" | "block" | "warn";

export interface PreflightCheckResult {
  check: string;
  result: PreflightCheckResultValue;
  reasons: string[];
}

export interface ReleasePreflight {
  preflightId: string;
  type: typeof PREFLIGHT_TYPE;
  notAnAuthorization: true;
  matterId: string;
  actionId: string;
  tenantId: string;
  releaseProfileRef: string | null;
  policy: { policyId: string; version: number };
  predictedDecision: "PERMIT" | "DENY";
  checkResults: PreflightCheckResult[];
  predictedBlockers: string[];
  evaluatedSnapshotHash: string;
  createdBy: string;
  createdAt: string;
}

/** A preflight as displayed: the record plus its computed freshness state. */
export interface ReleasePreflightView extends ReleasePreflight {
  state: "current" | "expired";
}

/**
 * Map the gate's Check[] onto the record's check results. A passed check
 * is a pass with no reasons; a failed check blocks with its code as the
 * reason. The current decide() emits no warning-carrying checks, so
 * "warn" is part of the record schema but is never produced here.
 */
export function mapCheckResults(checks: readonly Check[]): PreflightCheckResult[] {
  return checks.map((c) => ({
    check: c.id,
    result: c.passed ? ("pass" as const) : ("block" as const),
    reasons: c.passed ? [] : [c.code],
  }));
}

/**
 * The predicted blockers are the DENY reasons, verbatim. When the
 * rehearsal would permit there are none — displayed as "no blockers
 * predicted", never as an approval.
 */
export function predictedBlockersFor(result: Pick<GateDecision, "decision" | "reasons">): string[] {
  return result.decision === "DENY" ? [...result.reasons] : [];
}

/** Assemble the record from the exact snapshot + decision the rehearsal consumed. Pure. */
export function buildPreflightRecord(input: {
  snapshot: GateSnapshot;
  policy: Pick<PgActivePolicy, "policyId" | "version">;
  result: GateDecision;
  requesterId: string;
  releaseProfileRef: string | null;
  preflightId: string;
}): ReleasePreflight {
  const { snapshot, result } = input;
  return {
    preflightId: input.preflightId,
    type: PREFLIGHT_TYPE,
    notAnAuthorization: true,
    matterId: snapshot.matter.id,
    actionId: snapshot.action.id,
    tenantId: snapshot.matter.tenantId ?? "default",
    releaseProfileRef: input.releaseProfileRef,
    policy: { policyId: input.policy.policyId, version: input.policy.version },
    predictedDecision: result.decision,
    checkResults: mapCheckResults(result.checks),
    predictedBlockers: predictedBlockersFor(result),
    evaluatedSnapshotHash: recordHash(snapshot),
    createdBy: input.requesterId,
    createdAt: snapshot.evaluatedAt,
  };
}

/**
 * Freshness, as a pure comparison: the record is current only when a
 * rebuilt snapshot hashes to exactly the stored hash. A null hash (the
 * snapshot could not be rebuilt) is expired — unverifiable is never
 * displayed as current or passing.
 */
export function preflightState(record: Pick<ReleasePreflight, "evaluatedSnapshotHash">, currentSnapshotHash: string | null): "current" | "expired" {
  return currentSnapshotHash !== null && currentSnapshotHash === record.evaluatedSnapshotHash ? "current" : "expired";
}

interface PreflightRow {
  id: string;
  tenant_id: string;
  matter_id: string;
  action_id: string;
  release_profile_ref: string | null;
  policy_id: string;
  policy_version: number;
  predicted_decision: string;
  check_results: string;
  predicted_blockers: string;
  evaluated_snapshot_hash: string;
  created_by: string;
  created_at: string;
}

const PREFLIGHT_COLUMNS =
  "id, tenant_id, matter_id, action_id, release_profile_ref, policy_id, policy_version, predicted_decision, check_results, predicted_blockers, evaluated_snapshot_hash, created_by, created_at";

function rowToPreflight(row: PreflightRow): ReleasePreflight {
  return {
    preflightId: row.id,
    type: PREFLIGHT_TYPE,
    notAnAuthorization: true,
    matterId: row.matter_id,
    actionId: row.action_id,
    tenantId: row.tenant_id,
    releaseProfileRef: row.release_profile_ref,
    policy: { policyId: row.policy_id, version: Number(row.policy_version) },
    predictedDecision: row.predicted_decision === "PERMIT" ? "PERMIT" : "DENY",
    checkResults: JSON.parse(row.check_results) as PreflightCheckResult[],
    predictedBlockers: JSON.parse(row.predicted_blockers) as string[],
    evaluatedSnapshotHash: row.evaluated_snapshot_hash,
    createdBy: row.created_by,
    createdAt: row.created_at,
  };
}

/**
 * Run a preflight: snapshot + decide inside one SERIALIZABLE
 * transaction, then record the outcome. Nothing else is written — the
 * insert into release_preflights is the transaction's only effect.
 */
export async function runPreflightPg(
  deps: PgGateDeps,
  input: { actionId: string; requesterId: string; releaseProfileRef: string | null },
): Promise<ReleasePreflightView> {
  const evaluatedAt = (deps.now ?? (() => new Date()))().toISOString();
  const record = await deps.pg.transaction(async (client) => {
    const { snapshot, policy } = await buildSnapshotPg(
      client,
      { eventKeys: deps.keys.eventKeys, contentKek: deps.contentKek, evaluatedAt },
      { actionId: input.actionId, phase: "execute", requesterId: input.requesterId },
    );
    const result = decide(snapshot, policy.definition);
    const rec = buildPreflightRecord({
      snapshot,
      policy,
      result,
      requesterId: input.requesterId,
      releaseProfileRef: input.releaseProfileRef,
      preflightId: newId("preflight"),
    });
    await client.query(
      `INSERT INTO release_preflights (${PREFLIGHT_COLUMNS})
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
      [
        rec.preflightId,
        rec.tenantId,
        rec.matterId,
        rec.actionId,
        rec.releaseProfileRef,
        rec.policy.policyId,
        rec.policy.version,
        rec.predictedDecision,
        JSON.stringify(rec.checkResults),
        JSON.stringify(rec.predictedBlockers),
        rec.evaluatedSnapshotHash,
        rec.createdBy,
        rec.createdAt,
      ],
    );
    return rec;
  }, { isolation: "SERIALIZABLE", retries: 3 });
  // The record was written from the snapshot it evaluated in this same
  // transaction, so it is current by construction.
  return { ...record, state: "current" };
}

/** Rebuild the snapshot a record evaluated, pinned to its own evaluatedAt; null when it cannot be rebuilt. */
async function currentSnapshotHashPg(deps: PgGateDeps, record: ReleasePreflight): Promise<string | null> {
  try {
    return await deps.pg.transaction(async (client) => {
      const { snapshot } = await buildSnapshotPg(
        client,
        { eventKeys: deps.keys.eventKeys, contentKek: deps.contentKek, evaluatedAt: record.createdAt },
        { actionId: record.actionId, phase: "execute", requesterId: record.createdBy },
      );
      return recordHash(snapshot);
    }, { isolation: "SERIALIZABLE", retries: 3 });
  } catch {
    return null;
  }
}

/** The preflight history for one action, newest first, each with its computed freshness state. */
export async function listPreflightsPg(
  deps: PgGateDeps,
  input: { actionId: string; requesterId: string },
): Promise<ReleasePreflightView[]> {
  const rows = await deps.pg.transaction(async (client) => {
    await resolveActionTenantContextPg(client, input.requesterId, input.actionId);
    const res = await client.query<PreflightRow>(
      `SELECT ${PREFLIGHT_COLUMNS} FROM release_preflights WHERE action_id = $1 ORDER BY created_at DESC, id DESC`,
      [input.actionId],
    );
    return res.rows;
  }, { isolation: "SERIALIZABLE", retries: 3 });
  const views: ReleasePreflightView[] = [];
  for (const row of rows) {
    const record = rowToPreflight(row);
    views.push({ ...record, state: preflightState(record, await currentSnapshotHashPg(deps, record)) });
  }
  return views;
}
