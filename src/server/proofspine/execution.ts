// The single protected-execution path — PostgreSQL only (v21 full cutover).
//
// Every way of executing a protected action — the API route, the administrative route and the
// scheduled-job runner — calls executeProtectedActionAsync(). There is no other code that inserts into
// `executions` or `outbox` (tests/integration/architecture.test.ts checks this), and the database
// refuses an execution row without a PERMIT evaluation for the same action (migration triggers).
//
// The synchronous SQLite gate (executeProtectedAction / previewGate) is DELETED: the gate must
// be PG-only, no fallback, no dual-write. The async entry points below require the production
// gate (app.pgGate, or explicit pgDeps) and fail closed — ServiceUnavailableError — when none
// is attached, instead of silently serving from SQLite. Gate logic itself is unchanged: it
// lives in execution-pg.ts (one SERIALIZABLE transaction: build the gate input from stored
// records, decide with the pure function, sign and persist the evaluation, and on PERMIT
// insert the execution, mark the action executed and enqueue the outbox message).

import { ServiceUnavailableError } from "../util.js";
import type { Check } from "../../../core/gate-decision.js";
import type { AppContext } from "../context.js";
import { executeProtectedActionPg, previewGatePg, type PgGateDeps } from "./execution-pg.js";
import type { EvaluationOrigin } from "./records.js";

export interface ExecuteRequest {
  actionId: string;
  requesterId: string;
  origin: Exclude<EvaluationOrigin, "dispatcher">;
  requestId: string;
  idempotencyKey: string;
}

export interface ExecuteResponse {
  decision: "PERMIT" | "DENY";
  evaluationId: string;
  executionId: string | null;
  reasons: string[];
  checks: Check[];
  idempotentReplay: boolean;
}

/** Resolve the production gate deps, or fail closed: there is no SQLite gate any more. */
export function requirePgGate(app: AppContext, pgDeps?: PgGateDeps): PgGateDeps {
  const deps = pgDeps ?? app.pgGate;
  if (!deps) {
    throw new ServiceUnavailableError(
      "POSTGRES_GATE_UNAVAILABLE",
      "The Postgres release gate is not attached. Protected execution is unavailable; no action was taken.",
    );
  }
  return deps;
}

/**
 * Async entry point: the Postgres production gate, PG-only. `pgDeps` overrides
 * app.pgGate (tests); with neither, this throws instead of falling back to SQLite.
 */
export async function executeProtectedActionAsync(app: AppContext, req: ExecuteRequest, pgDeps?: PgGateDeps): Promise<ExecuteResponse> {
  return executeProtectedActionPg(requirePgGate(app, pgDeps), req);
}

/** Async preview: the Postgres production gate, PG-only. Never authorizes anything. */
export async function previewGateAsync(app: AppContext, actionId: string, requesterId: string, pgDeps?: PgGateDeps) {
  return previewGatePg(requirePgGate(app, pgDeps), actionId, requesterId);
}
