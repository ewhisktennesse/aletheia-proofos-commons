// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Release Preflight (RFC-079) — app-level entry points. Like the gate
// itself, a preflight is Postgres-only: with no production gate
// attached these fail closed with the gate's own 503
// (POSTGRES_GATE_UNAVAILABLE) and record nothing, instead of serving a
// rehearsal from anywhere else. Implementation: preflight-pg.ts.

import type { AppContext } from "../context.js";
import { requirePgGate } from "./execution.js";
import type { PgGateDeps } from "./execution-pg.js";
import { listPreflightsPg, runPreflightPg, type ReleasePreflightView } from "./preflight-pg.js";

/** Run a preflight rehearsal for an action and record it. Never authorizes anything. */
export async function runPreflightAsync(
  app: AppContext,
  input: { actionId: string; requesterId: string; releaseProfileRef: string | null },
  pgDeps?: PgGateDeps,
): Promise<ReleasePreflightView> {
  return runPreflightPg(requirePgGate(app, pgDeps), input);
}

/** The recorded preflights for an action, each with its computed freshness state. */
export async function listPreflightsAsync(
  app: AppContext,
  input: { actionId: string; requesterId: string },
  pgDeps?: PgGateDeps,
): Promise<ReleasePreflightView[]> {
  return listPreflightsPg(requirePgGate(app, pgDeps), input);
}
