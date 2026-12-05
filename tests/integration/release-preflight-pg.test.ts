// Release Preflight (RFC-079) against real PostgreSQL.
//
// Runs ONLY when ALETHEIA_TEST_POSTGRES_URL is set to a disposable
// database; otherwise each test passes with a recorded skip (same
// convention as tests/integration/postgres-gate.test.ts).
//
// What this proves against real PostgreSQL 16:
//   * a preflight on a releasable action predicts PERMIT, persists
//     exactly one release_preflights row, and writes NO gate evaluation,
//     NO execution and NO outbox row — the action stays submitted;
//   * a preflight on an unapproved action predicts DENY with the gate's
//     own blocker codes, and still records no evaluation;
//   * a fresh record reads back "current"; after the underlying
//     approval is revoked it reads back "expired", never passing;
//   * a PERMIT-predicting preflight confers nothing: once the approval
//     is revoked, a real execution still DENYs — the gate never reads
//     preflight records.

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PostgresDatabase, migratePostgres } from "../../src/server/db/postgres.js";
import { KeyStore } from "../../src/server/crypto/keystore.js";
import { FileKeyStoreAsyncSigner } from "../../src/server/crypto/signer.js";
import { loadContentKek } from "../../src/server/crypto/envelope.js";
import { sealRecord } from "../../src/server/crypto/hash.js";
import { newId } from "../../src/server/util.js";
import { executeProtectedActionPg } from "../../src/server/proofspine/execution-pg.js";
import { listPreflightsPg, runPreflightPg } from "../../src/server/proofspine/preflight-pg.js";
import { seedPgGateFixture, type PgGateFixture } from "../../src/server/proofspine/pg-gate-fixture.js";
import { appendEventPg } from "../../src/server/proofspine/events-pg.js";

const url = process.env["ALETHEIA_TEST_POSTGRES_URL"] ?? "";

interface PreflightTestCtx {
  pg: PostgresDatabase;
  keystore: KeyStore;
  eventKeys: KeyStore;
  kek: NonNullable<ReturnType<typeof loadContentKek>>;
}

let ctxPromise: Promise<PreflightTestCtx> | null = null;

async function setup(t: { skip: (msg: string) => void }): Promise<PreflightTestCtx | null> {
  if (!url) {
    t.skip("ALETHEIA_TEST_POSTGRES_URL is not set; no real PostgreSQL was run in this environment.");
    return null;
  }
  if (!ctxPromise) {
    ctxPromise = (async () => {
      const pg = new PostgresDatabase({ connectionString: url, max: 12 });
      await pg.connect();
      await pg.exec("DROP SCHEMA public CASCADE; CREATE SCHEMA public;");
      const migrations = await migratePostgres(pg, join(process.cwd(), "migrations", "pg"), new Date().toISOString());
      assert.ok(migrations.applied.length + migrations.verified.length >= 5, `expected pg migrations, got ${JSON.stringify(migrations)}`);
      const dir = mkdtempSync(join(tmpdir(), "aletheia-pg-preflight-"));
      const keystore = KeyStore.initialize(join(dir, "keys"), null, new Date().toISOString()).store;
      const eventKeys = KeyStore.initialize(join(dir, "matter-events"), null, new Date().toISOString()).store;
      const kek = loadContentKek({ kekBase64: randomBytes(32).toString("base64"), kekFile: null });
      assert.ok(kek);
      return { pg, keystore, eventKeys, kek };
    })();
  }
  return ctxPromise;
}

function gateDeps(ctx: PreflightTestCtx) {
  return { pg: ctx.pg, keys: { releaseSigner: new FileKeyStoreAsyncSigner(ctx.keystore), eventKeys: ctx.eventKeys }, contentKek: ctx.kek };
}

async function countRows(ctx: PreflightTestCtx, table: string, actionId: string): Promise<number> {
  const rows = await ctx.pg.query(`SELECT * FROM ${table} WHERE action_id = $1`, [actionId]);
  return rows.length;
}

async function revokeApproval(ctx: PreflightTestCtx, fx: PgGateFixture): Promise<void> {
  const approval = await ctx.pg.get<{ id: string }>("SELECT id FROM approvals WHERE action_id = $1", [fx.actionId]);
  assert.ok(approval);
  const now = new Date().toISOString();
  const revocation = {
    schema: "aletheia.approval-revocation/v1",
    id: newId("arv"),
    approvalId: approval.id,
    matterId: fx.matterId,
    revokedBy: fx.reviewerId,
    reason: "Withdrawn before release.",
    revokedAt: now,
  };
  const sealed = sealRecord(revocation);
  await ctx.pg.transaction(async (client) => {
    await client.query(
      "INSERT INTO approval_revocations (id, approval_id, matter_id, record_json, record_hash, created_at) VALUES ($1,$2,$3,$4,$5,$6)",
      [revocation.id, approval.id, fx.matterId, sealed.json, sealed.hash, now],
    );
    await appendEventPg(client, ctx.eventKeys, {
      scope: `matter:${fx.matterId}`, type: "approval.revoked", actor: { kind: "user", userId: fx.reviewerId }, occurredAt: now,
      subjectHash: sealed.hash,
      payload: { approvalId: approval.id, revocationId: revocation.id, recordHash: sealed.hash },
    });
  });
}

test("preflight pg (positive): a releasable action rehearses to PERMIT and records nothing but the preflight", async (t) => {
  const ctx = await setup(t);
  if (!ctx) return;
  const fx = await seedPgGateFixture({ pg: ctx.pg, eventKeys: ctx.eventKeys, contentKek: ctx.kek });

  const record = await runPreflightPg(gateDeps(ctx), { actionId: fx.actionId, requesterId: fx.caseworkerId, releaseProfileRef: null });
  assert.equal(record.type, "release_preflight");
  assert.equal(record.notAnAuthorization, true);
  assert.equal(record.matterId, fx.matterId);
  assert.equal(record.actionId, fx.actionId);
  assert.equal(record.predictedDecision, "PERMIT");
  assert.deepEqual(record.predictedBlockers, []);
  assert.ok(record.checkResults.length >= 11);
  assert.ok(record.checkResults.every((c) => c.result === "pass"));
  assert.equal(record.state, "current");
  assert.equal(record.releaseProfileRef, null);

  // Exactly one preflight row; no evaluation, no execution, no outbox;
  // the action is untouched.
  assert.equal(await countRows(ctx, "release_preflights", fx.actionId), 1);
  assert.equal(await countRows(ctx, "gate_evaluations", fx.actionId), 0);
  assert.equal(await countRows(ctx, "executions", fx.actionId), 0);
  const action = await ctx.pg.get<{ status: string }>("SELECT status FROM actions WHERE id = $1", [fx.actionId]);
  assert.equal(action?.status, "submitted");

  // Read back: still current — nothing has changed since the rehearsal.
  const history = await listPreflightsPg(gateDeps(ctx), { actionId: fx.actionId, requesterId: fx.caseworkerId });
  assert.equal(history.length, 1);
  assert.equal(history[0]?.preflightId, record.preflightId);
  assert.equal(history[0]?.state, "current");
  assert.equal(history[0]?.evaluatedSnapshotHash, record.evaluatedSnapshotHash);
});

test("preflight pg (negative): an unapproved action rehearses to DENY with the gate's blocker codes and records no evaluation", async (t) => {
  const ctx = await setup(t);
  if (!ctx) return;
  const fx = await seedPgGateFixture({ pg: ctx.pg, eventKeys: ctx.eventKeys, contentKek: ctx.kek }, { approve: false });

  const record = await runPreflightPg(gateDeps(ctx), { actionId: fx.actionId, requesterId: fx.caseworkerId, releaseProfileRef: "profile_test" });
  assert.equal(record.predictedDecision, "DENY");
  assert.ok(record.predictedBlockers.length > 0, JSON.stringify(record.predictedBlockers));
  const approvals = record.checkResults.find((c) => c.check === "approvals");
  assert.equal(approvals?.result, "block");
  assert.equal(record.releaseProfileRef, "profile_test");

  assert.equal(await countRows(ctx, "release_preflights", fx.actionId), 1);
  assert.equal(await countRows(ctx, "gate_evaluations", fx.actionId), 0);
  assert.equal(await countRows(ctx, "executions", fx.actionId), 0);
});

test("preflight pg (boundary): a record whose approval is later revoked reads back expired, never current", async (t) => {
  const ctx = await setup(t);
  if (!ctx) return;
  const fx = await seedPgGateFixture({ pg: ctx.pg, eventKeys: ctx.eventKeys, contentKek: ctx.kek });

  const record = await runPreflightPg(gateDeps(ctx), { actionId: fx.actionId, requesterId: fx.caseworkerId, releaseProfileRef: null });
  assert.equal(record.predictedDecision, "PERMIT");

  const before = await listPreflightsPg(gateDeps(ctx), { actionId: fx.actionId, requesterId: fx.caseworkerId });
  assert.equal(before[0]?.state, "current");

  await revokeApproval(ctx, fx);

  const after = await listPreflightsPg(gateDeps(ctx), { actionId: fx.actionId, requesterId: fx.caseworkerId });
  assert.equal(after.length, 1);
  assert.equal(after[0]?.state, "expired");
  // The stored record itself is unchanged (append-only): it still says
  // what the rehearsal predicted; only its freshness state moved.
  assert.equal(after[0]?.predictedDecision, "PERMIT");
  assert.equal(after[0]?.evaluatedSnapshotHash, record.evaluatedSnapshotHash);
});

test("preflight pg (adversarial): a PERMIT-predicting preflight confers nothing — after revocation the real gate still DENYs", async (t) => {
  const ctx = await setup(t);
  if (!ctx) return;
  const fx = await seedPgGateFixture({ pg: ctx.pg, eventKeys: ctx.eventKeys, contentKek: ctx.kek });

  const record = await runPreflightPg(gateDeps(ctx), { actionId: fx.actionId, requesterId: fx.caseworkerId, releaseProfileRef: null });
  assert.equal(record.predictedDecision, "PERMIT");

  await revokeApproval(ctx, fx);

  const res = await executeProtectedActionPg(gateDeps(ctx), {
    actionId: fx.actionId, requesterId: fx.caseworkerId, origin: "api",
    requestId: "req-preflight-adv-1", idempotencyKey: `preflight-adv-${fx.actionId.slice(4, 12)}`,
  });
  assert.equal(res.decision, "DENY");
  assert.ok(res.reasons.includes("APPROVAL_REVOKED"), JSON.stringify(res.reasons));
  assert.equal(await countRows(ctx, "executions", fx.actionId), 0);
});
