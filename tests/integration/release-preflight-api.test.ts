// Release Preflight API (RFC-079) — the HTTP seam.
//
// The preflight record layer itself runs on PostgreSQL and is covered
// against a real database by tests/integration/release-preflight-pg.test.ts.
// This file covers what the HTTP layer adds, on the standard test
// harness (no Postgres gate attached):
//   * authentication and the action's matter wall guard both routes;
//   * body validation refuses a malformed releaseProfileRef before any
//     gate work happens;
//   * with no Postgres gate attached, run and history fail closed with
//     the gate's own 503 (POSTGRES_GATE_UNAVAILABLE) and record nothing —
//     there is no fallback rehearsal from any other store.

import { test } from "node:test";
import assert from "node:assert/strict";
import { startTestEnv, preparedNotice } from "../helpers/harness.js";

test("release preflights: wall, validation, and fail-closed without the Postgres gate", async () => {
  const env = await startTestEnv();
  try {
    const { cw, actionId } = await preparedNotice(env);
    const anon = env.client();

    // Unauthenticated: refused before anything else.
    assert.equal((await anon.post(`/api/actions/${actionId}/preflights`, {})).status, 401);
    assert.equal((await anon.get(`/api/actions/${actionId}/preflights`)).status, 401);

    // The action's matter wall runs before any gate work (the same
    // requireActionMatter guard as gate-preview): an unknown action is
    // a 404, never a rehearsal. (Per-matter ACL separation between
    // signed-in colleagues follows the platform's matter-wall setting,
    // exactly as it does for gate-preview today.)
    assert.equal((await cw.post(`/api/actions/act_does_not_exist/preflights`, {})).status, 404);
    assert.equal((await cw.get(`/api/actions/act_does_not_exist/preflights`)).status, 404);

    // Validation: a malformed releaseProfileRef is a 400, before the gate.
    const badRef = await cw.post(`/api/actions/${actionId}/preflights`, { releaseProfileRef: 42 });
    assert.equal(badRef.status, 400, badRef.text);
    const unknownField = await cw.post(`/api/actions/${actionId}/preflights`, { approved: true });
    assert.equal(unknownField.status, 400, unknownField.text);

    // Fail closed: no Postgres gate is attached in this harness, so a
    // well-formed run request gets the gate's own 503 — and no record.
    const run = await cw.post(`/api/actions/${actionId}/preflights`, {});
    assert.equal(run.status, 503, run.text);
    assert.equal(run.body.error.code, "POSTGRES_GATE_UNAVAILABLE");
    const runNamed = await cw.post(`/api/actions/${actionId}/preflights`, { releaseProfileRef: "profile_test" });
    assert.equal(runNamed.status, 503, runNamed.text);
    const history = await cw.get(`/api/actions/${actionId}/preflights`);
    assert.equal(history.status, 503, history.text);
    assert.equal(history.body.error.code, "POSTGRES_GATE_UNAVAILABLE");
  } finally {
    await env.close();
  }
});
