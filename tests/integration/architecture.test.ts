// Structural checks on the source tree. They back up the claim that there is exactly one protected
// execution path: if someone adds a second writer of executions/outbox rows, or a code path that
// reads an authorization assertion from a request, this test fails.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { packageRoot } from "../../src/server/app.js";

const root = packageRoot();

function files(dir: string, ext: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...files(full, ext));
    else if (full.endsWith(ext)) out.push(full);
  }
  return out;
}

/** Source with comments removed, so explanations of the v16 defects do not count as code. */
function code(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
}

const server = files(join(root, "src", "server"), ".ts").map((f) => ({ path: relative(root, f), text: code(readFileSync(f, "utf8")) }));

function writers(pattern: RegExp): string[] {
  return server.filter((f) => pattern.test(f.text)).map((f) => f.path).sort();
}

test("only the execution module creates executions and outbox messages", () => {
  // One execution path: the Postgres gate (execution-pg.ts). The synchronous
  // SQLite gate (execution.ts) was deleted in the v21 full cutover; the
  // Async seam in execution.ts delegates to execution-pg.ts and contains
  // no INSERT itself.
  assert.deepEqual(writers(/INSERT INTO executions/), ["src/server/proofspine/execution-pg.ts"]);
  assert.deepEqual(writers(/INSERT INTO outbox/), ["src/server/proofspine/execution-pg.ts"]);
  assert.deepEqual(writers(/status = 'executed'/), ["src/server/proofspine/execution-pg.ts"]);
});

test("only the dispatcher marks actions delivered, halted or failed", () => {
  assert.deepEqual(writers(/UPDATE actions SET status = '(delivered|halted|failed)'/), ["src/server/proofspine/dispatcher-pg.ts", "src/server/proofspine/dispatcher.ts"]);
});

test("only the Proof Spine record modules write signed evidence tables", () => {
  // records.ts still writes these tables — through its Async variants on the
  // store (the sync persistEvaluation/issueReceipt are deleted, the SQL strings remain).
  assert.deepEqual(writers(/INSERT INTO gate_evaluations/), ["src/server/proofspine/records-pg.ts", "src/server/proofspine/records.ts"]);
  assert.deepEqual(writers(/INSERT INTO export_receipts/), ["src/server/proofspine/records-pg.ts", "src/server/proofspine/records.ts"]);
  assert.deepEqual(writers(/INSERT INTO ledger_records/), ["src/server/proofspine/ledger.ts"]);
  assert.deepEqual(writers(/INSERT INTO manifests/), ["src/server/proofspine/export.ts"]);
  assert.deepEqual(writers(/INSERT INTO replay_verifications/), ["src/server/proofspine/replay.ts"]);
});

test("executeProtectedAction is gone entirely (v21 full cutover)", () => {
  // The synchronous SQLite entry point is deleted and nothing references
  // it any more — not even the job runner (jobs slice moved to
  // executeProtectedActionAsync). If this list ever grows again, a second
  // execution path has been reintroduced.
  assert.deepEqual(writers(/executeProtectedAction\(/), []);
});

test("executeProtectedActionAsync is reached only from the HTTP routes, the job runner, the airlock audit harness and its own definition", () => {
  // The async seam: Postgres gate when pgDeps is supplied, SQLite gate
  // otherwise. Callers are the HTTP routes and the async job runner; the
  // definition itself lives in execution.ts. The fourth caller is the
  // advisory-airlock audit harness (B1): it drives this seam directly,
  // like every other step it drives at the domain layer, to prove a
  // premature execute is denied. It runs only against disposable
  // instances — imported solely by its integration test and the operator
  // script (scripts/audit-advisory-airlock.mjs); nothing in the serving
  // path imports it. Registering it here is deliberate: any FURTHER file
  // reaching for the seam fails this test.
  assert.deepEqual(writers(/executeProtectedActionAsync\(/), ["src/server/proofspine/advisory-airlock.ts", "src/server/proofspine/execution.ts", "src/server/proofspine/jobs.ts", "src/server/routes.ts"]);
});

test("the gate decision function is only invoked by execution, dispatch, replay and the preflight rehearsal", () => {
  // RFC-079 registration (disclosed pin update): preflight-pg.ts is the
  // fifth invoker. A preflight is a non-authoritative rehearsal — it
  // runs decide() over the same snapshot the gate would consume and
  // records the outcome as a preflight record; it persists no
  // evaluation, inserts no execution, and the gate never reads its
  // table (proven by tests/integration/release-preflight-pg.test.ts).
  // Registering it here is deliberate: any FURTHER file reaching for
  // decide() fails this test.
  assert.deepEqual(writers(/\bdecide\(/), [
    "src/server/proofspine/dispatcher-pg.ts",
    "src/server/proofspine/dispatcher.ts",
    "src/server/proofspine/execution-pg.ts",
    "src/server/proofspine/preflight-pg.ts",
    "src/server/proofspine/replay.ts",
  ]);
});

test("no server code reads v16-style authorization assertions", () => {
  const assertion = /\b(humanApprovalValid|redactionCleared|activeConsent|authorizedRecipient|authorizedPurpose)\b/;
  assert.deepEqual(writers(assertion), ["src/server/http/validate.ts"], "only the validator mentions them, in order to reject them");
});

test("the snapshot builder never reads the HTTP request", () => {
  const snap = code(readFileSync(join(root, "src", "server", "proofspine", "snapshot.ts"), "utf8"));
  assert.ok(!/\b(req|request|ctx|body|params)\b\./.test(snap));
});

test("core modules are pure: no I/O, no clock, no randomness, no Node-specific imports", () => {
  for (const name of ["canonical.js", "gate-decision.js", "policy.js", "redaction-scan.js"]) {
    const text = code(readFileSync(join(root, "core", name), "utf8"));
    assert.ok(!/from "node:/.test(text), `${name} imports a Node module`);
    assert.ok(!/Date\.now\(|new Date\(|Math\.random\(|fetch\(|process\./.test(text), `${name} is not pure`);
  }
});

test("no decorative mathematics remains: no zero-knowledge, sheaf, adjunction, H-infinity or differential-privacy modules", () => {
  const all = [...files(join(root, "src"), ".ts"), ...files(join(root, "core"), ".js")].map((f) => relative(root, f));
  for (const f of all) assert.ok(!/(zk|sheaf|topos|adjunction|h-infinity|differential-privacy|martingale|ricci)/i.test(f), f);
});

// ---- v21 full cutover (architecture / completion slice) ----

/** Sync names that have an Async counterpart: the sync function of that
 * name was deleted in the cutover, so no src/server file may define or
 * call it any more. Derived from the Async exports themselves, so the
 * list grows automatically when a new Async variant lands. */
function asyncCounterpartBases(dirs: string[]): string[] {
  const bases = new Set<string>();
  for (const dir of dirs) {
    for (const f of files(join(root, dir), ".ts")) {
      const text = readFileSync(f, "utf8");
      for (const m of text.matchAll(/export async function (\w+)Async\(/g)) if (m[1]) bases.add(m[1]);
    }
  }
  return [...bases].sort();
}

test("no app.db call sites remain in src/server (v21 full cutover)", () => {
  // The store is the system of record. app.db survives only as the
  // test-only SqliteStore's backing / assertion surface: context.db is
  // the field, and the comments above explain the history. Any real
  // `app.db` read in src/server is a second system of record.
  // (comments stripped by code(), so the historical mentions do not count.)
  assert.deepEqual(writers(/app\.db/), []);
});

test("no better-sqlite3 import in src/server, and the SQLite access layer is imported only by the store module, app and context", () => {
  // The tree uses node:sqlite (via db/database.ts), never better-sqlite3.
  assert.deepEqual(writers(/better-sqlite3/), []);
  // db/database.ts is the synchronous SQLite layer. Only three files may
  // touch it: the store module (SqliteStore, the named test-only
  // exception), app.ts (buildApp/init open the test-surface database),
  // and context.ts (the AppContext.db field's type). Anything else
  // importing it is a new sync-SQLite path.
  assert.deepEqual(
    writers(/from "(\.\.?\/)+(db\/)?database\.js"/),
    ["src/server/app.ts", "src/server/context.ts", "src/server/db/store.ts"],
  );
});

test("routes import domain only via Async variants (v21 full cutover)", () => {
  const bases = asyncCounterpartBases(["src/server/domain"]);
  const routes = code(readFileSync(join(root, "src", "server", "routes.ts"), "utf8"));
  const offenders = bases.filter((name) => new RegExp(`\\b${name}\\s*\\(`).test(routes));
  assert.deepEqual(offenders, [], "routes.ts calls a deleted sync domain function");
});

test("no sync function with an Async counterpart remains anywhere in src/server (v21 full cutover)", () => {
  const bases = asyncCounterpartBases(["src/server/domain", "src/server/auth", "src/server/proofspine"]);
  // events.ts itself holds the Async event functions.
  for (const m of code(readFileSync(join(root, "src", "server", "events.ts"), "utf8")).matchAll(/export async function (\w+)Async\(/g)) if (m[1]) bases.push(m[1]);
  const unique = [...new Set(bases)].sort();
  assert.ok(unique.length > 40, `expected dozens of Async counterparts, found ${unique.length}`);
  // Deleted sync functions with no Async counterpart (their callers were
  // converted to a differently-named Async function or deleted with them):
  // users.toPublic, users.failuresByApp/addressFailures/noteAddressFailure,
  // password-reset.requestsByApp/requestCounts/findUser, totp-store.readRow.
  for (const name of ["toPublic", "failuresByApp", "addressFailures", "noteAddressFailure", "requestsByApp", "requestCounts", "findUser", "readRow"]) {
    unique.push(name);
  }
  // Known name collisions (same identifier, different function — not the
  // deleted sync function): crypto/signer.ts login(pin) is the PKCS#11
  // session login, not the deleted auth login().
  const allowedCollisions = new Set(["src/server/crypto/signer.ts: login"]);
  const offenders: string[] = [];
  for (const f of server) {
    for (const name of unique) {
      if (new RegExp(`\\b${name}\\s*\\(`).test(f.text) && !allowedCollisions.has(`${f.path}: ${name}`)) offenders.push(`${f.path}: ${name}`);
    }
  }
  assert.deepEqual(offenders, []);
});

test("the synchronous openApp entry point is gone (v21 full cutover)", () => {
  // openAppAsync is the only opener; the sync openApp (SQLite runtime
  // path) was deleted. The name still appears in prose (comments are
  // stripped) but never as a definition or call.
  assert.deepEqual(writers(/export function openApp\(|[^A-Za-z]openApp\(/), []);
  assert.ok(writers(/export async function openAppAsync\(/).includes("src/server/app.ts"));
});
