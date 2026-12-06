# Changelog — Aletheia ProofOS Commons v22

This changelog records **only** changes made in the v22 rebuild that the
changelog author verified first-hand. It does not invent entries.

**Scope note (2026-11-27).** Other v22 agents are working in this tree
concurrently (files under `src/` and `web/` show modification times
inside this session that are not this agent's edits). Their changes are
**not** recorded here — each agent records its own. This file records
the deployment / CI / packaging / governance-docs work (Agent D) and
the baseline audit (Agent A). If a source change is not listed below,
it is not because it did not happen; it is because it is not this
agent's to record.

## Unreleased — five-claim verification view (2026-12-05)

- **Milestone 1: verifiers report five claims, not just a verdict.** Both
  offline verifiers (JavaScript `core/verify-core.js` and Python
  `verifier/python/aletheia_verify.py`, same change) attach an additive
  `claims` block to every package verification result: `integrity`,
  `authorization`, `executionCorrespondence` and `policyReplay`, each
  VERIFIED / FAILED / INDETERMINATE / NOT_EVALUATED, plus
  `substantiveCorrectness`, which is always NOT_ESTABLISHED (verification
  proves a release was authorized and carried out as recorded; it does not
  judge the released document). The block also carries `trustAssumptions`
  and `verificationLimitations`. Supporting change: both verifiers record
  classified `summary.claimsDetail` counters (evaluation fact errors vs
  replay mismatches; receipt authorization errors vs correspondence
  errors). No existing result field changed; the v1/v2 fixtures verify
  unchanged; the two implementations are differential-tested for
  byte-identical claim blocks. Build spec:
  `docs/build-specs/verification-claims-build-spec.md`, including the
  F001–F028 fixture map. End-to-end slice test:
  `tests/integration/milestone1-document-release-slice.test.ts`.

## Unreleased — v23 pilot provisioning (2026-12-02)

- **Pilot provisioning + Aletheia AI advisor option (ADR 040).** New
  `aletheia pilot-provision <institution> [--advisor template|aletheia-ai]`:
  per-institution database/keys/key service named in the provisioning
  record, four named invite-only accounts, reviewer MFA recorded, the
  three synthetic demo matters, no shared passwords. The Aletheia AI
  (Anthropic-backed) option resolves its key source before anything is
  provisioned — the institution's `ANTHROPIC_API_KEY`, or the Replit AI
  Integrations variables on Replit-hosted instances — and fails closed
  with nothing created when no key source is present; key values never
  enter the record, the repo, or logs. Accounts are issued through
  single-use enrolment tokens (`enrolment_tokens`, migrations 010 /
  pg 013) redeemed at `POST /api/auth/enrol`. Ported from the Phase 7
  design (build-tree ADR 047) at the OWNER's direction; the
  legal-review-gated Phase 7 pilot documents are not part of this change.

## Unreleased — v23 Phase 1 (2026-12-01)

- **F4 — key custody (completed by WP2, PR #1, merged 2026-12-02).**
  One `releaseSigner` is built once at startup on the app context; in
  production it is the initialised key-service signer, and every
  release record — gate evaluations, receipts, v1/v2 manifests,
  ledger records, replay records — signs asynchronously through it
  with purpose `release`. Tree heads sign through the same signer.
  Production revocation lists come from the key service's own signed
  list, never the file keystore. The file keystore opens verify-only
  in production (its `sign()` throws), and startup asserts on the
  signer actually built rather than on environment variables. The
  PKCS#11 provider was fixed to sign inputs over 1024 bytes
  (single-shot `C_Sign`; ADR 039 addendum). The AWS KMS Ed25519
  adapter exists in code but is stub-tested only and does not count
  as a production backend until it is live-tested. ADR 037, as
  completed by ADR 039.
- **F5 — root of trust.** Purpose-separated keys/domains (release /
  checkpoint / keyset) as the certification model, root-signed keyset
  statements, both verifiers accept `--root-fingerprint` + `--keyset`
  and reject uncertified keys and purpose violations; since WP2,
  `--keyset` without `--root-fingerprint` is a hard error in both
  verifiers. `aletheia keys publish` now also certifies the
  key-service public keys; `docs/KEYS.md`; root ceremony kit
  `docs/runbooks/root-ceremony.md` + `scripts/root-ceremony.mjs`;
  stewardship statement prepared UNSIGNED at `docs/STEWARDSHIP.md`.
  Current limit, stated plainly: the key service's working key is
  multi-purpose today — no dedicated checkpoint- or keyset-purpose
  working key exists yet, and purpose separation for tree heads and
  revocation lists is not claimed (ADR 039). **No real root key
  exists yet** — OWNER hardware-token ceremony pending. ADR 038.

> **Corrected (2026-12-02).** The original version of this entry,
> written when Phase 1 first landed as commit cb28547, is preserved
> verbatim below. It overstated what that commit did: at cb28547 the
> release records were still signed with the file keystore in
> production (only matter-event signing used the key service); the
> production guard checked configuration — environment variables and
> construction sites — not the signer actually built, and as landed
> it refused production startup unconditionally; and the Phase 1 CI
> runs failed — #141 at the Docker "Wait for app health" step and
> #142 at the runtime smoke test's evidence export. Fixes 9054b314
> and dc4b089 brought main green (run #143), and the completion
> described above landed in PR #1 (merged 2026-12-02 as b9e6111,
> Production CI green on the PR and on main). Original text:
>
> - **F4 — key custody.** Signer seam extended: production guard at every
>   construction site (app startup, `signerFromConfig`, export-v2 log
>   default via `signerForKeyStore`); file keystore test-only; new real
>   `AwsKmsEd25519Signer` (KMS Sign API, `ED25519_SHA_512`, stub-tested —
>   live AWS test blocked on OWNER AWS account); `deploy/replit-run.sh`
>   config routes the demo through the key service with the production
>   guard active (no redeploy). ADR 037.
> - **F5 — root of trust.** Purpose-separated keys/domains (release /
>   checkpoint / keyset), root-signed keyset statements, both verifiers
>   accept `--root-fingerprint` + `--keyset` and reject uncertified keys
>   and purpose violations; `aletheia keys publish`; `docs/KEYS.md`;
>   root ceremony kit `docs/runbooks/root-ceremony.md` +
>   `scripts/root-ceremony.mjs`; stewardship statement prepared UNSIGNED at
>   `docs/STEWARDSHIP.md`. **No real root key exists yet** — OWNER
>   hardware-token ceremony pending. ADR 038.

## Unreleased — v23 proof objects (2026-12-02)

- **Contradiction records (A1).** New sealed record type
  (`aletheia.contradiction/v1`, migrations `012`/`pg 015`): a recorded
  statement that two parts of a matter disagree, with a reviewer-set
  materiality. The release gate gains a conditional `contradictions`
  check: a material contradiction that is still open blocks release; a
  record that fails its integrity check blocks regardless of materiality.
  Snapshots recorded before this change carry no `contradictions` field
  and replay exactly as recorded (same rule in both verifiers).
- **Dispositions and dissent overrides (A3).** A contradiction leaves the
  open state only through a separate append-only disposition record
  (resolved / preserved as dissent / overridden) that copies the
  contradiction's statement verbatim, names the person deciding, and
  requires a rationale; the gate refuses an override whose rationale is
  missing, whose decider is unnamed, or whose dissent was not preserved.
  A second disposition is refused. A separate dissent-override record
  covers advisor recommendations: its dissent text is derived server-side
  from the stored subject record, never from the request.
- **Manual path selections (A2).** Choosing to proceed without the
  advisor is a sealed record (who, why, advisor state, source
  references). A selection without source references is refused at write
  time, and the gate's conditional `manual.path` check re-verifies every
  recorded selection, so a sourceless row found in the store still fails.
- **Verifier agreement.** Both offline verifiers (JavaScript and Python)
  implement the two conditional checks and cross-check every snapshot
  contradiction/disposition/manual-path entry against its attestation
  event in the package's hash chain. No evidence-package collection was
  added: previously exported packages verify exactly as before.
- **Ordering and finalizer invariants (B6/B2).** Named tests pin the
  release-chain order (no execution or receipt behind a denied
  evaluation; a denied dispatch re-evaluation yields only a HALTED
  receipt and no delivery; ledger finalization refuses until every
  action is terminal) and the named-finalizer registry (only the
  finalize route may finalize a matter; only the dispatchers may issue
  receipts or persist evaluations; the advisor tree references none of
  them).
- Four new API routes; `docs/API.md` now documents all 89 routes the
  router serves (the count also corrects two routes the doc had missed
  before this change); console entry points for
  the new records are recorded as remaining work in the
  interface-coverage test (the records are listed in the matter detail
  response today).

## Unreleased — v23 Phase 0 (2026-12-01)

Phase 0 of the v23 directive (license and public surface). File changes
only; nothing here is a verified runtime result.

- **F1 — license headers.** The seven `core/` modules and three
  `verifier/python/` files that carried `SPDX-License-Identifier:
  UNLICENSED` now carry MPL-2.0 plus the MPL-2.0 Exhibit A notice.
  New `scripts/license-lint.mjs` (wired as `npm run lint:license` and
  into `npm run lint`, hence into `npm run validate`) fails on a
  stripped or non-MPL header in the tagged set. The other 220 source
  files in scope carry no header at all — recorded as a known state,
  not silently fixed.
- **F3 — claims and self-score.** `docs/AUTHORIZATION.md` and
  `docs/THREAT_MODEL.md` no longer describe the gate as a SQLite
  `BEGIN IMMEDIATE` transaction; they describe the SERIALIZABLE
  PostgreSQL gate transaction that the code runs (ADR 036). The
  self-score (8.39, and the 7.53 comparison) is removed from
  `README.md` and `site/index.html` and replaced with dated, checkable
  facts (CI run #71, 2026-11-29; suite record 583/0/2 of 585;
  outside reviews pending). The score remains in
  `docs/VERIFICATION.md` and `BUILD_VALIDATION.json` by design.
- **F2 — prepared, not executed.** A proposed removal list for
  business material (pitch deck, prospect register, `docs/outreach/`,
  fellowship briefs) was prepared for OWNER confirmation. Nothing was
  deleted.
- **Public demo sign-in box (OWNER-approved, 2026-12-01).** The login
  page now shows a "Public demo" box — the shared demo sign-in and a
  one-click fill button — but only on a deployment that has opted into
  demo seeding (`ALETHEIA_ALLOW_DEMO_SEED=1`) and carries the demo
  password in its environment (`ALETHEIA_DEMO_PASSWORD`), served by the
  new pre-auth `GET /api/auth/demo-hint`. Every other deployment gets
  `{ demo: false }` and an unchanged login page; the password is read
  from the environment at runtime and is never hard-coded. EN/ES
  strings added; covered by `tests/integration/demo-hint.test.ts` and
  `tests/e2e/demo-login-box.e2e.mjs`.

## v22.0.0 — released 2026-11-29 (GitHub release v22.0.0, tag v22.0.0 on commit 617aaa94; first published to GitHub 2026-11-28)

**Status: v22 delivered as a development build 2026-11-27 (Classification C,
NOT production-ready) and published to GitHub 2026-11-28; the changelog
below records what each phase agent claimed, with the validator's
execution evidence in `docs/VERIFICATION.md` and `BUILD_VALIDATION.json`.
**DO NOT take this changelog's claims as verified on its own authority.**** No v22 build, test
run, container build, or scan has executed (no node, Docker, or psql
in this environment — see `docs/VERIFICATION.md`). Every item below is
a file change, not a verified result.

**Update 2026-11-27 (validator + Docker/Trivy/ZAP track):** the
statement above is now stale for the items that HAVE since executed —
`npm ci`, typecheck (server + web, exit 0), build (exit 0), full test
suite on Postgres (574 tests, 573 pass / 0 fail / 1 skipped, plus the
skipped roles test 3/3), Python verifier, and the independent
verification demo (see `BUILD_VALIDATION.json`); the main `Dockerfile`
built via Podman (image `aletheia-proofos-commons:22.0.0`, ID
`9eda739d80b8`, 246 MB) with health/smoke passing; Trivy scanned the
built image (49 CRITICAL/HIGH — see `docs/TRIVY_EXCEPTIONS.md`); ZAP
baseline ran (0 fail, 1 informational warn, 61 pass). Still NOT run
anywhere: `docker build`, `docker compose up`, GitHub CI, Playwright
e2e; 20-repeat closed 2026-11-28 (20 clean data points).

### Package identity

- `package.json`: renamed `aletheia-proofos` →
  `aletheia-proofos-commons`, version `21.0.0` → `22.0.0`, license
  stays `MPL-2.0`, description rewritten for v22 Commons. **No
  dependency added, removed, or re-versioned.**
- `package.json`: `"private": true` **kept** — the tree is not
  publishable (v21 NO-GO carried forward: client coverage, Trivy 48 in
  v21 — **49 on the built v22 image, freshly scanned 2026-11-27**,
  compose-up never run, 20-repeat closed 2026-11-28 / ZAP ran, Tier B
  pending). It is removed only when the gate in `docs/VERIFICATION.md`
  is green.
- New scripts: `ci:install` (`npm ci --no-audit --no-fund`),
  `test:unit`, `test:integration`, `test:security`,
  `coverage:server`, `db:migrate`, `db:seed`, `dev`, `validate`
  (lint + typecheck + build + full suite + Python verifier +
  security tests, failures propagate via `&&`). Existing scripts
  unchanged.

### Deployment

- `Dockerfile`: header rewritten for v22 (carried-forward status
  stated honestly; base digest **unchanged** on purpose — a newer
  digest exists and was deliberately not adopted without a build +
  fresh Trivy scan); stale "default database is SQLite… gate still
  runs on SQLite" paragraph corrected to PostgreSQL 16; OCI labels
  added (title, version 22.0.0, license MPL-2.0).
- `Dockerfile.cell`: header + build-command tag updated to v22
  (`aletheia-proofos-commons:22.0.0`); cell workarounds unchanged.
- `docker-compose.yml`: image retagged
  `aletheia-proofos-commons:22.0.0`; **`postgres` moved out of its
  profile into the default stack** (the app depends on it and its
  URL points at host `postgres`; a plain `up` previously started the
  app without its database); app-facing secrets
  (`ALETHEIA_PG_APP_PASSWORD`, `KEY_SERVICE_TOKEN`,
  `KEY_SERVICE_KEY_ID`) are now **required** (`${VAR:?…}` — compose
  fails closed if unset) instead of `change-me` defaults; the
  disposable local postgres/keycloak bootstrap passwords keep dev-only
  defaults (documented). Header records the v22 verification status
  (compose-up NOT RUN here).
- `.env.example`: rewritten for v22 — added `ALETHEIA_POSTGRES_URL`,
  `ALETHEIA_PG_AUTO_MIGRATE`, `ALETHEIA_POSTGRES_MIGRATOR_URL`,
  key-service, OIDC, SMTP, metrics, and envelope-encryption settings;
  SQLite `ALETHEIA_DB_PATH` / `ALETHEIA_KEY_DIR` lines marked legacy.
- `.gitignore`: added `.docker-cache/`, `sbom.cdx.json`,
  `trusted-keys.json`, `coverage.log`.
- New `scripts/db-migrate.mjs`: migrator-role runner for
  `migrations/pg/` (no seeding, no gate-pattern rows — unlike
  `scripts/postgres-check.mjs`); reads
  `ALETHEIA_POSTGRES_MIGRATOR_URL` with `ALETHEIA_POSTGRES_URL`
  fallback; requires `npm run build` first; prints redacted JSON;
  exit non-zero on failure. **Not executed here** (needs `dist/` +
  live Postgres).
- **Not done:** pnpm migration. pnpm and corepack do not exist in
  this environment (`command not found`, exit 127 each), so no
  `pnpm-lock.yaml` was fabricated; the tree stays on npm +
  `package-lock.json`. See `docs/VERIFICATION.md` §6.

### Developer environment

- New `.devcontainer/devcontainer.json` + `.devcontainer/docker-compose.yml`:
  Node.js 22 image + PostgreSQL 16 service, Python 3.13 feature,
  `npm ci` + `npm run build` as the post-create command. **Not
  launched here** (no Docker daemon); references only files/commands
  that exist in the tree.

### CI

- `.github/workflows/production-ci.yml` (rewritten for v22): separate
  `test-unit`, `test-integration` (Postgres service + two-pass
  roles.sql + `db:migrate`), `test-security`, and `test-e2e` jobs;
  build job keeps lint/typecheck/double-build; coverage, mutation,
  audit+SBOM, docker (build + compose config + compose up + health +
  runtime smoke + Trivy gate), and docs-drift jobs; scoped
  per-job `contents: read` permissions; concurrency
  cancel-in-progress. **Run twice on GitHub since (runs #1 and #6,
  both failed; no green run yet — fixes in progress);** validated
  by reading only before the first run (no actionlint/yamllint here). Actions pinned to
  major tags; immutable-SHA pinning is a follow-up (SHAs must be
  resolved on a host with network access, not invented).
- Deleted `.github/workflows/offline-security-checks.yml` (partial v18
  workflow; its checks are merged into `production-ci.yml`).

### Documentation (new)

- `START_HERE.md` (root): shortest route from checkout to working
  demo, with UNVERIFIED steps marked.
- `docs/VERIFICATION.md`: v22 go/no-go gate — carried-forward Tier A
  table, exact environment blockers, what v22 executed (secret scan;
  SBOM inventory via bun; Python self-test via the audit) vs BLOCKED /
  NOT RUN, and the ordered host checklist.
- `docs/API.md`: all 83 HTTP routes (method + required permission),
  extracted from `src/server/routes.ts`.
- `docs/DATA_MODEL.md`: PostgreSQL schema, 41 tables, three roles,
  append-only enforcement, hash chains.
- `docs/LIMITATIONS.md`: honest boundaries, including the audit's
  live defects (D1/D2/D4), auth gaps (D5–D8), and simulated
  dependencies.
- `docs/CHANGELOG.md` (this file).
- `docs/CONTRIBUTING.md`, `docs/SECURITY.md`,
  `docs/CODE_OF_CONDUCT.md`.
- `docs/ROADMAP.md`: 12-month fellowship research roadmap
  (aspirational vs guaranteed distinguished).
- `docs/FELLOWSHIP_BRIEF.md` and
  `docs/MOZILLA_FELLOWSHIP_TECHNICAL_BRIEF.md`: fellowship briefs
  built only from capabilities the tree actually has.

### Documentation (corrected)

- `docs/DEPLOYMENT.md`: rewritten for v22 — purged the SQLite-era
  statements (§2 187-test suite, §7 `aletheia.db` backup/restore, §9
  "adapter tooling only — the gate still runs on SQLite",
  `migrations/pg/001–004`); now documents Postgres-as-system-of-record,
  two-pass roles, `db:migrate`, the host-side key service, `pg_dump`
  backup (with the audit D2 `verify-chains` caveat), the `seed-demo`
  no-production-guard warning (D15), and the v22 host checklist.
- `docs/ARCHITECTURE.md`: v22 header note (two execution worlds;
  simulated dependencies).
- `docs/THREAT_MODEL.md`: corrected the v19 addendum's "production
  gate still runs on SQLite" sentence; added a v22 addendum recording
  the audit's T8/T2/T11/T17 weakenings (D1/D2/D5–D8).
- `docs/ASVS_MAPPING.md`: V8 key-service row corrected (cutover DONE
  via ADR 020/021, not "NOT DONE" per ADR 009); retention row corrected
  (drill PASSED run 12, not "pending"); Level 3 anchoring citation
  corrected (ADR 008 / CRYPTOGRAPHY §9, not ADR 009).
- `docs/DECISIONS.md`: v22 status note + supersession annotations on
  ADR 001, ADR 009, ADR 010. ADR text itself is history and was not
  rewritten — it is annotated, not purged.

### Authorization / crypto / persistence (Agent B)

- **D1 (revocation-list stale downgrade) FIXED in code.** v2 manifest
  now carries `revocationListHash` (SHA-256 of the canonical list JSON,
  `src/server/proofspine/export-v2.ts`); both verifiers reject a swapped
  embedded list (`revocation.binding`) and union an external list instead
  of replacing the embedded one (`core/verify-core.js`,
  `verifier/python/aletheia_verify.py`, `verifier/aletheia-verify.mjs`).
  Legacy v21 exports (unbound list) warn and the list is still applied
  after signature verification. Flipped tests in
  `tests/adversarial/crypto-adversarial-v21.test.ts` pass under bun
  (42 pass / 1 skip). **Update 2026-11-28:** the D2 CLI path HAS now
  run (CLI test ok 51, "FIXED-IN-v22, D2"; full suite green on Postgres).
- **D2 (`verify-chains` ignores attestations) FIXED in code.** New pure
  `verifyAuthenticatedChain` (`src/server/events.ts`) requires a valid
  attestation for every non-legacy event; `aletheia verify-chains`
  (`src/server/cli.ts`) uses it and anchors each matter chain's head to
  the latest signed ledger record. CLI path HAS now run (CLI test ok 51).
  Flipped D2 test passes under bun.
- **D4 (TOTP envelope not owner-bound) FIXED in code.**
  `src/server/crypto/envelope.ts` binds envelopes to the owner via AAD
  (`aletheia-secret/v1:totp:<ownerId>`); `src/server/auth/totp-store.ts`
  passes the user id; pre-v22 envelopes keep loading (legacy AAD) and
  report `ownerBound: false` until re-enrollment. Flipped tests pass.
- **D5–D8 FIXED in code.** Step-up on 9 routes (`src/server/routes.ts`);
  login revokes prior sessions (`src/server/auth/users.ts`); OIDC
  requires explicit `email_verified: true` (`src/server/auth/oidc.ts`);
  consent revoke restricted to the recording staff member
  (`src/server/domain/consents.ts`). Auth adversarial suite: 26 pass /
  3 skip (PG-guarded) under bun.
- **Authorization state machine + persistence (new).**
  `src/server/proofspine/authorization.ts` (pure, 11 states, frozen
  transition table, binding validation) and `authorization-pg.ts`
  (persists a `release_authorizations` row in the same SERIALIZABLE
  transaction as the gate evaluation; single-use enforced by
  state-guarded UPDATEs and UNIQUE `evaluation_id` / `execution_id`).
  Migrations `migrations/pg/011_v22_authorization_tenant.sql` and
  `migrations/009_v22_authorization_tenant.sql` (SQLite parity): `tenants`,
  `user_tenants`, `matters.tenant_id`, `release_authorizations` with a
  DB transition-guard trigger and RLS (Postgres, defence-in-depth).
  **Update 2026-11-28:** the PG parts HAVE now run — the full suite
  passed on Postgres (573 pass / 0 fail / 1 skipped; see
  `BUILD_VALIDATION.json`), including the PG authorization, dispatcher,
  and adversarial tests.
- **Tenant binding in the gate.** `core/gate-decision.js` + Python
  verifier check 7 now DENYs on requester/matter tenant mismatch
  (`REQUESTER_TENANT_MISMATCH`); absent tenant fields (legacy
  snapshots) skip the check so old evaluations replay exactly.
- **Production startup gate (new).** `src/server/config.ts`:
  `assertProductionSecurityConfig` fails production startup without a
  Postgres URL, with a file signing backend, with an insecure cookie
  flag, with webhook transport and no secret, with envelope encryption
  and no KEK, or with an OIDC issuer and no client secret.
- **Verifier claim reporting (new).** JS + Python verifiers return
  `verifiedClaims` / `unverifiedClaims` / `warningClaims` (additive).
- **Advisor boundary test (new).**
  `tests/adversarial/advisor-boundary-v22.test.ts` (static; passes
  under bun). The dependency-cruiser rule equivalent was requested
  but not applied (`.dependency-cruiser.cjs` outside Agent B's paths).
- **Dispatcher freshness recheck (new).**
  `src/server/proofspine/dispatcher-pg.ts`: re-checks execution /
  action / policy / revocations immediately before send; on staleness
  HALTs with `DISPATCH_AUTHORIZATION_CHANGED`. Residual TOCTOU window
  (transaction commit → transport send) narrowed, not closed.
  **Update 2026-11-28:** the dispatcher recheck HAS now run on Postgres
  (full suite green; see `BUILD_VALIDATION.json`).
- New tests: `tests/unit/authorization-v22.test.ts`,
  `tests/unit/crypto-v22.test.ts`, `tests/unit/config-v22.test.ts`,
  `tests/adversarial/release-gate-v22.test.ts` (pure part passes under
  bun, 31 pass / 5 skip across the five new files. **Update
  2026-11-28:** the PG parts HAVE now run — the full suite passed on
  Postgres (573/0/1; see `BUILD_VALIDATION.json`).
- Full bun sweep reported by Agent B: 365 pass / 141 skip / 14 fail /
  7 errors — the 14 failures are 9 distinct pre-existing/environmental
  tests (key-service needs `dist/`, 2 integration files compute the
  repo root wrong, percent-encoding 404-vs-400 under bun). No typecheck
  ran anywhere in v22 before validation.

### Frontend / vertical slice (Agent C)

- New public `#/demo` page (`web/src/pages/Demo.tsx`), ARIA tabs with
  keyboard support (`web/src/ui.tsx`), manifest preview in the Evidence
  tab (`web/src/pages/Matter.tsx`), Verify status distinctions
  (`web/src/pages/Verify.tsx`, uses new `report.trust`), keyboard-
  operable findings (`web/src/pages/Action.tsx`), skip-to-content link
  + `main` landmark (`web/src/App.tsx`, `PasswordReset.tsx`), i18n
  keys in en + es (`web/src/i18n.tsx`).
- New `examples/` — `licensing-decision` (primary: README,
  `scenario.json`, synthetic evidence, `tamper-evidence.py`) and
  `public-benefits-review` (secondary). All persons/policies/evidence
  fictional.
- New `tests/e2e/licensing-vertical-slice.e2e.mjs` (happy path, denial
  path, replay, export + in-browser verification, tampered package,
  demo page, audit coverage). **Update 2026-11-28:** licensing slice
  PASSED in the PG-mode harness (see `BUILD_VALIDATION.json`).
- Fixed `tests/e2e/v21-client-admin.e2e.mjs` (D11 root cause: TOTP
  still enabled at section-H sign-in → 401 MFA_REQUIRED; also
  `stepUp()` now takes the post-change password). **Update 2026-11-28:**
  admin e2e green in the PG-mode harness (27 steps, 0 console errors).
- Executed by Agent C: web typecheck exit 0 (bun + tsc in /tmp),
  bun bundle 1.43 MB, i18n parity 2 pass, tamper script exit codes
  verified, e2e string cross-check 54/57. No dev server / browser /
  Playwright run. `app.version` still said v20 at Agent C handoff —
  bumped to v22 by the validator (see below).
- `window.prompt()` retained for consent/approval revocation and
  action cancel (replacing it would break the workflow e2e test) —
  known a11y wart.

### Validation reconciliation (validator, 2026-11-27)

- `licensing` matter category added (`src/server/domain/matters.ts`,
  labels in `web/src/messages.ts` en/es); `seed-demo` now seeds the
  licensing matter (Alexandra Fictional); `examples/licensing-decision`
  updated to use it. Template advisor still has no licensing-specific
  text (generic draft) — open.
- D15 production guard added to `seed-demo` (`src/server/cli.ts`):
  refuses when `NODE_ENV=production` unless
  `ALETHEIA_ALLOW_DEMO_SEED=1`; documented in `.env.example`.
- `app.version` bumped v20 → v22 (`web/src/i18n.tsx`).
- Stale D2 caveat fixed in `docs/DEPLOYMENT.md`, `docs/DATA_MODEL.md`,
  `docs/THREAT_MODEL.md` (verify-chains now checks attestations);
  D1/D2/D4/D5–D8/D15 status updated in `docs/LIMITATIONS.md` and
  `docs/VERIFICATION.md` to fixed-in-v22 with residuals stated.
- `README.md` refreshed to v22 (name, version, verified numbers,
  honest limits).
- See `V21_TO_V22_ENGINEERING_AUDIT.md`, `BUILD_VALIDATION.json`,
  and `RELEASE_ACCEPTANCE_MATRIX.md` (root) for the validator's
  executed evidence, scores, and classification.

### Audit (Agent A)

- New `docs/archive/V21_BASELINE_AUDIT.md` (2026-11-27): 77-capability
  classification (35 verified / 8 implemented-but-unverified / 20
  partial / 1 simulated / 6 planned / 5 defective / 2 correctly
  absent), deficiency register D1–D30, release blockers B1–B8.
  Verdict: NO-GO carried forward. One executed check: Python verifier
  self-test, 15 tests OK (1 skipped).

### Not changed in v22 by this agent

- `src/`, `core/`, `web/`, `verifier/`, `tests/`, `migrations/`,
  `evidence/`: untouched by Agent D. (Concurrent agents are editing
  `src/` and `web/`; see the scope note above.)
- `README.md`: still the v21 README (status header, 536-test numbers,
  "Docker image built" claim). It needs a v22 refresh by the docs
  owner; it was not in this agent's owned paths and was left untouched
  rather than half-updated.
- `LICENSE`: verified MPL-2.0, consistent with `package.json`.
  Unchanged.
- No file was published, pushed, or submitted. No secret or private
  key was added.

## v21.0.0 — 2026-11-24

See `docs/V21_FINAL_REPORT.md` (536 tests pass / 0 fail / 0 skipped on
Postgres; mutation 55/55; server coverage 95.32%/85.45%; client
73.0%/65.8%; Postgres cutover complete; Docker image 38e24bc61497;
deployment test 55/55 via containerd). Verdict: NOT production-ready,
NO-GO. The v21 evidence-matrix headline ("16 DONE /
10 PARTIAL / 41 NOT RUN") is slice-scoped and its full-suite
section cites the 325-test baseline, not the final 536-test run
(audit D12).
