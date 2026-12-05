# API — Aletheia ProofOS Commons v22

**Source of truth:** `src/server/routes.ts` (128 routes, extracted
2026-12-04 by parsing the route table — method, path, and the
`access` permission shown; the four Matter Risk Mode routes were
added 2026-12-02, and the reviewer-grant, action-proposal and
legal-analysis routes with RFC-076, RFC-077 and RFC-075).
If this file and `routes.ts` disagree,
`routes.ts` wins; report the drift.

**Conventions (verified in code, `src/server/http/server.ts` +
`routes.ts` + `src/server/http/validate.ts`):**
- Auth is an HttpOnly `SameSite=Strict` session cookie + a per-session
  CSRF token, enforced on every mutating call. Bodies are JSON only,
  size-limited, strictly schema-validated: unknown fields are refused,
  and client-asserted authorization fields (`humanApprovalValid`,
  `approved`, `roles`, `decision`, …) get their own error code.
- Errors use stable codes; unexpected errors return a generic 500 with
  a request ID, never a stack trace.
- The gate preview (`GET /api/actions/:actionId/gate-preview`) records
  nothing and authorizes nothing.
- A release preflight (RFC-079) is the preview made durable: the same
  snapshot and decision, recorded under the distinct type
  `release_preflight` with the hash of the snapshot it evaluated. It
  writes no gate evaluation, satisfies no approval, and is refused by
  the evidence-package builder if ever offered as gate evidence. A
  preflight whose snapshot no longer matches the action's state reads
  back as expired, never as passing.
- Roles: `admin`, `caseworker`, `reviewer`, `auditor`. The `admin` role
  cannot be combined with any other role and can never approve or
  review. Permissions are checked server-side on every route; the web
  client makes no authorization decisions.
- `access: public` below means no session is required; `session` means
  any authenticated session.

## Health, meta, metrics

| Method | Path | Access |
|---|---|---|
| GET | `/api/health` | public — 200 `{status: "ok", version, database, signing, policy}` or 503 `degraded` if any of database / signing / policy is unavailable |
| GET | `/api/meta` | session |
| GET | `/api/rfcs` | session — the RFC specification registry generated from `docs/rfcs/` (`{registry}`: 31 RFCs, all at maturity M1 — Specified, not implemented, per RFC-031 — plus the M0 concept records) |
| GET | `/api/metrics` | `audit.read` — Prometheus text; 503 `METRICS_DISABLED` when disabled |

## Learning signals (RFC-046)

Aggregate patterns over matters and processes, under a minimum-cohort rule (series minimum 5 matters / 3 contributors). Reports name no person and no matter; a group below the floor is reported as suppressed by type, with no partial counts. Tenant scope resolves from the caller's tenant memberships.

| Method | Path | Access |
|---|---|---|
| GET | `/api/learning/report` | `learning.read` — compute the live report (`{report}`; `tenantId`, `periodStart`, `periodEnd` query parameters) |
| GET | `/api/learning/reports` | `learning.read` — list retained report snapshots (`{reports}` summaries) |
| POST | `/api/learning/reports` | `learning.manage` — generate and retain a snapshot (`{report, created}`; identical records produce the identical report, stored once) |
| GET | `/api/learning/reports/:reportId` | `learning.read` — one retained snapshot, content hash re-verified on read |

## Reviewer access grants (RFC-076)

| Method | Path | Access |
|---|---|---|
| POST | `/api/reviewer-grants` | `grants.manage` — issue a time-boxed grant to a named reviewer (`{grant}`; issuance fails closed: explicit non-empty matter scope, future expiry, reviewer and matters must exist in the tenant) |
| GET | `/api/reviewer-grants` | `grants.read` — list grants for the caller's tenant (`{grants}`) |
| GET | `/api/reviewer-grants/:grantId` | `grants.read` — one grant with its access receipts and refusal records (`{grant, receipts, refusals}`) |
| POST | `/api/reviewer-grants/:grantId/revoke` | `grants.manage` — revoke a grant (immediate; idempotent) |
| POST | `/api/reviewer-grants/:grantId/access` | signed-in — exercise a grant; only the named reviewer may, allowed exercises return `201 {receipt}`, refused exercises return `403 GRANT_ACCESS_REFUSED` and are recorded |

## Auth

| Method | Path | Access |
|---|---|---|
| POST | `/api/auth/login` | public |
| POST | `/api/auth/logout` | session |
| GET | `/api/auth/session` | public (returns the current session, if any) |
| POST | `/api/auth/password` | session — change own password |
| POST | `/api/auth/password-reset/request` | public — generic response; 503 `MAIL_NOT_CONFIGURED` without SMTP |
| POST | `/api/auth/password-reset/reset` | public — token hashed (SHA-256), 60-minute expiry, single-use |
| POST | `/api/auth/step-up` | session — step-up confirmation (< 5 min, server-enforced) |
| POST | `/api/auth/totp/setup` | session |
| POST | `/api/auth/totp/verify` | session |
| GET | `/api/auth/totp/status` | session |
| POST | `/api/auth/totp/disable` | session |
| GET | `/api/auth/oidc/start` | public |
| GET | `/api/auth/oidc/callback` | public |
| POST | `/api/auth/webauthn/register/begin` | session |
| POST | `/api/auth/webauthn/register/finish` | session |
| GET | `/api/auth/webauthn/credentials` | session |
| POST | `/api/auth/webauthn/auth/begin` | public |
| POST | `/api/auth/webauthn/auth/finish` | public |

**Fixed in v22 (audit D5–D7 — were open gaps in v21, now closed in code
and executed):** step-up (< 5 min, server-enforced) is now required on
finalize, ACL grant, retention/legal-hold changes, and TOTP
verify/disable; login revokes prior sessions in the same transaction as
the new session insert; an OIDC token that omits `email_verified`
entirely is now rejected (`OIDC_EMAIL_UNVERIFIED`) — only an explicit
`true` verifies the email. Evidence: `docs/LIMITATIONS.md` §3,
`docs/V21_TO_V22_ENGINEERING_AUDIT.md` §4, and the full node suite on
Postgres (574 tests, 573 pass / 0 fail / 1 skipped, plus the skipped
roles test 3/3 — `BUILD_VALIDATION.json`), which includes the D5
finalize step-up test (`tests/adversarial/auth-adversarial-v21.test.ts`,
"FIXED-IN-v22 (D5)"). WebAuthn is software P-256 only, attestation
`none` / `packed`-self only, and the origin check is skipped when
`ALETHEIA_WEBAUTHN_ORIGIN` is unset.

## Matters

| Method | Path | Access |
|---|---|---|
| GET | `/api/matters` | `matters.read` |
| GET | `/api/portfolio` | `matters.read` |
| GET | `/api/matters/:matterId/readiness` | `matters.read` |
| POST | `/api/matters` | `matters.create` |
| GET | `/api/matters/:matterId` | `matters.read` |
| PATCH | `/api/matters/:matterId` | `matters.update` |
| POST | `/api/matters/:matterId/finalize` | `matters.finalize` |
| GET | `/api/matters/:matterId/acl` | `matters.read` |
| POST | `/api/matters/:matterId/acl` | `users.manage` |
| POST | `/api/matters/:matterId/acl/grant` | `users.manage` |
| POST | `/api/matters/:matterId/acl/revoke` | `users.manage` |
| GET | `/api/matters/:matterId/consents` | `matters.read` |
| POST | `/api/matters/:matterId/consents` | `consents.record` |
| GET | `/api/matters/:matterId/recommendations` | `matters.read` |
| POST | `/api/matters/:matterId/recommendations` | `recommendations.create` |
| POST | `/api/matters/:matterId/recommendations/generate` | `recommendations.create` |
| POST | `/api/matters/:matterId/contradictions` | `contradictions.raise` |
| POST | `/api/contradictions/:contradictionId/dispose` | `contradictions.dispose` |
| POST | `/api/matters/:matterId/manual-path` | `matters.update` |
| POST | `/api/matters/:matterId/dissent-overrides` | `actions.approve` |
| GET | `/api/matters/:matterId/retention` | `evidence.read` |
| GET | `/api/matters/:matterId/analysis` | `matters.read` |
| PUT | `/api/matters/:matterId/analysis` | `matters.update` |
| GET | `/api/matters/:matterId/analysis/check` | `matters.read` |
| POST | `/api/matters/:matterId/analysis/elements/:elementId/adopt` | `actions.approve` |
| POST | `/api/matters/:matterId/proposals` | `proposals.create` |
| GET | `/api/matters/:matterId/proposals` | `proposals.read` |
| GET | `/api/proposals/:proposalId` | `proposals.read` |
| POST | `/api/proposals/:proposalId/decide` | `proposals.decide` |

Note: `POST /api/matters/:matterId/recommendations/generate` is rate-limited per signed-in user and per client IP address, because advisor generation calls an AI model and costs money per call. Defaults are 10 generations per user and 30 per IP address per hour (environment variables `ALETHEIA_ADVISOR_RATE_LIMIT_PER_USER`, `ALETHEIA_ADVISOR_RATE_LIMIT_PER_IP`, `ALETHEIA_ADVISOR_RATE_LIMIT_WINDOW_MINUTES`). Over the limit, the endpoint returns `429` with error code `ADVISOR_RATE_LIMITED` and a `Retry-After` header. If the limit counters cannot be checked, it returns `429` with error code `ADVISOR_RATE_LIMIT_UNAVAILABLE` and generates nothing — generation is never allowed on an unverifiable budget. No other endpoint is rate-limited by this mechanism.
| GET | `/api/matters/:matterId/risk-mode` | `matters.read` — current Matter Risk Mode record, effects, gate condition, and full mode history (RFC-056) |
| POST | `/api/matters/:matterId/risk-mode/proposals` | `matters.read` — record a mode proposal citing measured signals; a proposal never changes the mode |
| POST | `/api/matters/:matterId/risk-mode/enter` | `matters.read` — enter heightened-scrutiny mode; the supervisor role (reviewer or admin) is enforced in the domain, and an adviser can never enter the mode |
| POST | `/api/matters/:matterId/risk-mode/stabilisation-reviews` | `matters.read` — record a stabilisation review (supervisor role enforced in the domain); the matter exits heightened mode only when the review judges it stable |

Minimum Sufficient Action Proposals (RFC-077) are advisory records: a
proposal names the smallest next action within authority, evidence, and
consent, and a human's decision on it is an append-only record with a
reason. Creation refuses any proposal that names a gate-governed send
as its action (`PROPOSAL_NAMES_GOVERNED_ACTION`) or an unknown action
type (`PROPOSAL_ACTION_TYPE_INVALID`). A proposal with an empty evidence
basis carries the derived label `unsupported`; accepting it requires a
recorded override (`PROPOSAL_UNSUPPORTED_OVERRIDE_REQUIRED` otherwise).
A decided proposal refuses every further decision
(`PROPOSAL_ALREADY_DECIDED`). Proposals are also returned inside
`GET /api/matters/:matterId` (`proposals`). Nothing in the proposal
record authorizes anything, and the release gate never reads it.

The four proof-object routes (contradictions, dispositions, manual-path
selections, dissent overrides) write sealed, hash-chained records; the
records themselves are returned inside `GET /api/matters/:matterId`
(`contradictions`, `manualPathSelections`, `dissentOverrides`). A material
contradiction blocks the release gate until a disposition is recorded; a
manual-path selection without source references is refused at write time
and fails the gate if one is ever found in the store.
Two of these are read models, not record stores. `GET /api/portfolio` is the
cross-matter operations board: for every matter the caller may see it returns
totals (open/closed matters, actions by status), work queues (awaiting
submission, approval, redaction review or consent; blocked by never-releasable
content; records complete) and a per-matter row of counts and ages. It
computes no composite score. `GET /api/matters/:matterId/readiness` is the
per-matter proof-readiness checklist: the release gate's record prerequisites
per action — satisfied or blocking, with who must act — derived from the
recorded state. Neither endpoint authorizes anything; the release gate
re-verifies everything at execution.
Note: `POST /api/matters/:matterId/recommendations/generate` is rate-limited per signed-in user and per client IP address, because advisor generation calls an AI model and costs money per call. Defaults are 10 generations per user and 30 per IP address per hour (environment variables `ALETHEIA_ADVISOR_RATE_LIMIT_PER_USER`, `ALETHEIA_ADVISOR_RATE_LIMIT_PER_IP`, `ALETHEIA_ADVISOR_RATE_LIMIT_WINDOW_MINUTES`). Over the limit, the endpoint returns `429` with error code `ADVISOR_RATE_LIMITED` and a `Retry-After` header. If the limit counters cannot be checked, it returns `429` with error code `ADVISOR_RATE_LIMIT_UNAVAILABLE` and generates nothing — generation is never allowed on an unverifiable budget. No other endpoint is rate-limited by this mechanism.

## Actions (the release workflow)

| Method | Path | Access |
|---|---|---|
| POST | `/api/matters/:matterId/actions` | `actions.create` |
| GET | `/api/actions/:actionId` | `matters.read` |
| PATCH | `/api/actions/:actionId` | `actions.update` |
| POST | `/api/actions/:actionId/submit` | `actions.update` |
| POST | `/api/actions/:actionId/withdraw` | `actions.update` |
| POST | `/api/actions/:actionId/cancel` | `matters.read` |
| POST | `/api/actions/:actionId/apply-redactions` | `actions.update` |
| POST | `/api/actions/:actionId/redaction-reviews` | `redaction.review` |
| POST | `/api/actions/:actionId/approvals` | `actions.approve` |
| POST | `/api/actions/:actionId/gate-preview` | `matters.read` — records nothing, authorizes nothing |
| POST | `/api/actions/:actionId/preflights` | `matters.read` — records a release preflight (RFC-079): a rehearsal, never an authorization |
| GET | `/api/actions/:actionId/preflights` | `matters.read` — the action's preflight records, each with its computed current/expired state |
| POST | `/api/actions/:actionId/execute` | `actions.execute` — the protected execution route; requires a PERMIT gate evaluation or it does not run |
| POST | `/api/actions/:actionId/schedule` | `jobs.schedule` |
| POST | `/api/admin/actions/:actionId/execute` | `admin.execute` — administrative execution route; still requires the gate |

Self-approval is refused server-side; approvals are bound to the
action revision, payload hash, policy version, and expiry. With no
gate attached, protected actions return 503
`POSTGRES_GATE_UNAVAILABLE`.

## Approvals, consents, evaluations, receipts

| Method | Path | Access |
|---|---|---|
| POST | `/api/approvals/:approvalId/revoke` | `actions.approve` (restricted to the deciding reviewer) |
| POST | `/api/consents/:consentId/revoke` | `consents.revoke` — **fixed in v22 (audit D8):** authorship check enforced; only the staff member who recorded the consent may revoke it (see `docs/LIMITATIONS.md` §3) |
| GET | `/api/matters/:matterId/evaluations` | `evidence.read` |
| GET | `/api/evaluations/:evaluationId` | `evidence.read` |
| POST | `/api/evaluations/:evaluationId/replay` | `replay.run` |
| GET | `/api/matters/:matterId/receipts` | `evidence.read` |
| GET | `/api/matters/:matterId/events` | `evidence.read` |
| GET | `/api/matters/:matterId/evidence-package` | `evidence.export` |
| GET | `/api/audit/chains` | `audit.read` |
| GET | `/api/audit/events` | `audit.read` |
| GET | `/api/source-manifest` | session |
| GET | `/api/source-manifest/:hash` | session |
| POST | `/api/source-manifest/verify` | session |
| GET | `/api/audit/security-log` | `audit.read` |

## Policies, jobs, keys

| Method | Path | Access |
|---|---|---|
| GET | `/api/policies` | session |
| GET | `/api/policies/:policyId/versions/:version` | session |
| POST | `/api/admin/policies/:policyId/versions` | `policies.manage` |
| POST | `/api/admin/policies/:policyId/versions/:version/activate` | `policies.manage` |
| GET | `/api/jobs` | `jobs.read` |
| POST | `/api/jobs/:jobId/cancel` | session |
| GET | `/api/keys/trusted` | session — a convenience, NOT a trust anchor; verifiers must use out-of-band trusted keys |
| GET | `/api/admin/keys` | `keys.read` |
| POST | `/api/admin/keys/rotate` | `keys.manage` |
| POST | `/api/admin/keys/:keyId/revoke` | `keys.manage` |

## Rule templates (RFC-062)

The Rule Template Registry: one register for every reusable rule template version, with the change lifecycle derived from each template's declared class, uniform template citations, and a per-matter citation set. The registry authorises nothing; the release gate decides and does not read it.

| Method | Path | Access |
|---|---|---|
| POST | `/api/v1/rule-templates` | `policies.manage` — register a new template version (enters as a draft) |
| GET | `/api/v1/rule-templates?kind=…&status=…` | `matters.read` |
| POST | `/api/v1/rule-templates/resolve` | `matters.read` — resolution report for a set of template citations |
| GET | `/api/v1/rule-templates/:templateId` | `matters.read` — all versions plus lifecycle and class history |
| POST | `/api/v1/rule-templates/:templateId/activate` | `policies.manage` — requires the adoption reference of the class's lifecycle |
| POST | `/api/v1/rule-templates/:templateId/retire` | `policies.manage` |
| POST | `/api/v1/rule-templates/:templateId/reclassify` | `policies.manage` — a class change requires an RFC-028 adoption reference |
| GET | `/api/v1/matters/:matterId/rule-citations` | `matters.read` — the matter's citation set, resolved |
| POST | `/api/v1/matters/:matterId/rule-citations` | `matters.update` — record citations; only citations to active registered versions are accepted |

## Admin

| Method | Path | Access |
|---|---|---|
| GET | `/api/admin/users` | `users.manage` |
| POST | `/api/admin/users` | `users.manage` |
| PATCH | `/api/admin/users/:userId` | `users.manage` |
| POST | `/api/admin/users/:userId/password` | `users.manage` — two-person pending change; a second administrator must approve it |
| POST | `/api/admin/oidc-links` | `users.manage` |
| GET | `/api/admin/pending-changes` | `users.manage` |
| GET | `/api/admin/pending-changes/:pendingChangeId` | `users.manage` |
| POST | `/api/admin/pending-changes/:pendingChangeId/approve` | `users.manage` |
| POST | `/api/admin/pending-changes/:pendingChangeId/reject` | `users.manage` |
| GET | `/api/admin/retention` | `audit.read` |
| POST | `/api/admin/retention/policy` | `users.manage` |
| POST | `/api/admin/matters/:matterId/legal-hold` | `users.manage` |
| POST | `/api/admin/matters/:matterId/legal-hold/release` | `users.manage` |

## What is NOT an API

There is no public API for third parties to authorize releases, and no
endpoint accepts a client-asserted approval, consent, or gate decision.
The web client (`web/src/api.ts`) calls the real server for every
operation. Evidence packages are verified offline with
`verifier/aletheia-verify.mjs` (Node) or `verifier/python/` (Python) —
verification needs no server and no trust in the server.
