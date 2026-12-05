// Every HTTP endpoint, in one table. tests/integration/acceptance-attacks.test.ts (group 10) calls every
// entry as every role with an assertion-laden body and checks that none produces a protected effect;
// security.test.ts checks authentication and role boundaries. `aletheia routes` prints the table.

import { ACTION_TYPES, RECIPIENT_KINDS } from "../../core/policy.js";
import type { AppContext } from "./context.js";
import { nowIso } from "./context.js";
import { Router, type RequestContext } from "./http/router.js";
import { emptyBody, parse, v } from "./http/validate.js";
import { clearSessionCookie, sessionCookie } from "./http/server.js";
import { permissionsFor, ROLE_LIST, type Role } from "./auth/permissions.js";
import { changeOwnPasswordAsync, checkRoleCombination, createSessionAsync, listUsersAsync, loadUserAsync, loadUserByEmailAsync, loginAsync, logoutAsync, type SessionUser } from "./auth/users.js";
import { consumePasswordResetAsync, requestPasswordResetAsync } from "./auth/password-reset.js";
import { consumeEnrolmentAsync } from "./auth/enrolment.js";
import { adoptLegalAnalysisElementAsync, getLegalAnalysisAsync, legalAnalysisCheckAsync, listLegalAnalysisVersionsAsync, putLegalAnalysisAsync } from "./domain/legal-analysis.js";
import { getRetentionPolicyAsync, listLegalHoldsAsync, placeLegalHoldAsync, releaseLegalHoldAsync, retentionStatusAsync, setRetentionPolicyAsync } from "./domain/retention.js";
import { hashPassword } from "./crypto/passwords.js";
import { buildAuthorizationUrl, consumeOidcStateAsync, createOidcStateAsync, exchangeCode, fetchDiscovery, findOrCreateOidcUserAsync, oidcConfig, verifyIdToken } from "./auth/oidc.js";
import { generateTotpSecret, otpauthUrl, verifyTotp } from "./auth/totp.js";
import { loadTotpSecretAsync, storeTotpSecretAsync, consumeTotpStepAsync, enableTotpAsync, deleteTotpAsync, totpStatusAsync } from "./auth/totp-store.js";
import { createChallengeAsync, finishAuthenticationAsync, finishRegistrationAsync, listCredentialsAsync } from "./auth/webauthn.js";
import { performStepUpAsync, requireStepUpAsync } from "./auth/stepup.js";
import { decidePendingChangeAsync, getPendingChangeAsync, listPendingChangesAsync, requestPendingChangeAsync } from "./domain/pending-changes.js";
import { validatePolicyDefinition } from "../../core/policy.js";
import { securityLogAsync } from "./auth/security-log.js";
import { AppError, badRequest, forbidden, notFound } from "./util.js";
import { createMatterAsync, getMatterRowAsync, listMattersForAsync, listMatterAclAsync, grantMatterAccessAsync, revokeMatterAccessAsync, setMatterWallAsync, assertMatterAccessAsync, canAccessMatterAsync, matterView, MATTER_CATEGORIES, updateMatterAsync } from "./domain/matters.js";
import { getMatterReadinessAsync } from "./domain/readiness.js";
import { getPortfolioBoardAsync } from "./domain/portfolio.js";
import { generateRecommendationAsync, listRecommendationsAsync, recordHumanRecommendationAsync } from "./domain/recommendations.js";
import {
  ActionProposalError,
  createActionProposal,
  decideActionProposal,
  getActionProposal,
  listActionProposals,
  listProposalDecisions,
  PROPOSAL_DECISIONS,
  type ProposalDecisionKind,
} from "./domain/action-proposals.js";
import type { ActionType } from "./advisor/types.js";
import { CONTRADICTION_KINDS, disposeContradictionAsync, listContradictionsAsync, raiseContradictionAsync } from "./domain/contradictions.js";
import { MANUAL_PATH_ADVISOR_STATES, listManualPathSelectionsAsync, recordManualPathSelectionAsync } from "./domain/manual-path.js";
import { getSnapshotByIdAsync, getSnapshotForRecommendationAsync } from "./domain/retrieval-snapshots.js";
import { listDissentOverridesAsync, recordDissentOverrideAsync } from "./domain/dissent-overrides.js";
import { MatterRiskModeController, RISK_SIGNAL_TYPES } from "./domain/matter-risk-mode.js";
import { checkAdvisorGenerationLimitAsync } from "./http/advisor-rate-limit.js";
import {
  actionView,
  applyRedactionsToActionAsync,
  cancelActionAsync,
  createActionAsync,
  getActionRowAsync,
  listActionsAsync,
  listRevisionsAsync,
  reviseActionAsync,
  submitActionAsync,
  withdrawActionAsync,
} from "./domain/actions.js";
import { listApprovalsAsync, recordApprovalAsync, revokeApprovalAsync } from "./domain/approvals.js";
import { CONSENT_METHODS, listConsentsAsync, recordConsentAsync, revokeConsentAsync } from "./domain/consents.js";
import { findingsForActionAsync, listRedactionReviewsAsync, recordRedactionReviewAsync } from "./domain/redaction-reviews.js";
import { getContentAsync } from "./domain/contents.js";
import { getActivePolicyAsync, getPolicyVersionAsync, listPolicyVersionsAsync } from "./domain/policies.js";
import { activateRuleTemplateAsync, getRuleTemplateAsync, listMatterRuleCitationsAsync, listRuleTemplatesAsync, recordMatterRuleCitationsAsync, registerRuleTemplateAsync, reclassifyRuleTemplateAsync, resolveRuleTemplateCitationsAsync, retireRuleTemplateAsync } from "./domain/rule-templates.js";
import { executeProtectedActionAsync, previewGateAsync } from "./proofspine/execution.js";
import { listPreflightsAsync, runPreflightAsync } from "./proofspine/preflight.js";
import { cancelJobAsync, listJobsAsync, listOutboxAsync, scheduleExecutionAsync } from "./proofspine/jobs.js";
import { replayEvaluationAsync } from "./proofspine/replay.js";
import { decisionLatencyHours, finalizeMatterAsync } from "./proofspine/ledger.js";
import { buildEvidencePackageV2 } from "./proofspine/export-v2.js";
import { resolveRevocationList } from "./crypto/revocation.js";
import { publishedTrustedKeys } from "./crypto/keystore.js";
import { listEventsAsync, listScopesAsync, matterScope, SYSTEM_SCOPE, verifyChain } from "./events.js";
import { signPayloadForPurposeAsync, verifyEnvelope, type Envelope } from "./crypto/signing.js";
import { currentSourceManifest, verifySourceManifestDoc } from "./source-manifest.js";
import { canonicalize } from "../../core/canonical.js";
import { ACTION_TYPE_VALUES, RECIPIENT_KIND_VALUES } from "./advisor/types.js";
import { RFC_REGISTRY } from "./rfc-registry.js";
import { DESIGN_LINEAGE } from "./design-lineage.js";
import { computeLearningReport, assertCohortFloor, LearningSignalsError, SERIES_MINIMUM_COHORT, type CohortFloor } from "./learning/learning-signals.js";
import { generateLearningReportSnapshot, getLearningReportSnapshot, listLearningReportSnapshots } from "./learning/learning-reports.js";
import {
  ARTIFACT_SCOPES,
  ReviewerGrantError,
  exerciseReviewerAccess,
  getReviewerGrant,
  issueReviewerGrant,
  listAccessReceipts,
  listAccessRefusals,
  listReviewerGrants,
  revokeReviewerGrant,
  type ArtifactScope,
} from "./pilot/reviewer-grants.js";

import { PRODUCT_VERSION } from "./product-version.js";

/** Product version (package.json, single-sourced via src/server/product-version.ts).
 *  NOTE: this is the PRODUCT version served by /api/health and /api/meta. It is NOT the
 *  release-gate ENGINE version (core/gate-decision.js ENGINE, "17.0.0"), which is a
 *  decision-engine spec version embedded in signed gate-evaluation payloads. */
export const VERSION = PRODUCT_VERSION;

/** The demo account the public demo seeds and the login page may name in
 *  its demo hint (see GET /api/auth/demo-hint and cli.ts seed-demo). The
 *  address is public by design; the password is never named here — it is
 *  read from the deployment's environment at runtime. */
const DEMO_HINT_EMAIL = "caseworker@demo.invalid";

type Ctx = RequestContext & { user: SessionUser };
const actor = (user: SessionUser) => ({ kind: "user" as const, userId: user.id });

/** Session fields that are server-side auth state, not part of the public user. */
const stripSession = (user: SessionUser) => {
  const { csrfToken, sessionId: _s, lastAuthAt: _a, authMethods: _m, ...publicUser } = user;
  return { publicUser, csrfToken };
};

/** Enforce a matter's ethical wall on the store (404 when the caller may not see the matter). */
async function requireMatter(ctx: Ctx, matterId: string): Promise<void> {
  await assertMatterAccessAsync(ctx.app.store, ctx.user, matterId);
}

/** Resolve an action to its matter, then enforce that matter's ethical wall. */
async function requireActionMatter(ctx: Ctx, actionId: string): Promise<string> {
  const row = await getActionRowAsync(ctx.app.store, actionId);
  await requireMatter(ctx, row.matter_id);
  return row.matter_id;
}

const riskSignalSchema = v.object({
  signalType: v.oneOf(RISK_SIGNAL_TYPES),
  observedValue: v.int({ min: 0, max: 1_000_000 }),
  threshold: v.int({ min: 1, max: 1_000_000 }),
  windowStart: v.isoDate(),
  windowEnd: v.isoDate(),
});
const recipientSchema = v.object({
  kind: v.oneOf(RECIPIENT_KINDS),
  name: v.string({ min: 1, max: 200 }),
  address: v.string({ min: 1, max: 500 }),
});
const revisionField = v.int({ min: 1, max: 1_000_000 });
const idemKey = (ctx: RequestContext): string => {
  const raw = ctx.req.headers["idempotency-key"];
  if (typeof raw !== "string") throw new AppError(400, "IDEMPOTENCY_KEY_REQUIRED", "Send an Idempotency-Key header with every execution request.");
  return raw;
};

/**
 * Evaluation order: evaluated_at, then the gate lifecycle (an execute-phase
 * evaluation is always recorded before its dispatch-phase recheck), then id
 * as a final stable tiebreak. The tiebreak must not depend on the random
 * evaluation ids: under a frozen test clock evaluated_at ties, and id order
 * is arbitrary — the workflow test expects [execute, dispatch]. `rowid`
 * would give insertion order on SQLite, but Postgres has no rowid (the
 * store translates it to id), so the phase order carries it on both stores.
 */
const EVALUATION_ORDER = "evaluated_at, CASE phase WHEN 'execute' THEN 0 WHEN 'dispatch' THEN 1 ELSE 2 END, id";

async function matterDetail(app: AppContext, matterId: string) {
  const matterRow = await getMatterRowAsync(app.store, matterId);
  const matter = matterView(matterRow);
  // Decision latency (raw hours, intake → finalized draft) once the matter
  // is finalized; the finalized endpoint is the signed ledger record's own
  // creation time. Null while the matter is open — the measure is recorded,
  // never estimated.
  const ledgerRow = await app.store.get<{ created_at: string }>("SELECT created_at FROM ledger_records WHERE matter_id = ? ORDER BY created_at, rowid LIMIT 1", matterId);
  return {
    matter,
    decisionLatencyHours: ledgerRow ? decisionLatencyHours(matter.createdAt, ledgerRow.created_at) : null,
    actions: await listActionsAsync(app.store, matterId),
    recommendations: await listRecommendationsAsync(app, matterId),
    proposals: await listActionProposals(app.store, matterRow.tenant_id ?? "default", matterId),
    consents: await listConsentsAsync(app, matterId),
    contradictions: await listContradictionsAsync(app.store, matterId),
    manualPathSelections: await listManualPathSelectionsAsync(app.store, matterId),
    dissentOverrides: await listDissentOverridesAsync(app.store, matterId),
  };
}

async function actionDetail(app: AppContext, actionId: string) {
  const row = await getActionRowAsync(app.store, actionId);
  const content = await getContentAsync(app.store, row.payload_hash);
  const evaluations = (await app.store
    .all<{ envelope_json: string; envelope_hash: string }>(`SELECT envelope_json, envelope_hash FROM gate_evaluations WHERE action_id = ? ORDER BY ${EVALUATION_ORDER}`, actionId))
    .map((r) => {
      const env = JSON.parse(r.envelope_json) as { payload: Record<string, unknown>; signature: { keyId: string } };
      const p = env.payload;
      return {
        evaluationId: p["evaluationId"],
        phase: p["phase"],
        origin: p["origin"],
        decision: p["decision"],
        reasons: p["reasons"],
        checks: p["checks"],
        evaluatedAt: p["evaluatedAt"],
        requestIdentity: p["requestIdentity"],
        policyRef: p["policyRef"],
        keyId: env.signature.keyId,
        envelopeHash: r.envelope_hash,
      };
    });
  const execution = await app.store.get<Record<string, unknown>>("SELECT id, status, origin, requested_by, created_at, updated_at, evaluation_id FROM executions WHERE action_id = ?", actionId) ?? null;
  const receiptRow = await app.store.get<{ envelope_json: string; envelope_hash: string }>("SELECT envelope_json, envelope_hash FROM export_receipts WHERE action_id = ?", actionId);
  const outbox = execution ? (await app.store.get<Record<string, unknown>>("SELECT status, attempts, next_attempt_at, last_error FROM outbox WHERE execution_id = ?", String(execution["id"])) ?? null) : null;
  return {
    action: actionView(row),
    content: content?.body ?? null,
    contentIntact: content?.intact ?? false,
    findings: content ? await findingsForActionAsync(app, actionId) : [],
    revisions: await listRevisionsAsync(app.store, actionId),
    approvals: await listApprovalsAsync(app.store, actionId),
    redactionReviews: await listRedactionReviewsAsync(app.store, actionId),
    evaluations,
    execution,
    outbox,
    receipt: receiptRow ? { ...(JSON.parse(receiptRow.envelope_json) as Record<string, unknown>), envelopeHash: receiptRow.envelope_hash } : null,
    // Scheduled jobs are read from the store (Postgres when configured):
    // scheduleExecutionAsync writes them there.
    jobs: await app.store.all("SELECT id, run_at, status, result_json, requested_by FROM scheduled_jobs WHERE action_id = ? ORDER BY created_at DESC, rowid DESC", actionId),
  };
}

export function buildRouter(): Router {
  const r = new Router();

  // ---------------------------------------------------------------- auth & meta
  r.add({
    method: "POST",
    path: "/api/auth/login",
    access: "public",
    handler: () => ({}),
    publicHandler: async (ctx) => {
      // Local email/password sign-in (labelled "local" in /api/meta). Accounts
      // enrolled in TOTP must also send their current authenticator code; OIDC
      // accounts cannot sign in this way at all.
      const body = parse(
        v.object(
          { email: v.string({ min: 3, max: 320 }), password: v.string({ min: 1, max: 1000, trim: false }), totpCode: v.string({ min: 6, max: 6, trim: false }) },
          ["totpCode"],
        ),
        ctx.body,
      );
      const { user, token, expiresAt } = await loginAsync(ctx.app, body.email, body.password, { ip: ctx.ip, totpCode: body.totpCode });
      const maxAge = Math.max(1, Math.floor((new Date(expiresAt).getTime() - ctx.app.clock.now().getTime()) / 1000));
      const { publicUser, csrfToken } = stripSession(user);
      return {
        headers: { "Set-Cookie": sessionCookie(token, maxAge, ctx.app.config.cookieSecure) },
        body: { user: { ...publicUser, permissions: [...permissionsFor(user.roles)].sort() }, csrfToken, expiresAt },
      };
    },
  });
  r.add({
    method: "POST",
    path: "/api/auth/logout",
    access: "session",
    allowedBeforePasswordChange: true,
    handler: async (ctx: Ctx) => {
      parse(emptyBody, ctx.body);
      await logoutAsync(ctx.app, ctx.user.sessionId);
      return { headers: { "Set-Cookie": clearSessionCookie(ctx.app.config.cookieSecure) }, body: { ok: true } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/auth/session",
    access: "public",
    handler: () => ({}),
    publicHandler: (ctx) => {
      if (!ctx.user) return { body: { user: null } };
      const { publicUser, csrfToken } = stripSession(ctx.user);
      return { body: { user: { ...publicUser, permissions: [...permissionsFor(ctx.user.roles)].sort() }, csrfToken } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/auth/demo-hint",
    access: "public",
    handler: () => ({}),
    publicHandler: (ctx) => {
      // Public-demo sign-in hint for the login page. The shared demo
      // password is disclosed ONLY on a deployment that opted into demo
      // seeding (ALETHEIA_ALLOW_DEMO_SEED=1) AND has the password in its
      // environment (ALETHEIA_DEMO_PASSWORD): on the public demo both are
      // public by design (synthetic data only, printed on the landing
      // site). Every other deployment gets { demo: false } with no
      // credential fields at all — the password is never hard-coded.
      const { allowDemoSeed, demoPassword } = ctx.app.config;
      if (!allowDemoSeed || !demoPassword) return { body: { demo: false } };
      return { body: { demo: true, email: DEMO_HINT_EMAIL, password: demoPassword } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/auth/password",
    access: "session",
    allowedBeforePasswordChange: true,
    handler: async (ctx: Ctx) => {
      const body = parse(v.object({ currentPassword: v.string({ min: 1, max: 1000, trim: false }), newPassword: v.string({ min: 12, max: 1000, trim: false }) }), ctx.body);
      await changeOwnPasswordAsync(ctx.app, ctx.user, body.currentPassword, body.newPassword);
      return { headers: { "Set-Cookie": clearSessionCookie(ctx.app.config.cookieSecure) }, body: { ok: true, signedOut: true } };
    },
  });
  // ---------------------------------------------------------------- password reset, self-service (v19 WS5, V18-UI-003)
  // Public, generic responses: the caller cannot tell whether the email exists.
  // The token is emailed once (SMTP/Mailpit) and only its hash is stored.
  r.add({
    method: "POST",
    path: "/api/auth/password-reset/request",
    access: "public",
    handler: () => ({}),
    publicHandler: async (ctx) => {
      const body = parse(v.object({ email: v.string({ min: 3, max: 320 }), lang: v.oneOf(["en", "es"] as const) }, ["lang"]), ctx.body);
      const mailer = ctx.app.mailer;
      // No SMTP configured means no reset link can be delivered. Fail loudly
      // instead of pretending an email was sent; this reveals deployment
      // configuration, never whether the email belongs to an account.
      if (!mailer || mailer.kind === "log-only") throw new AppError(503, "MAIL_NOT_CONFIGURED", "Password reset by email is not configured on this deployment. Ask an administrator to reset your password.");
      return { body: await requestPasswordResetAsync(ctx.app, body.email, { mailer, baseUrl: ctx.app.config.publicUrl, lang: body.lang ?? "en" }, ctx.ip) };
    },
  });
  r.add({
    method: "POST",
    path: "/api/auth/password-reset/reset",
    access: "public",
    handler: () => ({}),
    publicHandler: async (ctx) => {
      const body = parse(
        v.object({ token: v.string({ min: 1, max: 200, trim: false }), newPassword: v.string({ min: 12, max: 1000, trim: false }) }),
        ctx.body,
      );
      const { userId } = await consumePasswordResetAsync(ctx.app, body.token, body.newPassword);
      return { body: { ok: true, userId } };
    },
  });
  // ---------------------------------------------------------------- enrolment links (v23 Phase 5, F11)
  // The person named by a two-administrator-approved account creation or
  // reset follows a single-use link and sets their OWN password here. No
  // administrator ever knows the credential.
  r.add({
    method: "POST",
    path: "/api/auth/enrol",
    access: "public",
    handler: () => ({}),
    publicHandler: async (ctx) => {
      const body = parse(
        v.object({ token: v.string({ min: 1, max: 200, trim: false }), newPassword: v.string({ min: 12, max: 1000, trim: false }) }),
        ctx.body,
      );
      const { userId, purpose } = await consumeEnrolmentAsync(ctx.app, body.token, body.newPassword);
      return { body: { ok: true, userId, purpose } };
    },
  });
  // ---------------------------------------------------------------- step-up, OIDC, TOTP, WebAuthn (v19)
  r.add({
    method: "POST",
    path: "/api/auth/step-up",
    access: "session",
    handler: async (ctx: Ctx) => {
      const body = parse(
        v.object(
          { password: v.string({ min: 1, max: 1000, trim: false }), totpCode: v.string({ min: 6, max: 6, trim: false }) },
          ["password", "totpCode"],
        ),
        ctx.body,
      );
      const result = await performStepUpAsync(ctx.app, ctx.user, body);
      return { body: { ok: true, freshUntil: result.freshUntil, methods: result.methods } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/auth/oidc/start",
    access: "public",
    handler: () => ({}),
    publicHandler: async (ctx) => {
      const cfg = oidcConfig(ctx.app);
      const discovery = await fetchDiscovery(cfg.issuer);
      const { state, nonce } = await createOidcStateAsync(ctx.app);
      return { body: { authorizationUrl: buildAuthorizationUrl(discovery, { clientId: cfg.clientId, redirectUri: cfg.redirectUri, state, nonce }), state, issuer: cfg.issuer } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/auth/oidc/callback",
    access: "public",
    handler: () => ({}),
    publicHandler: async (ctx) => {
      const code = ctx.url.searchParams.get("code");
      const state = ctx.url.searchParams.get("state");
      if (!code || !state) throw badRequest("OIDC_CALLBACK_INVALID", "The identity provider did not return a code and state.");
      const cfg = oidcConfig(ctx.app);
      const nonce = await consumeOidcStateAsync(ctx.app, state);
      const discovery = await fetchDiscovery(cfg.issuer);
      const { idToken } = await exchangeCode(discovery, { code, redirectUri: cfg.redirectUri, clientId: cfg.clientId, clientSecret: cfg.clientSecret });
      const claims = await verifyIdToken(idToken, { issuer: cfg.issuer, audience: cfg.clientId, nonce });
      const user = await findOrCreateOidcUserAsync(ctx.app, claims);
      if (user.status !== "active") throw new AppError(403, "FORBIDDEN", "Your account is disabled.");
      const session = await createSessionAsync(ctx.app, user.id, ["oidc"]);
      const maxAge = Math.max(1, Math.floor((new Date(session.expiresAt).getTime() - ctx.app.clock.now().getTime()) / 1000));
      const { publicUser, csrfToken } = stripSession(session.user);
      await securityLogAsync(ctx.app, "oidc.login", user.id, ctx.ip, { issuer: cfg.issuer });
      return {
        headers: { "Set-Cookie": sessionCookie(session.token, maxAge, ctx.app.config.cookieSecure) },
        body: { user: { ...publicUser, permissions: [...permissionsFor(session.user.roles)].sort() }, csrfToken, expiresAt: session.expiresAt },
      };
    },
  });
  r.add({
    method: "POST",
    path: "/api/auth/totp/setup",
    access: "session",
    handler: async (ctx: Ctx) => {
      await requireStepUpAsync(ctx.app, ctx.user);
      const secret = generateTotpSecret();
      const stored = await storeTotpSecretAsync(ctx.app, ctx.user.id, secret, nowIso(ctx.app));
      return { body: { secret, otpauthUrl: otpauthUrl(secret, ctx.user.email), enabled: false, encryptedAtRest: stored.encrypted } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/auth/totp/verify",
    access: "session",
    handler: async (ctx: Ctx) => {
      // v22 (D5): enabling the second factor is a protected change — a stale
      // session cannot complete enrolment.
      await requireStepUpAsync(ctx.app, ctx.user);
      const body = parse(v.object({ code: v.string({ min: 6, max: 6, trim: false }) }), ctx.body);
      const row = await loadTotpSecretAsync(ctx.app, ctx.user.id);
      if (!row) throw badRequest("TOTP_NOT_ENROLLED", "Set up TOTP first: request a secret, then verify a code from your authenticator app.");
      if (verifyTotp(row.secret, body.code, ctx.app.clock.now().getTime()) === null) {
        throw new AppError(401, "TOTP_INVALID", "The authenticator code is incorrect or expired.");
      }
      await enableTotpAsync(ctx.app, ctx.user.id, nowIso(ctx.app));
      return { body: { ok: true, enabled: true } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/auth/totp/disable",
    access: "session",
    handler: async (ctx: Ctx) => {
      // v22 (D5): stripping the second factor is a protected change — a
      // stale session + a valid code must not disable TOTP.
      await requireStepUpAsync(ctx.app, ctx.user);
      const body = parse(v.object({ code: v.string({ min: 6, max: 6, trim: false }) }), ctx.body);
      const row = await loadTotpSecretAsync(ctx.app, ctx.user.id);
      if (!row || !row.enabled) throw badRequest("TOTP_NOT_ENROLLED", "TOTP is not enabled for this account.");
      // Single-use: a code already spent on a login or step-up cannot also
      // strip the second factor (F3).
      await consumeTotpStepAsync(ctx.app, ctx.user.id, row.secret, body.code, ctx.app.clock.now().getTime());
      await deleteTotpAsync(ctx.app, ctx.user.id);
      return { body: { ok: true, enabled: false } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/auth/totp/status",
    access: "session",
    handler: async (ctx: Ctx) => {
      const status = await totpStatusAsync(ctx.app, ctx.user.id);
      return { body: status };
    },
  });
  r.add({
    method: "POST",
    path: "/api/auth/webauthn/register/begin",
    access: "session",
    handler: async (ctx: Ctx) => {
      await requireStepUpAsync(ctx.app, ctx.user);
      const challenge = await createChallengeAsync(ctx.app, ctx.user.id, "register");
      return { body: { challenge, rpId: ctx.app.config.webauthnRpId, userId: ctx.user.id, userName: ctx.user.email, timeout: 5 * 60_000 } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/auth/webauthn/register/finish",
    access: "session",
    handler: async (ctx: Ctx) => {
      const body = parse(
        v.object(
          {
            attestationObject: v.string({ min: 10, max: 20000, trim: false }),
            clientDataJSON: v.string({ min: 10, max: 20000, trim: false }),
            transports: v.array(v.string({ min: 1, max: 40 }), { max: 10 }),
          },
          ["transports"],
        ),
        ctx.body,
      );
      const result = await finishRegistrationAsync(ctx.app, ctx.user, { attestationObjectB64: body.attestationObject, clientDataJsonB64: body.clientDataJSON, transports: body.transports });
      return { status: 201, body: { credentialId: result.credentialId } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/auth/webauthn/auth/begin",
    access: "public",
    handler: () => ({}),
    publicHandler: async (ctx) => {
      const body = parse(v.object({ email: v.string({ min: 3, max: 320 }) }), ctx.body);
      const user = await loadUserByEmailAsync(ctx.app, body.email);
      if (!user || user.status !== "active") throw new AppError(401, "INVALID_CREDENTIALS", "Email or credential is incorrect.");
      const challenge = await createChallengeAsync(ctx.app, user.id, "authenticate");
      return { body: { challenge, rpId: ctx.app.config.webauthnRpId, timeout: 5 * 60_000 } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/auth/webauthn/auth/finish",
    access: "public",
    handler: () => ({}),
    publicHandler: async (ctx) => {
      const body = parse(
        v.object({
          credentialId: v.string({ min: 10, max: 2000, trim: false }),
          authenticatorData: v.string({ min: 10, max: 20000, trim: false }),
          clientDataJSON: v.string({ min: 10, max: 20000, trim: false }),
          signature: v.string({ min: 10, max: 20000, trim: false }),
        }),
        ctx.body,
      );
      const user = await finishAuthenticationAsync(ctx.app, {
        credentialIdB64: body.credentialId,
        authenticatorDataB64: body.authenticatorData,
        clientDataJsonB64: body.clientDataJSON,
        signatureB64: body.signature,
      });
      const session = await createSessionAsync(ctx.app, user.id, ["webauthn"]);
      const maxAge = Math.max(1, Math.floor((new Date(session.expiresAt).getTime() - ctx.app.clock.now().getTime()) / 1000));
      const { publicUser, csrfToken } = stripSession(session.user);
      return {
        headers: { "Set-Cookie": sessionCookie(session.token, maxAge, ctx.app.config.cookieSecure) },
        body: { user: { ...publicUser, permissions: [...permissionsFor(session.user.roles)].sort() }, csrfToken, expiresAt: session.expiresAt },
      };
    },
  });
  r.add({
    method: "GET",
    path: "/api/auth/webauthn/credentials",
    access: "session",
    handler: async (ctx: Ctx) => ({ body: { credentials: await listCredentialsAsync(ctx.app, ctx.user.id) } }),
  });
  r.add({
    method: "GET",
    path: "/api/health",
    access: "public",
    handler: () => ({}),
    publicHandler: async (ctx) => {
      let database = "ok";
      let signing = "ok";
      let policy = "ok";
      try {
        await ctx.app.store.get("SELECT 1 AS ok");
      } catch {
        database = "unavailable";
      }
      try {
        void ctx.app.keystore.activeKeyId;
      } catch {
        signing = "unavailable";
      }
      try {
        if (!(await getActivePolicyAsync(ctx.app.store)).integrityVerified) policy = "integrity_failure";
      } catch {
        policy = "unavailable";
      }
      const ok = database === "ok" && signing === "ok" && policy === "ok";
      return { status: ok ? 200 : 503, body: { status: ok ? "ok" : "degraded", version: VERSION, database, signing, policy } };
    },
  });
  // ---------------------------------------------------------------- metrics (v19 WS5, V18-OPS-005)
  // Prometheus text. Session + audit.read: scrapers authenticate as an auditor.
  r.add({
    method: "GET",
    path: "/api/metrics",
    access: "audit.read",
    handler: (ctx: Ctx) => {
      const metrics = ctx.app.metrics;
      if (!metrics) throw new AppError(503, "METRICS_DISABLED", "Metrics are disabled on this deployment.");
      return {
        raw: { contentType: "text/plain; version=0.0.4; charset=utf-8", data: metrics.renderPrometheus() },
      };
    },
  });
  r.add({
    method: "GET",
    path: "/api/meta",
    access: "session",
    handler: (ctx: Ctx) => ({
      body: {
        version: VERSION,
        institution: ctx.app.config.institutionName,
        // The signing backend this instance actually signs release records
        // with, and its active key. Surfaced so the console states the fact
        // instead of leaving it to deployment documentation: in production
        // this is the key service (PKCS#11); a file-backed backend can only
        // appear outside production, where startup refuses it as a release
        // signer.
        signing: { backend: ctx.app.releaseSigner.backend, activeKeyId: ctx.app.releaseSigner.activeKeyId },
        advisors: [...ctx.app.advisors.values()].map((a) => ({ id: a.id, label: a.label, isAiModel: a.isAiModel })),
        transport: { kind: ctx.app.transport.kind, target: ctx.app.transport.target },
        actionTypes: ACTION_TYPES,
        recipientKinds: RECIPIENT_KINDS,
        matterCategories: MATTER_CATEGORIES,
        consentMethods: CONSENT_METHODS,
        roles: ROLE_LIST,
        // Sign-in methods available on this deployment. "local" is always present;
        // "oidc" appears only when an identity provider is configured.
        authMethods: ["local", ...(ctx.app.config.oidcIssuer ? ["oidc"] : []), "totp", "webauthn"],
        oidcConfigured: !!ctx.app.config.oidcIssuer,
        stepUpMaxAgeSeconds: 300,
      },
    }),
  });

  // ------------------------------------------------------- RFC registry
  // Read-only reference data, like /api/meta: the specification registry
  // generated from docs/rfcs/ (scripts/generate-rfc-registry.mjs). Every RFC
  // stands at M1 — Specified, not implemented (RFC-031); the registry states
  // specifications and their maturity, nothing more.
  r.add({
    method: "GET",
    path: "/api/rfcs",
    access: "session",
    handler: () => ({ body: { registry: RFC_REGISTRY } }),
  });

  // ------------------------------------------------------- source manifest (RFC-063)
  // The running build's Source Manifest: every release-source file and its
  // hash, committed at source-manifest.json and cited by hash in every
  // evidence package this build produces. Served inside an envelope signed
  // by the release signer, so the statement "this build is that source" is
  // itself a signed record. The manifest authorises nothing and the gate
  // never reads it.
  r.add({
    method: "GET",
    path: "/api/source-manifest",
    access: "session",
    handler: async (ctx: Ctx) => {
      const doc = currentSourceManifest();
      if (!doc) throw notFound("Source manifest");
      const envelope = await signPayloadForPurposeAsync(ctx.app.releaseSigner, { schema: "aletheia.source-manifest-statement/v1", manifest: doc }, ctx.app.clock.now().toISOString());
      return { body: { sourceManifest: envelope } };
    },
  });
  // ----------------------------------------------------- Design Lineage
  // Read-only reference data, like /api/rfcs: the family/RFC linkage map
  // generated by scripts/generate-design-lineage.mjs. It records where each
  // design family's substance lives, a truthful implementation status per
  // RFC and per family, and the exclusion record. A status is stated only
  // from verified state; design-only is the default and the honest answer
  // for most of the series.
  r.add({
    method: "GET",
    path: "/api/lineage",
    access: "session",
    handler: () => ({ body: { lineage: DESIGN_LINEAGE } }),
  });

  // ------------------------------------------------- learning signals
  // Privacy-Preserving Learning Signals (RFC-046): aggregate patterns over
  // matters and processes, computed under a minimum-cohort rule. Reports
  // name no person and no matter; a group below the cohort floor is
  // reported as suppressed, never partially shown. The report recommends
  // actions to process owners and changes nothing itself.
  const learningPeriod = (rawStart: string | null, rawEnd: string | null, now: string): { periodStart: string; periodEnd: string } => {
    const periodStart = rawStart ? new Date(rawStart).toISOString() : "1970-01-01T00:00:00.000Z";
    const periodEnd = rawEnd ? new Date(rawEnd).toISOString() : now;
    if (Number.isNaN(Date.parse(periodStart)) || Number.isNaN(Date.parse(periodEnd)) || periodStart >= periodEnd) {
      throw badRequest("INVALID_PERIOD", "periodStart must be before periodEnd, both ISO-8601 dates.");
    }
    return { periodStart, periodEnd };
  };
  const learningTenant = async (ctx: Ctx, requested: string | null): Promise<string> => {
    const memberships = await ctx.app.store.all<{ tenant_id: string }>("SELECT tenant_id FROM user_tenants WHERE user_id = ? ORDER BY tenant_id", ctx.user.id);
    const tenantIds = memberships.length > 0 ? memberships.map((m) => m.tenant_id) : ["default"];
    if (requested) {
      if (!tenantIds.includes(requested)) throw forbidden("You do not belong to that institution; its learning reports are not yours to read.");
      return requested;
    }
    return tenantIds[0]!;
  };
  const learningFloor = (raw: { minMatters: number; minContributors: number } | undefined): CohortFloor => {
    const floor = raw ?? { ...SERIES_MINIMUM_COHORT };
    try {
      assertCohortFloor(floor);
    } catch (error) {
      if (error instanceof LearningSignalsError) throw badRequest(error.code, error.message);
      throw error;
    }
    return floor;
  };
  r.add({
    method: "GET",
    path: "/api/learning/report",
    access: "learning.read",
    handler: async (ctx: Ctx) => {
      const tenantId = await learningTenant(ctx, ctx.url.searchParams.get("tenantId"));
      const { periodStart, periodEnd } = learningPeriod(ctx.url.searchParams.get("periodStart"), ctx.url.searchParams.get("periodEnd"), nowIso(ctx.app));
      const report = await computeLearningReport(ctx.app.store, { tenantId, periodStart, periodEnd, cohortFloor: { ...SERIES_MINIMUM_COHORT }, generatedAt: nowIso(ctx.app) });
      return { body: { report } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/source-manifest/:hash",
    access: "session",
    handler: async (ctx: Ctx) => {
      const doc = currentSourceManifest();
      if (!doc || doc.manifestHash !== String(ctx.params["hash"])) throw notFound("Source manifest");
      const envelope = await signPayloadForPurposeAsync(ctx.app.releaseSigner, { schema: "aletheia.source-manifest-statement/v1", manifest: doc }, ctx.app.clock.now().toISOString());
      return { body: { sourceManifest: envelope } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/learning/reports",
    access: "learning.read",
    handler: async (ctx: Ctx) => {
      const tenantId = await learningTenant(ctx, ctx.url.searchParams.get("tenantId"));
      return { body: { reports: await listLearningReportSnapshots(ctx.app.store, tenantId) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/source-manifest/verify",
    access: "session",
    // A manifest is a whole-tree file list: larger than the default body
    // limit by design, bounded here at 4 MB.
    bodyLimit: 4 * 1024 * 1024,
    handler: async (ctx: Ctx) => ({ body: { report: await verifySourceManifestDoc(ctx.body) } }),
  });
  r.add({
    method: "POST",
    path: "/api/learning/reports",
    access: "learning.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(
        v.object(
          {
            tenantId: v.string({ min: 1, max: 200 }),
            periodStart: v.isoDate(),
            periodEnd: v.isoDate(),
            cohortFloor: v.object({ minMatters: v.int({ min: 0, max: 10000 }), minContributors: v.int({ min: 0, max: 10000 }) }),
          },
          ["tenantId", "periodStart", "periodEnd", "cohortFloor"],
        ),
        ctx.body ?? {},
      );
      const tenantId = await learningTenant(ctx, body.tenantId ?? null);
      const { periodStart, periodEnd } = learningPeriod(body.periodStart ?? null, body.periodEnd ?? null, nowIso(ctx.app));
      const { report, created } = await generateLearningReportSnapshot(ctx.app.store, {
        tenantId,
        periodStart,
        periodEnd,
        cohortFloor: learningFloor(body.cohortFloor),
        actorUserId: ctx.user.id,
        nowIso: nowIso(ctx.app),
      });
      return { status: created ? 201 : 200, body: { report, created } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/learning/reports/:reportId",
    access: "learning.read",
    handler: async (ctx: Ctx) => {
      const tenantId = await learningTenant(ctx, ctx.url.searchParams.get("tenantId"));
      const report = await getLearningReportSnapshot(ctx.app.store, tenantId, String(ctx.params["reportId"]));
      if (!report) throw notFound("Learning report");
      return { body: { report } };
    },
  });

  // ------------------------------------------- reviewer access grants
  // External Reviewer Access Grants (RFC-076): a named outside reviewer
  // receives a time-boxed, scope-limited grant; every exercise of the
  // grant is recorded — allowed accesses as receipts, refused ones as
  // refusal records. A grant confers read access only and can never
  // satisfy an approval, consent, or gate requirement.
  const grantsTenant = async (ctx: Ctx, requested: string | null): Promise<string> => {
    const memberships = await ctx.app.store.all<{ tenant_id: string }>("SELECT tenant_id FROM user_tenants WHERE user_id = ? ORDER BY tenant_id", ctx.user.id);
    const tenantIds = memberships.length > 0 ? memberships.map((m) => m.tenant_id) : ["default"];
    if (requested) {
      if (!tenantIds.includes(requested)) throw forbidden("You do not belong to that institution; its reviewer grants are not yours to administer.");
      return requested;
    }
    return tenantIds[0]!;
  };
  const grantError = (error: unknown): never => {
    if (error instanceof ReviewerGrantError) {
      if (error.code === "GRANT_NOT_FOUND") throw notFound("Reviewer access grant");
      throw badRequest(error.code, error.message);
    }
    throw error;
  };
  r.add({
    method: "POST",
    path: "/api/reviewer-grants",
    access: "grants.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(
        v.object(
          {
            tenantId: v.string({ min: 1, max: 200 }),
            reviewerUserId: v.string({ min: 1, max: 200 }),
            matterScope: v.array(v.string({ min: 1, max: 200 }), { min: 1, max: 500 }),
            artifactScope: v.oneOf(ARTIFACT_SCOPES),
            expiresAt: v.isoDate(),
          },
          ["tenantId"],
        ),
        ctx.body ?? {},
      );
      try {
        const tenantId = await grantsTenant(ctx, body.tenantId ?? null);
        const grant = await issueReviewerGrant(ctx.app.store, {
          tenantId,
          reviewerUserId: body.reviewerUserId,
          matterScope: body.matterScope,
          artifactScope: body.artifactScope as ArtifactScope,
          expiresAt: body.expiresAt,
          issuedBy: ctx.user.id,
          nowIso: nowIso(ctx.app),
        });
        return { status: 201, body: { grant } };
      } catch (error) {
        return grantError(error);
      }
    },
  });
  r.add({
    method: "GET",
    path: "/api/reviewer-grants",
    access: "grants.read",
    handler: async (ctx: Ctx) => {
      const tenantId = await grantsTenant(ctx, ctx.url.searchParams.get("tenantId"));
      return { body: { grants: await listReviewerGrants(ctx.app.store, tenantId) } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/reviewer-grants/:grantId",
    access: "grants.read",
    handler: async (ctx: Ctx) => {
      const tenantId = await grantsTenant(ctx, ctx.url.searchParams.get("tenantId"));
      const grantId = String(ctx.params["grantId"]);
      const grant = await getReviewerGrant(ctx.app.store, tenantId, grantId);
      if (!grant) throw notFound("Reviewer access grant");
      const [receipts, refusals] = await Promise.all([
        listAccessReceipts(ctx.app.store, tenantId, grantId),
        listAccessRefusals(ctx.app.store, tenantId, grantId),
      ]);
      return { body: { grant, receipts, refusals } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/reviewer-grants/:grantId/revoke",
    access: "grants.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(v.object({ tenantId: v.string({ min: 1, max: 200 }) }, ["tenantId"]), ctx.body ?? {});
      const tenantId = await grantsTenant(ctx, body.tenantId ?? null);
      const grant = await revokeReviewerGrant(ctx.app.store, {
        tenantId,
        grantId: String(ctx.params["grantId"]),
        revokedBy: ctx.user.id,
        nowIso: nowIso(ctx.app),
      });
      if (!grant) throw notFound("Reviewer access grant");
      return { body: { grant } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/reviewer-grants/:grantId/access",
    access: "session",
    handler: async (ctx: Ctx) => {
      const body = parse(
        v.object(
          {
            tenantId: v.string({ min: 1, max: 200 }),
            matterId: v.string({ min: 1, max: 200 }),
            artifactRef: v.string({ min: 1, max: 500 }),
            requestedScope: v.oneOf(ARTIFACT_SCOPES),
          },
          ["tenantId"],
        ),
        ctx.body ?? {},
      );
      try {
        const tenantId = await grantsTenant(ctx, body.tenantId ?? null);
        const result = await exerciseReviewerAccess(ctx.app.store, {
          tenantId,
          grantId: String(ctx.params["grantId"]),
          actorUserId: ctx.user.id,
          matterId: body.matterId,
          artifactRef: body.artifactRef,
          requestedScope: body.requestedScope as ArtifactScope,
          nowIso: nowIso(ctx.app),
        });
        if (!result.allowed) {
          throw new AppError(403, "GRANT_ACCESS_REFUSED", `Access refused under the reviewer grant: ${result.reason}. The refusal has been recorded.`);
        }
        return { status: 201, body: { receipt: result.receipt } };
      } catch (error) {
        if (error instanceof AppError) throw error;
        return grantError(error);
      }
    },
  });

  // ---------------------------------------------------------------- matters
  r.add({ method: "GET", path: "/api/matters", access: "matters.read", handler: async (ctx: Ctx) => ({ body: { matters: await listMattersForAsync(ctx.app.store, ctx.user) } }) });
  // Cross-matter portfolio operations board (A7): a read model over the
  // matters this user may see — states, counts and ages only, no scores.
  r.add({ method: "GET", path: "/api/portfolio", access: "matters.read", handler: async (ctx: Ctx) => ({ body: await getPortfolioBoardAsync(ctx.app, ctx.user) }) });
  r.add({
    method: "POST",
    path: "/api/matters",
    access: "matters.create",
    handler: async (ctx: Ctx) => {
      const body = parse(
        v.object(
          {
            title: v.string({ min: 1, max: 200 }),
            category: v.oneOf(MATTER_CATEGORIES),
            clientName: v.string({ min: 1, max: 200 }),
            description: v.string({ min: 1, max: 10000 }),
            isSynthetic: v.bool(),
          },
          ["isSynthetic"],
        ),
        ctx.body,
      );
      return { status: 201, body: { matter: await createMatterAsync(ctx.app, { ...body, isSynthetic: body.isSynthetic ?? false }, actor(ctx.user)) } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/matters/:matterId",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      return { body: await matterDetail(ctx.app, String(ctx.params["matterId"])) };
    },
  });
  // Per-matter proof-readiness checklist (A10): what is satisfied, what
  // blocks release, who must act — a read model; the gate still decides.
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/readiness",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      return { body: await getMatterReadinessAsync(ctx.app, String(ctx.params["matterId"])) };
    },
  });
  r.add({
    method: "PATCH",
    path: "/api/matters/:matterId",
    access: "matters.update",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      const body = parse(
        v.object(
          {
            title: v.string({ min: 1, max: 200 }),
            clientName: v.string({ min: 1, max: 200 }),
            description: v.string({ min: 1, max: 10000 }),
            expectedRowVersion: v.int({ min: 1, max: 1_000_000 }),
          },
          ["title", "clientName", "description"],
        ),
        ctx.body,
      );
      return { body: { matter: await updateMatterAsync(ctx.app, String(ctx.params["matterId"]), body, actor(ctx.user)) } };
    },
  });
  // ---------------------------------------------------------------- matter ethical walls (v19)
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/acl",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      const matter = matterView(await getMatterRowAsync(ctx.app.store, matterId));
      return { body: { matterId, ethicalWall: matter.ethicalWall, acl: await listMatterAclAsync(ctx.app.store, matterId) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/acl",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      // v22 (D5): changing an ethical wall is a protected change.
      await requireStepUpAsync(ctx.app, ctx.user);
      const body = parse(
        v.object({ enabled: v.bool(), grantUserIds: v.array(v.string({ min: 1, max: 100 }), { max: 100 }) }, ["grantUserIds"]),
        ctx.body,
      );
      // Users live in Postgres natively now: a grant target that does not
      // exist there fails closed with 404 (previously the mirror created it).
      for (const userId of body.grantUserIds ?? []) if (!(await loadUserAsync(ctx.app, userId))) throw notFound("User");
      return { body: { matter: await setMatterWallAsync(ctx.app, String(ctx.params["matterId"]), { enabled: body.enabled, grantUserIds: body.grantUserIds }, actor(ctx.user)) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/acl/grant",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      // v22 (D5): granting matter access is a protected change.
      await requireStepUpAsync(ctx.app, ctx.user);
      const body = parse(v.object({ userId: v.string({ min: 1, max: 100 }) }), ctx.body);
      if (!(await loadUserAsync(ctx.app, body.userId))) throw notFound("User");
      await grantMatterAccessAsync(ctx.app, String(ctx.params["matterId"]), body.userId, actor(ctx.user));
      return { body: { ok: true, acl: await listMatterAclAsync(ctx.app.store, String(ctx.params["matterId"])) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/acl/revoke",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      // v22 (D5): revoking matter access is a protected change.
      await requireStepUpAsync(ctx.app, ctx.user);
      const body = parse(v.object({ userId: v.string({ min: 1, max: 100 }) }), ctx.body);
      await revokeMatterAccessAsync(ctx.app, String(ctx.params["matterId"]), body.userId, actor(ctx.user));
      return { body: { ok: true, acl: await listMatterAclAsync(ctx.app.store, String(ctx.params["matterId"])) } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/events",
    access: "evidence.read",
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      await getMatterRowAsync(ctx.app.store, matterId);
      const events = await listEventsAsync(ctx.app.store, matterScope(matterId));
      return { body: { events, chain: verifyChain(events) } };
    },
  });

  // ---------------------------------------------------------------- recommendations (advisory only)
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/recommendations",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      return { body: { recommendations: await listRecommendationsAsync(ctx.app, String(ctx.params["matterId"])) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/recommendations/generate",
    access: "recommendations.create",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      const body = parse(v.object({ advisor: v.oneOf(["template", "anthropic"] as const) }), ctx.body);
      // The one route that can spend money (advisor generation) is capped
      // per user and per client IP; the limiter fails closed when its
      // counters cannot be checked (see http/advisor-rate-limit.ts).
      const limit = await checkAdvisorGenerationLimitAsync(ctx.app, ctx.user.id, ctx.ip);
      if (!limit.allowed) {
        const minutes = Math.max(1, Math.ceil(limit.retryAfterSeconds / 60));
        const windowMinutes = ctx.app.config.advisorRateLimitWindowMinutes;
        const windowText = windowMinutes === 60 ? "per hour" : `per ${windowMinutes} minutes`;
        return {
          status: 429,
          headers: { "Retry-After": String(limit.retryAfterSeconds) },
          body: {
            error: {
              code: "ADVISOR_RATE_LIMITED",
              message: `You have reached the limit of ${limit.limit} generated recommendations ${windowText} for this demo. Please try again in about ${minutes} minute${minutes === 1 ? "" : "s"} — everything else in the demo still works.`,
              details: { limit: limit.limit, scope: limit.scope, retryAfterSeconds: limit.retryAfterSeconds },
              requestId: ctx.requestId,
            },
          },
        };
      }
      return { status: 201, body: { recommendation: await generateRecommendationAsync(ctx.app, String(ctx.params["matterId"]), body.advisor, actor(ctx.user)) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/recommendations",
    access: "recommendations.create",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      const body = parse(
        v.object({
          summary: v.string({ min: 1, max: 1000 }),
          rationale: v.string({ min: 1, max: 5000 }),
          proposedActionType: v.nullable(v.oneOf(ACTION_TYPE_VALUES)),
          proposedRecipientKind: v.nullable(v.oneOf(RECIPIENT_KIND_VALUES)),
          draftContent: v.nullable(v.string({ min: 1, max: 20000 })),
          risks: v.array(v.string({ min: 1, max: 500 }), { max: 10 }),
        }),
        ctx.body,
      );
      return { status: 201, body: { recommendation: await recordHumanRecommendationAsync(ctx.app, String(ctx.params["matterId"]), body, actor(ctx.user)) } };
    },
  });

  // ---------------------------------------------------------------- proof objects (WP1: A1/A2/A3)
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/contradictions",
    access: "contradictions.raise",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      const body = parse(
        v.object(
          {
            actionId: v.nullable(v.string({ min: 1, max: 100 })),
            kind: v.oneOf(CONTRADICTION_KINDS),
            materiality: v.oneOf(["material", "minor"] as const),
            statement: v.string({ min: 1, max: 5000 }),
            references: v.array(v.object({ kind: v.string({ min: 1, max: 100 }), id: v.string({ min: 1, max: 200 }) }), { max: 20 }),
          },
          ["actionId", "references"],
        ),
        ctx.body,
      );
      return { status: 201, body: { contradiction: await raiseContradictionAsync(ctx.app, String(ctx.params["matterId"]), body, ctx.user) } };
    },
  });
  // ---------------------------------------------------------------- matter risk mode (RFC-056)
  // Heightened-scrutiny state. Entry and stabilisation are supervisor acts enforced in the
  // domain (reviewer or admin role); an adviser has no session and no route — it can only be
  // the recorded source of a proposal through the domain, never the actor that enters a mode.
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/risk-mode",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      return { body: { riskMode: await MatterRiskModeController.getState(ctx.app.store, matterId) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/risk-mode/proposals",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      const body = parse(
        v.object({ signals: v.array(riskSignalSchema, { min: 1, max: 20 }), rationale: v.string({ min: 3, max: 5000 }) }),
        ctx.body,
      );
      return { status: 201, body: { proposal: await MatterRiskModeController.recordProposal(ctx.app, matterId, body, { kind: "user", user: ctx.user }) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/contradictions/:contradictionId/dispose",
    access: "contradictions.dispose",
    handler: async (ctx: Ctx) => {
      const row = await ctx.app.store.get<{ matter_id: string }>("SELECT matter_id FROM contradiction_records WHERE id = ?", String(ctx.params["contradictionId"]));
      if (!row) throw notFound("Contradiction");
      await requireMatter(ctx, row.matter_id);
      const body = parse(
        v.object({
          disposition: v.oneOf(["resolved", "preserved_as_dissent", "overridden"] as const),
          rationale: v.string({ min: 1, max: 5000 }),
        }),
        ctx.body,
      );
      return { status: 201, body: { disposition: await disposeContradictionAsync(ctx.app, String(ctx.params["contradictionId"]), body, ctx.user) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/risk-mode/enter",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      const body = parse(
        v.object({
          basisKind: v.oneOf(["signal_threshold", "supervisor_act"] as const),
          signals: v.array(riskSignalSchema, { min: 1, max: 20 }),
          modePolicyRef: v.object({ profileId: v.string({ min: 1, max: 200 }), version: v.int({ min: 0, max: 1_000_000 }) }),
        }),
        ctx.body,
      );
      return { status: 201, body: { riskMode: await MatterRiskModeController.enter(ctx.app, matterId, body, { kind: "user", user: ctx.user }) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/manual-path",
    access: "matters.update",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      const body = parse(
        v.object({
          rationale: v.string({ min: 1, max: 5000 }),
          advisorState: v.oneOf(MANUAL_PATH_ADVISOR_STATES),
          sourceReferences: v.array(v.object({ kind: v.string({ min: 1, max: 100 }), ref: v.string({ min: 1, max: 500 }) }), { max: 20 }),
        }),
        ctx.body,
      );
      return { status: 201, body: { selection: await recordManualPathSelectionAsync(ctx.app, String(ctx.params["matterId"]), body, ctx.user) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/dissent-overrides",
    access: "actions.approve",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      const body = parse(
        v.object({
          subjectKind: v.oneOf(["recommendation", "contradiction"] as const),
          subjectId: v.string({ min: 1, max: 100 }),
          rationale: v.string({ min: 1, max: 5000 }),
        }),
        ctx.body,
      );
      return { status: 201, body: { override: await recordDissentOverrideAsync(ctx.app, String(ctx.params["matterId"]), body, ctx.user) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/risk-mode/stabilisation-reviews",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      const body = parse(
        v.object({
          signalValuesAtReview: v.array(riskSignalSchema, { min: 1, max: 20 }),
          dispositions: v.array(v.string({ min: 1, max: 1000 }), { max: 50 }),
          judgement: v.oneOf(["stable", "not_stable"] as const),
          reasons: v.string({ min: 3, max: 5000 }),
          acceptedResidualRisk: v.array(v.oneOf(RISK_SIGNAL_TYPES), { max: 20 }),
          heldWorkDisposition: v.oneOf(["resume", "discard", "redo", "none_held"] as const),
        }),
        ctx.body,
      );
      const result = await MatterRiskModeController.stabilisationReview(ctx.app, matterId, body, { kind: "user", user: ctx.user });
      return { status: 201, body: result };
    },
  });

  // ------------------------------------------------- retrieval snapshots (RFC-067, advisory only)
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/recommendations/:recommendationId/snapshot",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      const snapshot = await getSnapshotForRecommendationAsync(ctx.app.store, String(ctx.params["recommendationId"]));
      if (!snapshot || snapshot.matterId !== String(ctx.params["matterId"])) throw notFound("Retrieval snapshot was not found.");
      return { body: { snapshot } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/snapshots/:snapshotId",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      const snapshot = await getSnapshotByIdAsync(ctx.app.store, String(ctx.params["snapshotId"]));
      if (!snapshot) throw notFound("Retrieval snapshot was not found.");
      await requireMatter(ctx, snapshot.matterId);
      return { body: { snapshot } };
    },
  });

  // ------------------------------------------- action proposals (RFC-077, advisory only)
  // Minimum Sufficient Action Proposals: the advisor proposes the
  // smallest next action within authority, evidence, and consent; a
  // human's decision is an append-only record. A proposal never
  // authorizes anything and is never read by the release gate.
  const proposalError = (error: unknown): never => {
    if (error instanceof ActionProposalError) {
      if (error.code === "PROPOSAL_NOT_FOUND") throw notFound("Action proposal");
      throw badRequest(error.code, error.message);
    }
    throw error;
  };
  const matterTenant = async (ctx: Ctx, matterId: string): Promise<string> => {
    const row = await getMatterRowAsync(ctx.app.store, matterId);
    return row.tenant_id ?? "default";
  };
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/proposals",
    access: "proposals.create",
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      const body = parse(
        v.object(
          {
            proposedAction: v.string({ min: 1, max: 5000 }),
            purpose: v.string({ min: 1, max: 5000 }),
            requiredArtifacts: v.array(v.string({ min: 1, max: 500 }), { max: 50 }),
            requiredApprovals: v.array(v.string({ min: 1, max: 500 }), { max: 50 }),
            consentBasis: v.string({ min: 1, max: 5000 }),
            evidenceBasis: v.array(v.string({ min: 1, max: 500 }), { max: 50 }),
            blockedUntil: v.array(v.string({ min: 1, max: 500 }), { max: 50 }),
            expectedBenefit: v.string({ min: 1, max: 5000 }),
            risksReduced: v.array(v.string({ min: 1, max: 500 }), { max: 50 }),
            risksIntroduced: v.array(v.string({ min: 1, max: 500 }), { max: 50 }),
            actionType: v.nullable(v.string({ min: 1, max: 200 })),
          },
          ["actionType", "requiredArtifacts", "requiredApprovals", "evidenceBasis", "blockedUntil", "risksReduced", "risksIntroduced"],
        ),
        ctx.body ?? {},
      );
      try {
        const tenantId = await matterTenant(ctx, matterId);
        const proposal = await createActionProposal(ctx.app.store, {
          tenantId,
          matterId,
          proposedAction: body.proposedAction,
          purpose: body.purpose,
          requiredArtifacts: body.requiredArtifacts ?? [],
          requiredApprovals: body.requiredApprovals ?? [],
          consentBasis: body.consentBasis,
          evidenceBasis: body.evidenceBasis ?? [],
          blockedUntil: body.blockedUntil ?? [],
          expectedBenefit: body.expectedBenefit,
          risksReduced: body.risksReduced ?? [],
          risksIntroduced: body.risksIntroduced ?? [],
          actionType: (body.actionType ?? null) as ActionType | null,
          createdBy: ctx.user.id,
          nowIso: nowIso(ctx.app),
        });
        return { status: 201, body: { proposal } };
      } catch (error) {
        return proposalError(error);
      }
    },
  });
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/proposals",
    access: "proposals.read",
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      const tenantId = await matterTenant(ctx, matterId);
      return { body: { proposals: await listActionProposals(ctx.app.store, tenantId, matterId) } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/proposals/:proposalId",
    access: "proposals.read",
    handler: async (ctx: Ctx) => {
      const proposalId = String(ctx.params["proposalId"]);
      const row = await ctx.app.store.get<{ tenant_id: string; matter_id: string }>("SELECT tenant_id, matter_id FROM action_proposals WHERE id = ?", proposalId);
      if (!row) throw notFound("Action proposal");
      await requireMatter(ctx, row.matter_id);
      const proposal = await getActionProposal(ctx.app.store, row.tenant_id, proposalId);
      if (!proposal) throw notFound("Action proposal");
      const decisions = await listProposalDecisions(ctx.app.store, row.tenant_id, proposalId);
      return { body: { proposal, decisions } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/proposals/:proposalId/decide",
    access: "proposals.decide",
    handler: async (ctx: Ctx) => {
      const proposalId = String(ctx.params["proposalId"]);
      const row = await ctx.app.store.get<{ tenant_id: string; matter_id: string }>("SELECT tenant_id, matter_id FROM action_proposals WHERE id = ?", proposalId);
      if (!row) throw notFound("Action proposal");
      await requireMatter(ctx, row.matter_id);
      const body = parse(
        v.object(
          {
            decision: v.oneOf(PROPOSAL_DECISIONS),
            reason: v.string({ min: 1, max: 5000 }),
            overrideUnsupported: v.bool(),
          },
          ["overrideUnsupported"],
        ),
        ctx.body ?? {},
      );
      try {
        const { proposal, decision } = await decideActionProposal(ctx.app.store, {
          tenantId: row.tenant_id,
          proposalId,
          decision: body.decision as ProposalDecisionKind,
          reason: body.reason,
          overrideUnsupported: body.overrideUnsupported ?? false,
          decidedBy: ctx.user.id,
          nowIso: nowIso(ctx.app),
        });
        return { body: { proposal, decision } };
      } catch (error) {
        return proposalError(error);
      }
    },
  });

  // ---------------------------------------------------------------- legal analysis (RFC-075, advisory work product only)
  // Never a gate input, never in a manifest or evidence package, never
  // shown to a verifier. Reads and writes are matter-scoped like the
  // recommendations above.
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/analysis",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      const analysis = await getLegalAnalysisAsync(ctx.app.store, matterId);
      if (!analysis) throw notFound("Legal analysis");
      return { body: { analysis, versions: await listLegalAnalysisVersionsAsync(ctx.app.store, matterId) } };
    },
  });
  r.add({
    method: "PUT",
    path: "/api/matters/:matterId/analysis",
    access: "matters.update",
    bodyLimit: 256 * 1024,
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      // The body is the analysis shape itself; core/legal-analysis.js
      // validates it strictly (closed vocabularies, no score fields) and
      // derives every support state by rule from the recorded links.
      return { body: { analysis: await putLegalAnalysisAsync(ctx.app, matterId, ctx.body, ctx.user) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/analysis/elements/:elementId/adopt",
    access: "actions.approve",
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      return { body: { analysis: await adoptLegalAnalysisElementAsync(ctx.app, matterId, String(ctx.params["elementId"]), ctx.user) } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/analysis/check",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      return { body: { report: await legalAnalysisCheckAsync(ctx.app.store, matterId) } };
    },
  });

  // ---------------------------------------------------------------- actions
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/actions",
    access: "actions.create",
    bodyLimit: 256 * 1024,
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      const body = parse(
        v.object({
          type: v.oneOf(ACTION_TYPES),
          title: v.string({ min: 1, max: 200 }),
          recipient: recipientSchema,
          content: v.string({ min: 1, max: 50000, trim: false }),
          recommendationId: v.nullable(v.string({ min: 1, max: 100 })),
        }),
        ctx.body,
      );
      return { status: 201, body: { action: await createActionAsync(ctx.app, String(ctx.params["matterId"]), body, actor(ctx.user)) } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/actions/:actionId",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      await requireActionMatter(ctx, String(ctx.params["actionId"]));
      return { body: await actionDetail(ctx.app, String(ctx.params["actionId"])) };
    },
  });
  r.add({
    method: "PATCH",
    path: "/api/actions/:actionId",
    access: "actions.update",
    bodyLimit: 256 * 1024,
    handler: async (ctx: Ctx) => {
      await requireActionMatter(ctx, String(ctx.params["actionId"]));
      const body = parse(
        v.object(
          { title: v.string({ min: 1, max: 200 }), recipient: recipientSchema, content: v.string({ min: 1, max: 50000, trim: false }), expectedRevision: revisionField },
          ["title", "recipient", "content"],
        ),
        ctx.body,
      );
      return { body: { action: await reviseActionAsync(ctx.app, String(ctx.params["actionId"]), body, actor(ctx.user)) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/actions/:actionId/apply-redactions",
    access: "actions.update",
    handler: async (ctx: Ctx) => {
      await requireActionMatter(ctx, String(ctx.params["actionId"]));
      const body = parse(v.object({ expectedRevision: revisionField, fingerprints: v.array(v.string({ min: 3, max: 60 }), { min: 1, max: 500 }) }), ctx.body);
      return { body: { action: await applyRedactionsToActionAsync(ctx.app, String(ctx.params["actionId"]), body, actor(ctx.user)) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/actions/:actionId/submit",
    access: "actions.update",
    handler: async (ctx: Ctx) => {
      await requireActionMatter(ctx, String(ctx.params["actionId"]));
      const body = parse(v.object({ expectedRevision: revisionField }), ctx.body);
      return { body: { action: await submitActionAsync(ctx.app, String(ctx.params["actionId"]), body, actor(ctx.user)) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/actions/:actionId/withdraw",
    access: "actions.update",
    handler: async (ctx: Ctx) => {
      await requireActionMatter(ctx, String(ctx.params["actionId"]));
      parse(emptyBody, ctx.body);
      return { body: { action: await withdrawActionAsync(ctx.app, String(ctx.params["actionId"]), actor(ctx.user)) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/actions/:actionId/cancel",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      await requireActionMatter(ctx, String(ctx.params["actionId"]));
      const body = parse(v.object({ reason: v.string({ min: 1, max: 1000 }) }), ctx.body);
      if (!ctx.user.roles.includes("caseworker") && !ctx.user.roles.includes("reviewer")) throw new AppError(403, "FORBIDDEN", "Your role does not permit this action.");
      return { body: { action: await cancelActionAsync(ctx.app, String(ctx.params["actionId"]), body.reason, actor(ctx.user), ctx.user.roles) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/actions/:actionId/redaction-reviews",
    access: "redaction.review",
    handler: async (ctx: Ctx) => {
      await requireActionMatter(ctx, String(ctx.params["actionId"]));
      const body = parse(
        v.object({
          expectedRevision: revisionField,
          decision: v.oneOf(["cleared", "changes_required"] as const),
          acknowledgedFingerprints: v.array(v.string({ min: 3, max: 60 }), { max: 500 }),
          notes: v.string({ max: 2000 }),
        }),
        ctx.body,
      );
      return { status: 201, body: { review: await recordRedactionReviewAsync(ctx.app, String(ctx.params["actionId"]), body, ctx.user) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/actions/:actionId/approvals",
    access: "actions.approve",
    handler: async (ctx: Ctx) => {
      await requireActionMatter(ctx, String(ctx.params["actionId"]));
      const body = parse(
        v.object({ expectedRevision: revisionField, decision: v.oneOf(["approve", "reject"] as const), rationale: v.string({ min: 3, max: 5000 }) }),
        ctx.body,
      );
      return { status: 201, body: { approval: await recordApprovalAsync(ctx.app, String(ctx.params["actionId"]), body, ctx.user) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/approvals/:approvalId/revoke",
    access: "actions.approve",
    handler: async (ctx: Ctx) => {
      const approvalMatter = await ctx.app.store.get<{ matter_id: string }>("SELECT matter_id FROM approvals WHERE id = ?", String(ctx.params["approvalId"]));
      if (approvalMatter) await requireMatter(ctx, approvalMatter.matter_id);
      const body = parse(v.object({ reason: v.string({ min: 1, max: 1000 }) }), ctx.body);
      return { body: { revocation: await revokeApprovalAsync(ctx.app, String(ctx.params["approvalId"]), body.reason, ctx.user) } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/actions/:actionId/gate-preview",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      await requireActionMatter(ctx, String(ctx.params["actionId"]));
      // Async seam: runs on Postgres when the production gate is attached
      // (ctx.app.pgGate), on the SQLite dev/test gate otherwise. The matter
      // wall above is now checked against the store, on either backend.
      return { body: await previewGateAsync(ctx.app, String(ctx.params["actionId"]), ctx.user.id, ctx.app.pgGate) };
    },
  });
  // Release Preflight (RFC-079): the gate preview made durable — the
  // same snapshot + decide(), recorded as a preflight. Access mirrors
  // gate-preview exactly (matters.read + the action's matter wall). A
  // preflight records a rehearsal only: it writes no gate evaluation,
  // satisfies no approval, and authorizes nothing.
  r.add({
    method: "POST",
    path: "/api/actions/:actionId/preflights",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      const actionId = String(ctx.params["actionId"]);
      await requireActionMatter(ctx, actionId);
      const body = parse(
        v.object({ releaseProfileRef: v.nullable(v.string({ min: 1, max: 200 })) }, ["releaseProfileRef"]),
        ctx.body ?? {},
      );
      const preflight = await runPreflightAsync(
        ctx.app,
        { actionId, requesterId: ctx.user.id, releaseProfileRef: body.releaseProfileRef ?? null },
        ctx.app.pgGate,
      );
      return { status: 201, body: { preflight } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/actions/:actionId/preflights",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      const actionId = String(ctx.params["actionId"]);
      await requireActionMatter(ctx, actionId);
      const preflights = await listPreflightsAsync(ctx.app, { actionId, requesterId: ctx.user.id }, ctx.app.pgGate);
      return { body: { preflights } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/actions/:actionId/execute",
    access: "actions.execute",
    handler: async (ctx: Ctx) => {
      await requireActionMatter(ctx, String(ctx.params["actionId"]));
      // Release is a protected change: the requester must have authenticated
      // within the last 5 minutes (step-up), checked server-side.
      await requireStepUpAsync(ctx.app, ctx.user);
      parse(emptyBody, ctx.body);
      const result = await executeProtectedActionAsync(
        ctx.app,
        {
          actionId: String(ctx.params["actionId"]),
          requesterId: ctx.user.id,
          origin: "api",
          requestId: ctx.requestId,
          idempotencyKey: idemKey(ctx),
        },
        ctx.app.pgGate,
      );
      return { status: result.decision === "PERMIT" ? 200 : 403, body: result };
    },
  });
  r.add({
    method: "POST",
    path: "/api/admin/actions/:actionId/execute",
    access: "admin.execute",
    handler: async (ctx: Ctx) => {
      await requireActionMatter(ctx, String(ctx.params["actionId"]));
      await requireStepUpAsync(ctx.app, ctx.user);
      parse(emptyBody, ctx.body);
      const result = await executeProtectedActionAsync(
        ctx.app,
        {
          actionId: String(ctx.params["actionId"]),
          requesterId: ctx.user.id,
          origin: "admin",
          requestId: ctx.requestId,
          idempotencyKey: idemKey(ctx),
        },
        ctx.app.pgGate,
      );
      return { status: result.decision === "PERMIT" ? 200 : 403, body: result };
    },
  });
  r.add({
    method: "POST",
    path: "/api/actions/:actionId/schedule",
    access: "jobs.schedule",
    handler: async (ctx: Ctx) => {
      await requireActionMatter(ctx, String(ctx.params["actionId"]));
      await requireStepUpAsync(ctx.app, ctx.user);
      const body = parse(v.object({ runAt: v.isoDate() }), ctx.body);
      return { status: 201, body: { job: await scheduleExecutionAsync(ctx.app, String(ctx.params["actionId"]), body.runAt, ctx.user) } };
    },
  });

  // ---------------------------------------------------------------- consents
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/consents",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      return { body: { consents: await listConsentsAsync(ctx.app, String(ctx.params["matterId"])) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/consents",
    access: "consents.record",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      const body = parse(
        v.object(
          {
            subjectName: v.string({ min: 1, max: 200 }),
            scope: v.array(v.oneOf(ACTION_TYPES), { min: 1, max: 10 }),
            recipient: v.nullable(recipientSchema),
            method: v.oneOf(CONSENT_METHODS),
            evidenceReference: v.string({ min: 1, max: 500 }),
            grantedAt: v.nullable(v.isoDate()),
            expiresAt: v.nullable(v.isoDate()),
          },
          ["grantedAt", "expiresAt"],
        ),
        ctx.body,
      );
      return {
        status: 201,
        body: { consent: await recordConsentAsync(ctx.app, String(ctx.params["matterId"]), { ...body, grantedAt: body.grantedAt ?? null, expiresAt: body.expiresAt ?? null }, actor(ctx.user)) },
      };
    },
  });
  r.add({
    method: "POST",
    path: "/api/consents/:consentId/revoke",
    access: "consents.revoke",
    handler: async (ctx: Ctx) => {
      const consentMatter = await ctx.app.store.get<{ matter_id: string }>("SELECT matter_id FROM consents WHERE id = ?", String(ctx.params["consentId"]));
      if (consentMatter) await requireMatter(ctx, consentMatter.matter_id);
      const body = parse(v.object({ reason: v.string({ min: 1, max: 1000 }) }), ctx.body);
      return { body: { revocation: await revokeConsentAsync(ctx.app, String(ctx.params["consentId"]), body.reason, actor(ctx.user)) } };
    },
  });

  // ---------------------------------------------------------------- Proof Spine evidence
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/evaluations",
    access: "evidence.read",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      return {
      body: {
        evaluations: (await ctx.app.store
          .all<{ envelope_json: string; envelope_hash: string }>(`SELECT envelope_json, envelope_hash FROM gate_evaluations WHERE matter_id = ? ORDER BY ${EVALUATION_ORDER}`, String(ctx.params["matterId"])))
          .map((row) => ({ ...(JSON.parse(row.envelope_json) as Record<string, unknown>), envelopeHash: row.envelope_hash })),
      },
      };
    },
  });
  r.add({
    method: "GET",
    path: "/api/evaluations/:evaluationId",
    access: "evidence.read",
    handler: async (ctx: Ctx) => {
      const evalMatter = await ctx.app.store.get<{ matter_id: string }>("SELECT matter_id FROM gate_evaluations WHERE id = ?", String(ctx.params["evaluationId"]));
      if (evalMatter) await requireMatter(ctx, evalMatter.matter_id);
      const row = await ctx.app.store.get<{ envelope_json: string; envelope_hash: string }>("SELECT envelope_json, envelope_hash FROM gate_evaluations WHERE id = ?", String(ctx.params["evaluationId"]));
      if (!row) throw notFound("Evaluation");
      const envelope = JSON.parse(row.envelope_json) as Envelope<unknown>;
      return { body: { envelope, envelopeHash: row.envelope_hash, signatureCheck: verifyEnvelope(envelope, ctx.app.keystore.list()) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/evaluations/:evaluationId/replay",
    access: "replay.run",
    handler: async (ctx: Ctx) => {
      const evalMatter = await ctx.app.store.get<{ matter_id: string }>("SELECT matter_id FROM gate_evaluations WHERE id = ?", String(ctx.params["evaluationId"]));
      if (evalMatter) await requireMatter(ctx, evalMatter.matter_id);
      parse(emptyBody, ctx.body);
      return { status: 201, body: await replayEvaluationAsync(ctx.app, String(ctx.params["evaluationId"]), ctx.user.id) };
    },
  });
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/receipts",
    access: "evidence.read",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      const matterId = String(ctx.params["matterId"]);
      const receipts = (await ctx.app.store
        .all<{ envelope_json: string; envelope_hash: string }>("SELECT envelope_json, envelope_hash FROM export_receipts WHERE matter_id = ? ORDER BY created_at, rowid", matterId))
        .map((row) => ({ ...(JSON.parse(row.envelope_json) as Record<string, unknown>), envelopeHash: row.envelope_hash }));
      const replays = (await ctx.app.store
        .all<{ envelope_json: string; envelope_hash: string }>("SELECT envelope_json, envelope_hash FROM replay_verifications WHERE matter_id = ? ORDER BY created_at, rowid", matterId))
        .map((row) => ({ ...(JSON.parse(row.envelope_json) as Record<string, unknown>), envelopeHash: row.envelope_hash }));
      const ledgerRow = await ctx.app.store.get<{ envelope_json: string; envelope_hash: string }>("SELECT envelope_json, envelope_hash FROM ledger_records WHERE matter_id = ?", matterId);
      return {
        body: {
          receipts,
          replays,
          ledger: ledgerRow ? { ...(JSON.parse(ledgerRow.envelope_json) as Record<string, unknown>), envelopeHash: ledgerRow.envelope_hash } : null,
        },
      };
    },
  });
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/evidence-package",
    access: "evidence.export",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      const mode = ctx.url.searchParams.get("mode") ?? "full";
      if (mode !== "full" && mode !== "hashes-only") throw badRequest("INVALID_MODE", "mode must be full or hashes-only.");
      const matterId = String(ctx.params["matterId"]);
      // v2 export (P1-2): the endpoint serves the v2 format — the v1 builder
      // runs only as the internal first stage inside buildEvidencePackageV2.
      // The institution's current signed revocation list (built from the
      // signing keystore's revoked keys, signed by the active key) is passed
      // explicitly so the v2 manifest binds it via revocationListHash (D1):
      // a swapped or stale list is then rejected by both verifiers.
      const revocationList = await resolveRevocationList(ctx.app);
      const pkg = await buildEvidencePackageV2(ctx.app, matterId, mode, ctx.user.id, { revocationList });
      const reference = String((pkg.manifest.payload as { matterReference: string }).matterReference);
      return {
        raw: {
          contentType: "application/json; charset=utf-8",
          data: `${JSON.stringify(pkg, null, 2)}\n`,
          filename: `aletheia-evidence-${reference}-${mode}.json`,
        },
      };
    },
  });
  r.add({
    method: "POST",
    path: "/api/matters/:matterId/finalize",
    access: "matters.finalize",
    handler: async (ctx: Ctx) => {
      await requireMatter(ctx, String(ctx.params["matterId"]));
      // v22 (D5): closing a matter is a protected change — a stale session
      // cannot finalize.
      await requireStepUpAsync(ctx.app, ctx.user);
      const body = parse(v.object({ closingNote: v.string({ min: 1, max: 2000 }) }), ctx.body);
      return { status: 201, body: await finalizeMatterAsync(ctx.app, String(ctx.params["matterId"]), body.closingNote, ctx.user.id) };
    },
  });

  // ---------------------------------------------------------------- jobs, audit
  r.add({ method: "GET", path: "/api/jobs", access: "jobs.read", handler: async (ctx: Ctx) => ({ body: { jobs: await listJobsAsync(ctx.app), outbox: await listOutboxAsync(ctx.app) } }) });
  r.add({
    method: "POST",
    path: "/api/jobs/:jobId/cancel",
    access: "session",
    handler: async (ctx: Ctx) => {
      parse(emptyBody, ctx.body);
      return { body: { job: await cancelJobAsync(ctx.app, String(ctx.params["jobId"]), ctx.user) } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/audit/events",
    access: "audit.read",
    handler: async (ctx: Ctx) => {
      const scope = ctx.url.searchParams.get("scope") ?? SYSTEM_SCOPE;
      if (scope !== SYSTEM_SCOPE && !/^matter:mat_[a-f0-9]{32}$/.test(scope)) throw badRequest("INVALID_SCOPE", "scope must be 'system' or 'matter:<id>'.");
      // A matter scope is a matter read: the ethical wall applies here exactly
      // as on every other matter route (F1: audit.read must not bypass it).
      if (scope !== SYSTEM_SCOPE) await requireMatter(ctx, scope.slice("matter:".length));
      const events = await listEventsAsync(ctx.app.store, scope);
      return { body: { scope, events, chain: verifyChain(events) } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/audit/chains",
    access: "audit.read",
    handler: async (ctx: Ctx) => {
      // Only scopes the caller may see: the system scope, plus matters whose
      // ethical wall admits them (F1: an auditor must not enumerate walled
      // matters through the chain list). Admins pass every wall, as elsewhere.
      const visible: string[] = [];
      for (const scope of await listScopesAsync(ctx.app.store)) {
        if (scope === SYSTEM_SCOPE) {
          visible.push(scope);
        } else if (scope.startsWith("matter:") && (await canAccessMatterAsync(ctx.app.store, ctx.user.id, ctx.user.roles, scope.slice("matter:".length)))) {
          visible.push(scope);
        }
      }
      return {
        body: {
          chains: await Promise.all(
            visible.map(async (scope) => {
              const result = verifyChain(await listEventsAsync(ctx.app.store, scope));
              return { scope, valid: result.valid, head: result.head, errors: result.errors.slice(0, 20) };
            }),
          ),
        },
      };
    },
  });
  r.add({
    method: "GET",
    path: "/api/audit/security-log",
    access: "audit.read",
    handler: async (ctx: Ctx) => ({
      body: {
        entries: (await ctx.app.store
          .all<{ id: number; occurred_at: string; kind: string; user_id: string | null; ip: string | null; detail_json: string }>("SELECT * FROM security_log ORDER BY id DESC LIMIT 500"))
          .map((e) => ({ id: e.id, occurredAt: e.occurred_at, kind: e.kind, userId: e.user_id, ip: e.ip, detail: JSON.parse(e.detail_json) as unknown })),
      },
    }),
  });

  // ---------------------------------------------------------------- policies
  r.add({
    method: "GET",
    path: "/api/policies",
    access: "session",
    handler: async (ctx: Ctx) => {
      const active = await getActivePolicyAsync(ctx.app.store);
      return {
        body: {
          active: { policyId: active.policyId, version: active.version, definition: active.definition, definitionHash: active.definitionHash, integrityVerified: active.integrityVerified, activatedAt: active.activatedAt },
          versions: await listPolicyVersionsAsync(ctx.app.store),
        },
      };
    },
  });
  r.add({
    method: "GET",
    path: "/api/policies/:policyId/versions/:version",
    access: "session",
    handler: async (ctx: Ctx) => {
      const pv = await getPolicyVersionAsync(ctx.app.store, String(ctx.params["policyId"]), Number(ctx.params["version"]));
      if (!pv) throw notFound("Policy version");
      return { body: pv };
    },
  });
  // Policy versions are created/activated only through the two-person flow:
  // this request files the change (202); a second administrator approves it.
  r.add({
    method: "POST",
    path: "/api/admin/policies/:policyId/versions",
    access: "policies.manage",
    bodyLimit: 128 * 1024,
    handler: async (ctx: Ctx) => {
      const raw = ctx.body;
      if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw badRequest("VALIDATION_FAILED", "body must be an object");
      const keys = Object.keys(raw);
      if (keys.length !== 1 || keys[0] !== "definition") throw badRequest("UNKNOWN_FIELDS", "Send exactly { definition }.");
      const definition = (raw as { definition: unknown }).definition;
      const checked = validatePolicyDefinition(definition);
      if (!checked.ok) throw badRequest("POLICY_INVALID", "The policy definition is invalid.", { errors: checked.errors });
      const pending = await requestPendingChangeAsync(ctx.app, ctx.user, { kind: "policy", action: "policy/create", payload: { policyId: String(ctx.params["policyId"]), definition: checked.value } });
      return { status: 202, body: { pendingChange: pending } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/admin/policies/:policyId/versions/:version/activate",
    access: "policies.manage",
    handler: async (ctx: Ctx) => {
      parse(emptyBody, ctx.body);
      const version = Number(ctx.params["version"]);
      if (!(await getPolicyVersionAsync(ctx.app.store, String(ctx.params["policyId"]), version))) throw notFound("Policy version");
      const pending = await requestPendingChangeAsync(ctx.app, ctx.user, { kind: "policy", action: "policy/activate", payload: { policyId: String(ctx.params["policyId"]), version } });
      return { status: 202, body: { pendingChange: pending } };
    },
  });

  // ------------------------------------------------- rule templates (RFC-062)
  // The Rule Template Registry: one register for every reusable rule
  // template version, with the change lifecycle derived from each
  // template's declared class. Registration and lifecycle steps are
  // administrator acts (policies.manage, the same permission that
  // governs release policies); reads and citation resolution are open
  // to any role that can read matters. The registry authorises
  // nothing — the release gate decides, and it does not read this
  // registry.
  r.add({
    method: "POST",
    path: "/api/v1/rule-templates",
    access: "policies.manage",
    bodyLimit: 128 * 1024,
    handler: async (ctx: Ctx) => ({ status: 201, body: { registration: await registerRuleTemplateAsync(ctx.app, ctx.body, actor(ctx.user)) } }),
  });
  r.add({
    method: "GET",
    path: "/api/v1/rule-templates",
    access: "matters.read",
    handler: async (ctx: Ctx) => ({
      body: {
        registrations: await listRuleTemplatesAsync(ctx.app.store, {
          kind: ctx.url.searchParams.get("kind") ?? undefined,
          status: ctx.url.searchParams.get("status") ?? undefined,
        }),
      },
    }),
  });
  r.add({
    method: "POST",
    path: "/api/v1/rule-templates/resolve",
    access: "matters.read",
    bodyLimit: 128 * 1024,
    handler: async (ctx: Ctx) => {
      const body = parse(v.object({ citations: v.array(v.object({ templateId: v.string({ min: 1, max: 200 }), version: v.string({ min: 1, max: 100 }), canonicalHash: v.string({ min: 1, max: 200 }) }), { min: 0, max: 500 }) }), ctx.body);
      return { body: { report: await resolveRuleTemplateCitationsAsync(ctx.app.store, body.citations) } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/v1/rule-templates/:templateId",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      const found = await getRuleTemplateAsync(ctx.app.store, String(ctx.params["templateId"]));
      if (!found) throw notFound("Rule template");
      return { body: found };
    },
  });
  r.add({
    method: "POST",
    path: "/api/v1/rule-templates/:templateId/activate",
    access: "policies.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(v.object({ version: v.string({ min: 1, max: 100 }), adoptionRef: v.string({ min: 1, max: 300 }) }), ctx.body);
      return { body: { registration: await activateRuleTemplateAsync(ctx.app, String(ctx.params["templateId"]), body.version, body.adoptionRef, actor(ctx.user)) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/v1/rule-templates/:templateId/retire",
    access: "policies.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(v.object({ version: v.string({ min: 1, max: 100 }) }), ctx.body);
      return { body: { registration: await retireRuleTemplateAsync(ctx.app, String(ctx.params["templateId"]), body.version, actor(ctx.user)) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/v1/rule-templates/:templateId/reclassify",
    access: "policies.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(v.object({ version: v.string({ min: 1, max: 100 }), newClass: v.string({ min: 1, max: 100 }), adoptionRef: v.string({ min: 1, max: 300 }) }), ctx.body);
      return { body: { registration: await reclassifyRuleTemplateAsync(ctx.app, String(ctx.params["templateId"]), body.version, body.newClass, body.adoptionRef, actor(ctx.user)) } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/v1/matters/:matterId/rule-citations",
    access: "matters.read",
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      return { body: await listMatterRuleCitationsAsync(ctx.app.store, matterId) };
    },
  });
  r.add({
    method: "POST",
    path: "/api/v1/matters/:matterId/rule-citations",
    access: "matters.update",
    bodyLimit: 128 * 1024,
    handler: async (ctx: Ctx) => {
      const matterId = String(ctx.params["matterId"]);
      await requireMatter(ctx, matterId);
      const body = parse(v.object({ citations: v.array(v.object({ templateId: v.string({ min: 1, max: 200 }), version: v.string({ min: 1, max: 100 }), canonicalHash: v.string({ min: 1, max: 200 }) }), { min: 1, max: 500 }) }), ctx.body);
      return { status: 201, body: await recordMatterRuleCitationsAsync(ctx.app, matterId, body.citations, actor(ctx.user)) };
    },
  });

  // ---------------------------------------------------------------- users
  const rolesSchema = v.array(v.oneOf(ROLE_LIST), { min: 1, max: 4 });
  r.add({ method: "GET", path: "/api/admin/users", access: "users.manage", handler: async (ctx: Ctx) => ({ body: { users: await listUsersAsync(ctx.app) } }) });
  // Account changes take effect only after a second administrator approves
  // them (two-person rule). These requests file a pending change (202) and
  // return it; nothing about the target account changes until approval.
  // Passwords are hashed at request time — only the scrypt hash is stored in
  // the pending row, never the plaintext.
  r.add({
    method: "POST",
    path: "/api/admin/users",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(
        v.object({ email: v.string({ min: 3, max: 320 }), displayName: v.string({ min: 1, max: 200 }), roles: rolesSchema, password: v.string({ min: 12, max: 1000, trim: false }) }),
        ctx.body,
      );
      const email = body.email.trim().toLowerCase();
      checkRoleCombination(body.roles as Role[], "local");
      if (await ctx.app.store.get("SELECT 1 FROM users WHERE email = ?", email)) throw new AppError(409, "EMAIL_IN_USE", "A user with that email already exists.");
      let passwordHash: string;
      try {
        passwordHash = hashPassword(body.password, ctx.app.config.passwordHash);
      } catch (error) {
        throw badRequest("WEAK_PASSWORD", error instanceof Error ? error.message : "Password rejected.");
      }
      const pending = await requestPendingChangeAsync(ctx.app, ctx.user, {
        kind: "account",
        action: "account/create",
        payload: { email, displayName: body.displayName.trim(), roles: [...new Set(body.roles as Role[])].sort(), passwordHash, authSource: "local" },
      });
      return { status: 202, body: { pendingChange: pending } };
    },
  });
  r.add({
    method: "PATCH",
    path: "/api/admin/users/:userId",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(
        v.object({ roles: rolesSchema, status: v.oneOf(["active", "disabled"] as const), displayName: v.string({ min: 1, max: 200 }) }, ["roles", "status", "displayName"]),
        ctx.body,
      );
      const targetId = String(ctx.params["userId"]);
      if (targetId === ctx.user.id && (body.roles !== undefined || body.status !== undefined)) {
        throw forbidden("Another administrator must change your roles or status.");
      }
      if (body.roles !== undefined) checkRoleCombination(body.roles as Role[], "local");
      if (!(await ctx.app.store.get("SELECT 1 FROM users WHERE id = ?", targetId))) throw notFound("User");
      const payload: Record<string, unknown> = { userId: targetId };
      if (body.roles !== undefined) payload["roles"] = [...new Set(body.roles as Role[])].sort();
      if (body.status !== undefined) payload["status"] = body.status;
      if (body.displayName !== undefined) payload["displayName"] = body.displayName.trim();
      const pending = await requestPendingChangeAsync(ctx.app, ctx.user, { kind: "account", action: "account/update", targetUserId: targetId, payload });
      return { status: 202, body: { pendingChange: pending } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/admin/users/:userId/password",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(v.object({ password: v.string({ min: 12, max: 1000, trim: false }) }), ctx.body);
      if (String(ctx.params["userId"]) === ctx.user.id) throw forbidden("Use Change password to set your own password; it asks for the current one.");
      if (!(await ctx.app.store.get("SELECT 1 FROM users WHERE id = ?", String(ctx.params["userId"])))) throw notFound("User");
      let passwordHash: string;
      try {
        passwordHash = hashPassword(body.password, ctx.app.config.passwordHash);
      } catch (error) {
        throw badRequest("WEAK_PASSWORD", error instanceof Error ? error.message : "Password rejected.");
      }
      const pending = await requestPendingChangeAsync(ctx.app, ctx.user, {
        kind: "account",
        action: "account/password",
        targetUserId: String(ctx.params["userId"]),
        payload: { userId: String(ctx.params["userId"]), passwordHash },
      });
      return { status: 202, body: { pendingChange: pending } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/admin/oidc-links",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(
        v.object({ userId: v.string({ min: 1, max: 100 }), issuer: v.string({ min: 3, max: 500 }), subject: v.string({ min: 1, max: 500 }), email: v.string({ min: 3, max: 320 }) }, ["email"]),
        ctx.body,
      );
      if (!(await ctx.app.store.get("SELECT 1 FROM users WHERE id = ?", body.userId))) throw notFound("User");
      if (await ctx.app.store.get("SELECT 1 FROM oidc_accounts WHERE issuer = ? AND subject = ?", body.issuer, body.subject)) {
        throw new AppError(409, "OIDC_ACCOUNT_LINKED", "This identity-provider account is already linked to a user.");
      }
      const pending = await requestPendingChangeAsync(ctx.app, ctx.user, {
        kind: "account",
        action: "account/oidc_link",
        targetUserId: body.userId,
        payload: { userId: body.userId, issuer: body.issuer, subject: body.subject, email: body.email ?? null },
      });
      return { status: 202, body: { pendingChange: pending } };
    },
  });

  // ---------------------------------------------------------------- keys
  r.add({
    method: "GET",
    path: "/api/keys/trusted",
    access: "session",
    handler: (ctx: Ctx) => {
      // Published set must cover the EVENT keystore too (v2 packages carry
      // the event-signed system chain) — see publishedTrustedKeys in
      // crypto/keystore.ts; the CLI publisher in cli.ts does the same.
      // Event keys: the file keystore bound to the store, else the Postgres
      // gate's signer (key-service deployments, where store.eventKeys is
      // null and the gate holds the keys), else release keys only.
      const eventKeys = ctx.app.store.eventKeys ?? ctx.app.pgGate?.keys.eventKeys ?? null;
      const keyset = publishedTrustedKeys(ctx.app.keystore, eventKeys, ctx.app.config.institutionName, ctx.app.clock.now().toISOString());
      if (ctx.url.searchParams.get("download") === "1") {
        return { raw: { contentType: "application/json; charset=utf-8", data: `${JSON.stringify(keyset, null, 2)}\n`, filename: "aletheia-trusted-keys.json" } };
      }
      return { body: keyset };
    },
  });
  r.add({
    method: "GET",
    path: "/api/admin/keys",
    access: "keys.read",
    handler: (ctx: Ctx) => {
      // The list must render even with no active key — e.g. right after the
      // last active key was revoked. activeKeyId throws 503 in that state,
      // which would hide the list (and the rotate button) from the operator
      // who needs to recover. Other keystore errors still fail closed.
      let activeKeyId: string | null = null;
      try {
        activeKeyId = ctx.app.keystore.activeKeyId;
      } catch (error) {
        if (!(error instanceof AppError) || error.code !== "SIGNING_KEY_UNAVAILABLE") throw error;
      }
      return { body: { keys: ctx.app.keystore.list(), activeKeyId } };
    },
  });

  // ---------------------------------------------------------------- two-person approval + key changes (v19)
  // Key rotation/revocation also go through the two-person flow: the request
  // files the change; a second administrator approves it; only then does the
  // keystore rotate/revoke.
  r.add({
    method: "POST",
    path: "/api/admin/keys/rotate",
    access: "keys.manage",
    handler: async (ctx: Ctx) => {
      parse(emptyBody, ctx.body);
      const pending = await requestPendingChangeAsync(ctx.app, ctx.user, { kind: "key", action: "key/rotate", payload: {} });
      return { status: 202, body: { pendingChange: pending } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/admin/keys/:keyId/revoke",
    access: "keys.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(v.object({ reason: v.string({ min: 1, max: 500 }) }, ["reason"]), ctx.body);
      const keyId = decodeURIComponent(String(ctx.params["keyId"]));
      if (!ctx.app.keystore.list().some((k) => k.keyId === keyId)) throw notFound("Signing key");
      const pending = await requestPendingChangeAsync(ctx.app, ctx.user, { kind: "key", action: "key/revoke", payload: { keyId, reason: body.reason ?? "revoked by two-person approval" } });
      return { status: 202, body: { pendingChange: pending } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/admin/pending-changes",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      const status = ctx.url.searchParams.get("status");
      if (status !== null && !["pending", "approved", "rejected", "applied", "expired"].includes(status)) {
        throw badRequest("INVALID_STATUS", "status must be pending, approved, rejected, applied or expired.");
      }
      return { body: { pendingChanges: await listPendingChangesAsync(ctx.app.store, (status as "pending" | "approved" | "rejected" | "applied" | "expired" | undefined) ?? undefined) } };
    },
  });
  r.add({
    method: "GET",
    path: "/api/admin/pending-changes/:pendingChangeId",
    access: "users.manage",
    handler: async (ctx: Ctx) => ({ body: { pendingChange: await getPendingChangeAsync(ctx.app.store, String(ctx.params["pendingChangeId"])) } }),
  });
  r.add({
    method: "POST",
    path: "/api/admin/pending-changes/:pendingChangeId/approve",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(v.object({ reason: v.string({ min: 1, max: 1000 }) }, ["reason"]), ctx.body);
      const pending = await decidePendingChangeAsync(ctx.app, ctx.user, String(ctx.params["pendingChangeId"]), "approve", body.reason);
      return { body: { pendingChange: pending } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/admin/pending-changes/:pendingChangeId/reject",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      const body = parse(v.object({ reason: v.string({ min: 1, max: 1000 }) }, ["reason"]), ctx.body);
      const pending = await decidePendingChangeAsync(ctx.app, ctx.user, String(ctx.params["pendingChangeId"]), "reject", body.reason);
      return { body: { pendingChange: pending } };
    },
  });

  // ---------------------------------------------------------------- retention & legal holds (v19 WS5, V18-OPS-006)
  // A hold blocks any future purge/delete of the matter (assertNotUnderHoldAsync).
  // This product has no matter-deletion path; retentionStatusAsync() is the
  // decision record a future purge implementation must consult.
  r.add({
    method: "GET",
    path: "/api/matters/:matterId/retention",
    access: "evidence.read",
    handler: async (ctx: Ctx) => {
      // Retention status reveals a matter's state and hold: the ethical wall
      // applies (F2). Every other matter route already enforces it.
      await requireMatter(ctx, String(ctx.params["matterId"]));
      return { body: await retentionStatusAsync(ctx.app, String(ctx.params["matterId"])) };
    },
  });
  r.add({
    method: "GET",
    path: "/api/admin/retention",
    access: "audit.read",
    handler: async (ctx: Ctx) => ({ body: { policy: await getRetentionPolicyAsync(ctx.app.store), holds: await listLegalHoldsAsync(ctx.app.store) } }),
  });
  r.add({
    method: "POST",
    path: "/api/admin/retention/policy",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      // v22 (D5): changing the retention policy is a protected change.
      await requireStepUpAsync(ctx.app, ctx.user);
      const body = parse(v.object({ retainYears: v.int({ min: 0, max: 100 }), note: v.string({ max: 500 }) }, ["note"]), ctx.body);
      return { body: { policy: await setRetentionPolicyAsync(ctx.app, body.retainYears, body.note ?? "", actor(ctx.user)) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/admin/matters/:matterId/legal-hold",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      // v22 (D5): placing a legal hold is a protected change.
      await requireStepUpAsync(ctx.app, ctx.user);
      const body = parse(v.object({ reason: v.string({ min: 1, max: 1000 }) }), ctx.body);
      return { status: 201, body: { hold: await placeLegalHoldAsync(ctx.app, String(ctx.params["matterId"]), body.reason, actor(ctx.user)) } };
    },
  });
  r.add({
    method: "POST",
    path: "/api/admin/matters/:matterId/legal-hold/release",
    access: "users.manage",
    handler: async (ctx: Ctx) => {
      // v22 (D5): releasing a legal hold is a protected change.
      await requireStepUpAsync(ctx.app, ctx.user);
      parse(emptyBody, ctx.body);
      return { body: { hold: await releaseLegalHoldAsync(ctx.app, String(ctx.params["matterId"]), actor(ctx.user)) } };
    },
  });

  return r;
}

/** Stable JSON for snapshot tests of the route table. */
export function routeInventory(router: Router): string {
  return canonicalize(router.list());
}
