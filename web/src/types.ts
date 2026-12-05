// Shared shapes for the AgentCounselor web client. These mirror the server's
// public JSON views (src/server/domain/*, src/server/routes.ts); the client
// never invents records — every field here is one the server sends.

export interface User {
  id: string;
  email: string;
  displayName: string;
  roles: string[];
  permissions: string[];
  passwordChangeRequired: boolean;
  status?: string;
}

export interface Advisor {
  id: string;
  label: string;
  isAiModel: boolean;
}

export interface Meta {
  version: string;
  institution: string;
  /** The release-signing backend this instance is actually using, and its active key. */
  signing: { backend: string; activeKeyId: string };
  advisors: Advisor[];
  authMethods?: string[];
  oidcConfigured?: boolean;
  stepUpMaxAgeSeconds?: number;
  transport: { kind: string; target: string };
  actionTypes: string[];
  recipientKinds: string[];
  matterCategories: string[];
  consentMethods: string[];
  roles: string[];
}

export interface NoticeDetails {
  errors?: string[];
}

export interface NoticeData {
  kind: "ok" | "error";
  text: string;
  /** Stable server error code (e.g. STEP_UP_REQUIRED), so the notice can link to the fix. */
  code?: string;
  details?: NoticeDetails | null;
}

export interface Recipient {
  kind: string;
  name: string;
  address: string;
}

export type MatterStatus = "open" | "closed";

export interface MatterView {
  id: string;
  reference: string;
  title: string;
  category: string;
  clientName: string;
  description: string;
  status: MatterStatus;
  isSynthetic: boolean;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  rowVersion: number;
}

export interface MatterSummary extends MatterView {
  openActions: number;
  deliveredActions: number;
}

export type ActionStatus = "draft" | "submitted" | "executed" | "delivered" | "halted" | "failed" | "cancelled";

export interface ActionView {
  id: string;
  matterId: string;
  type: string;
  title: string;
  status: ActionStatus;
  revision: number;
  payloadHash: string;
  recipient: Recipient;
  recommendationId: string | null;
  proposedBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface AdvisorSource {
  kind: string;
  isAiModel: boolean;
  model: string | null;
}

export interface Recommendation {
  id: string;
  matterId: string;
  source: AdvisorSource;
  summary: string;
  rationale: string;
  proposedActionType: string | null;
  proposedRecipientKind: string | null;
  draftContent: string | null;
  risks: string[];
  requestedBy: string;
  createdAt: string;
}

export interface Consent {
  id: string;
  subjectName: string;
  scope: string[];
  recipient: Recipient | null;
  method: string;
  evidenceReference: string;
  grantedAt: string;
  expiresAt: string | null;
  status: string;
  revocation: { reason: string } | null;
}

/** RFC-077: a minimum sufficient action proposal — advisory only, never an authorization. */
export interface ActionProposal {
  proposalId: string;
  tenantId: string;
  matterId: string;
  proposedAction: string;
  purpose: string;
  requiredArtifacts: string[];
  requiredApprovals: string[];
  consentBasis: string;
  evidenceBasis: string[];
  blockedUntil: string[];
  expectedBenefit: string;
  risksReduced: string[];
  risksIntroduced: string[];
  actionType: string | null;
  supportLabel: "supported" | "unsupported";
  status: "proposed" | "accepted" | "rejected" | "superseded";
  createdBy: string;
  createdAt: string;
  decidedBy: string | null;
  decisionRef: string | null;
}

/** RFC-077: one recorded human decision on a proposal (append-only). */
export interface ProposalDecision {
  decisionId: string;
  proposalId: string;
  tenantId: string;
  decision: "accepted" | "rejected" | "superseded";
  decidedBy: string;
  reason: string;
  overridesUnsupported: boolean;
  decidedAt: string;
}

export interface MatterDetail {
  matter: MatterView;
  /** Raw hours from intake to the finalized draft; null while the matter is open. Never an index or a score. */
  decisionLatencyHours: number | null;
  actions: ActionView[];
  recommendations: Recommendation[];
  proposals: ActionProposal[];
  consents: Consent[];
}

export interface Finding {
  fingerprint: string;
  category: string;
  start: number;
  end: number;
  blocking: boolean;
}

export interface ActionRevision {
  revision: number;
  change: string;
  createdAt: string;
  payloadHash: string;
}

export interface Approval {
  id: string;
  reviewerId: string;
  reviewerName: string;
  actionRevision: number;
  decision: string;
  rationale: string;
  expiresAt: string;
  createdAt: string;
  revocation: { reason: string } | null;
}

export interface RedactionReview {
  id: string;
  actionRevision: number;
  decision: string;
  notes: string | null;
  createdAt: string;
}

export interface GateCheck {
  id: string;
  passed: boolean;
  code: string;
  detail: { valid?: number; required?: number | boolean };
}

export interface GateResult {
  decision: string;
  reasons: string[];
  checks: GateCheck[];
  evaluatedAt?: string;
}

/** RFC-079: a recorded release preflight — a rehearsal, never an authorization. */
export interface PreflightCheckResult {
  check: string;
  result: "pass" | "block" | "warn";
  reasons: string[];
}

export interface ReleasePreflight {
  preflightId: string;
  type: "release_preflight";
  notAnAuthorization: true;
  matterId: string;
  actionId: string;
  releaseProfileRef: string | null;
  policy: { policyId: string; version: number };
  predictedDecision: "PERMIT" | "DENY";
  checkResults: PreflightCheckResult[];
  predictedBlockers: string[];
  evaluatedSnapshotHash: string;
  createdBy: string;
  createdAt: string;
  state: "current" | "expired";
}

export interface EvaluationSummary extends GateResult {
  evaluationId: string;
  phase: string;
  origin: string;
  evaluatedAt: string;
  keyId: string;
  envelopeHash: string;
}

export interface EvaluationEnvelope {
  payload: GateResult & { evaluationId: string; phase: string; origin: string; evaluatedAt: string };
  signature: { keyId: string };
  envelopeHash: string;
}

export interface Receipt {
  payload: {
    receiptId: string;
    outcome: string;
    recipient: { name: string };
    transport: { kind: string };
    completedAt: string;
    outcomeDetail: { code: string; reasons: string[]; attempts?: number };
  };
  signature: { keyId: string };
  envelopeHash: string;
}

export interface ReplayRecord {
  payload: { replayId: string; matches: boolean; evaluationId: string; replayedAt: string };
}

export interface LedgerRecord {
  payload: { finalizedAt: string; chainHead: { seq: number; eventHash: string }; closingNote: string };
}

/** The signed VerificationManifest inside an evidence package, as previewed in the UI. */
export interface ManifestEntry {
  collection: string;
  id: string;
  sha256: string;
}

export interface PackagePreview {
  manifest: {
    payload: {
      manifestId: string;
      matterReference: string;
      institution: string;
      exportMode: string;
      isSyntheticData: boolean;
      generatedAt: string;
      chainHead: { scope: string; seq: number; eventHash: string };
      entries: ManifestEntry[];
    };
    signature: { keyId: string };
    envelopeHash: string;
  };
  records: Record<string, unknown[]>;
}

export interface ExecutionRecord {
  id: string;
  status: string;
  created_at: string;
  updated_at: string;
}

export interface OutboxRecord {
  status: string;
  attempts: number;
  next_attempt_at: string | null;
  last_error: string | null;
}

export interface ActionDetail {
  action: ActionView;
  content: string | null;
  contentIntact: boolean;
  findings: Finding[];
  revisions: ActionRevision[];
  approvals: Approval[];
  redactionReviews: RedactionReview[];
  evaluations: EvaluationSummary[];
  execution: ExecutionRecord | null;
  outbox: OutboxRecord | null;
  receipt: Receipt | null;
  jobs: unknown[];
}

export interface MatterEvent {
  eventId: string;
  seq: number;
  type: string;
  occurredAt: string;
  eventHash: string;
}

export interface ActionRule {
  requiredApprovals: number;
  approverRoles: string[];
  approvalTtlSeconds: number;
  executorRoles: string[];
  consent: { required: boolean; mustCoverRecipient: boolean };
  redaction: { reviewRequired: boolean; reviewerRoles: string[]; blockingCategories: string[] };
  allowedRecipientKinds: string[];
}

export interface PolicyDefinition {
  name: string;
  description: string;
  actionRules: Record<string, ActionRule>;
}

export interface PolicyVersionInfo {
  version: number;
  name: string;
  createdAt: string;
  definitionHash: string;
  active: boolean;
  integrityVerified: boolean;
}

export interface PolicyActive extends PolicyVersionInfo {
  definition: PolicyDefinition;
  activatedAt: string;
}

export interface PoliciesResponse {
  active: PolicyActive;
  versions: PolicyVersionInfo[];
}

export interface RfcSubstrate {
  exists: string;
  notImplemented: string;
  citations: string[];
}

export interface RfcEntry {
  id: string;
  title: string;
  description: string;
  tier: number;
  tierLabel: string;
  status: string;
  maturity: string;
  maturityLabel: string;
  dependsOn: string;
  file: string;
  substrate?: RfcSubstrate;
}

export interface RfcConcept {
  name: string;
  maturity: string;
  maturityLabel: string;
  note: string;
  source: string;
}

export interface RfcRegistry {
  registryVersion: number;
  generatedBy: string;
  source: string;
  governingNote: string;
  rfcs: RfcEntry[];
  concepts: RfcConcept[];
}

export interface RfcRegistryResponse {
  registry: RfcRegistry;
}

/** RFC-063: the signed statement of the running build's Source Manifest. */
export interface SourceManifestStatement {
  sourceManifest: {
    payload: {
      schema: string;
      manifest: {
        manifestId: string;
        version: string;
        fileCount: number;
        manifestHash: string;
        createdAt: string;
      };
    };
    signature: { keyId: string; signedAt: string };
  };
}
export type LineageStatus = "baseline" | "console" | "in-build" | "design-only" | "rejected";

export interface LineageSupportingRfc {
  rfc: string;
  reason: string;
}

export interface LineageFamily {
  id: string;
  name: string;
  annexName: string;
  titleAsWritten: string;
  primitive: string;
  annexPrimitive: string;
  coreObjects: string[];
  annexCoreObjects: string[];
  purpose: string;
  primaryRfc: string | null;
  primaryNote: string;
  supporting: LineageSupportingRfc[];
  carriedBy: LineageSupportingRfc[];
  notCarried: string[];
  familyLinks: string[];
  familyLinkNotes: string;
  disclosure: string;
  status: LineageStatus;
  statusNote: string;
}

export interface LineageRfcFamily {
  family: string;
  role: "primary" | "supporting" | "carried";
}

export interface LineageRfc {
  id: string;
  title: string;
  file: string;
  links: string[];
  mentions: number;
  status: LineageStatus;
  evidence?: string;
  reason?: string;
  vehicle?: string;
  families: LineageRfcFamily[];
}

export interface LineageHub {
  id: string;
  title: string;
  mentions: number;
}

export interface LineageExclusion {
  name: string;
  reason: string;
  source: string;
}

export interface DesignLineage {
  generatedBy: string;
  source: string;
  authorization: string;
  completeness: string;
  families: LineageFamily[];
  rfcs: LineageRfc[];
  hubs: LineageHub[];
  exclusions: LineageExclusion[];
}

export interface DesignLineageResponse {
  lineage: DesignLineage;
}

export interface LearningSignal {
  signalType: string;
  severity: "watch" | "material";
  signalSummary: string;
  sourceCounts: { matters: number; editorialOperations: number; editDeltas: number; lowConfidencePaths: number; blockedExports: number };
  recommendedAction: string;
  surfacedTo: string[];
}

export interface LearningReport {
  schema: string;
  reportId: string;
  tenantId: string;
  periodStart: string;
  periodEnd: string;
  cohortFloor: { minMatters: number; minContributors: number };
  signals: LearningSignal[];
  benchmarks: { bandDistributions: Record<string, Record<string, number>> };
  suppressedCells: string[];
  generatedAt: string;
  internalOnly: boolean;
  contentHash: string;
}

export interface LearningReportResponse {
  report: LearningReport;
}

export interface LearningReportSummary {
  reportId: string;
  tenantId: string;
  periodStart: string;
  periodEnd: string;
  reportHash: string;
  signalCount: number;
  suppressedCount: number;
  createdAt: string;
}

export interface LearningReportsResponse {
  reports: LearningReportSummary[];
}

export interface LearningGenerateResponse {
  report: LearningReport;
  created: boolean;
}

export type ArtifactScope = "metadata_only" | "redacted_bundle" | "specific_artifacts";

export interface ReviewerAccessGrant {
  grantId: string;
  tenantId: string;
  reviewerUserId: string;
  matterScope: string[];
  artifactScope: ArtifactScope;
  issuedBy: string;
  issuedAt: string;
  expiresAt: string;
  status: "active" | "revoked";
  revokedBy: string | null;
  revokedAt: string | null;
}

export interface AccessReceipt {
  receiptId: string;
  grantId: string;
  tenantId: string;
  artifactRef: string;
  scopeExercised: ArtifactScope;
  accessedAt: string;
}

export interface AccessRefusal {
  refusalId: string;
  grantId: string;
  tenantId: string;
  actorRef: string;
  actorClass: string;
  attemptedAction: string;
  refusingPolicy: string;
  reasons: string[];
  occurredAt: string;
}

export interface ReviewerGrantsResponse {
  grants: ReviewerAccessGrant[];
}

export interface ReviewerGrantResponse {
  grant: ReviewerAccessGrant;
}

export interface ReviewerGrantDetailResponse {
  grant: ReviewerAccessGrant;
  receipts: AccessReceipt[];
  refusals: AccessRefusal[];
}

export interface AccessReceiptResponse {
  receipt: AccessReceipt;
}

export interface AdminUser {
  id: string;
  displayName: string;
  email: string;
  roles: string[];
  status: string;
}

export interface SigningKey {
  keyId: string;
  status: string;
  validFrom: string;
  validUntil: string | null;
  fingerprint: string;
}

export interface AuditChain {
  scope: string;
  valid: boolean;
  errors: string[];
  head: { seq: number; eventHash: string };
}

export interface AuditEvent {
  eventId: string;
  seq: number;
  type: string;
  occurredAt: string;
  payload: Record<string, unknown>;
}

export interface SecurityLogEntry {
  id: string;
  kind: string;
  userId: string | null;
  ip: string;
  occurredAt: string;
  detail: unknown;
}

export interface ScheduledJob {
  id: string;
  status: string;
  run_at: string;
  action_id: string;
  result: { reasons?: string[] } | null;
}

export interface OutboxEntry {
  id: string;
  status: string;
  execution_status: string;
  attempts: number;
  last_error: string | null;
}

export interface VerifyCheck {
  id: string;
  severity: string;
  message: string;
}

export interface VerifyReport {
  valid: boolean;
  /** How the signer was trusted: "trusted-keys-file" | "pinned-fingerprints" | "embedded-keys-UNTRUSTED" | "none". */
  trust: string;
  errorCount: number;
  warningCount: number;
  summary: { matterReference?: string | null; institution?: string; generatedAt?: string };
  checks: VerifyCheck[];
}

/** Two-person approval queue: password resets, role changes, policy versions, key rotation. */
export interface PendingChange {
  id: string;
  kind: string;
  action: string;
  targetUserId: string | null;
  payload: Record<string, unknown>;
  requestedBy: string;
  requestedAt: string;
  expiresAt: string;
  status: string;
  decidedBy: string | null;
  decidedAt: string | null;
  decisionReason: string | null;
  appliedAt: string | null;
}

export interface RetentionPolicy {
  scope: string;
  retainYears: number;
  note: string;
  updatedAt: string;
}

export interface MatterAclEntry {
  userId: string;
  grantedBy: string | null;
  grantedAt: string;
}

export interface MatterAcl {
  matterId: string;
  ethicalWall: boolean;
  acl: MatterAclEntry[];
}

export interface TotpStatus {
  enrolled: boolean;
  enabled: boolean;
}

export interface WebAuthnCredential {
  credentialId: string;
  createdAt: string;
  lastUsedAt: string | null;
  signCount: number;
}

export interface LegalHold {
  id: string;
  matterId: string;
  reason: string;
  createdBy: string;
  createdAt: string;
  releasedAt: string | null;
  releasedBy: string | null;
}

export interface ReadinessItem {
  id: string;
  status: "satisfied" | "blocking";
  actor: "proposer" | "reviewer" | "caseworker" | "administrator" | null;
  detail: Record<string, unknown>;
}

export interface ActionReadiness {
  actionId: string;
  title: string;
  type: string;
  status: string;
  revision: number;
  createdAt: string;
  state: "in_progress" | "records_complete" | "in_delivery" | "delivered" | "closed";
  items: ReadinessItem[];
}

export interface MatterReadiness {
  matter: { id: string; reference: string; title: string; status: string };
  generatedAt: string;
  basis: "records";
  items: ReadinessItem[];
  actions: ActionReadiness[];
  summary: { actionsTotal: number; actionsReady: number; blockingItems: number };
}

export interface PortfolioQueueItem {
  matterId: string;
  matterReference: string;
  actionId: string;
  actionTitle: string;
  actionType: string;
  actionStatus: string;
  ageDays: number;
  detail: Record<string, unknown>;
}

export interface PortfolioBoard {
  generatedAt: string;
  totals: {
    mattersOpen: number;
    mattersClosed: number;
    actionsByStatus: Record<string, number>;
  };
  counts: Record<string, number>;
  queues: {
    awaitingSubmission: PortfolioQueueItem[];
    awaitingApproval: PortfolioQueueItem[];
    awaitingRedactionReview: PortfolioQueueItem[];
    awaitingConsent: PortfolioQueueItem[];
    blockedByFindings: PortfolioQueueItem[];
    readyToRelease: PortfolioQueueItem[];
  };
  matters: {
    id: string;
    reference: string;
    title: string;
    status: string;
    openActions: number;
    deliveredActions: number;
    blockingItems: number;
    oldestOpenActionAgeDays: number | null;
  }[];
}
