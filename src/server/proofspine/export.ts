// Evidence package export with a signed VerificationManifest.
//
// The package is one JSON document containing every record about a matter, the matter's complete
// hash chain, the document bodies (in "full" mode), and a manifest listing the SHA-256 of every
// item. The manifest is signed with Ed25519. The package also embeds the public keyset for
// convenience, but verifiers must NOT trust it: key authenticity has to come from a trusted
// channel (docs/EVIDENCE_FORMAT.md §6). Format specification: docs/EVIDENCE_FORMAT.md.

import { canonicalize } from "../../../core/canonical.js";
import { PACKAGE_NOTICES } from "../../../core/verify-core.js";
import type { AppContext } from "../context.js";
import { appendEventAsync, chainHeadAsync, listEventsAsync, matterScope, type ChainEvent } from "../events.js";
import { sha256Hex } from "../crypto/hash.js";
import { envelopeHash, signPayloadForPurposeAsync, type Envelope } from "../crypto/signing.js";
import type { TrustedKeySet } from "../crypto/keystore.js";
import { newId } from "../util.js";
import { getMatterRowAsync, matterView } from "../domain/matters.js";
import { getContentAsync } from "../domain/contents.js";
import { getPolicyVersionAsync, type PolicyVersionRecord } from "../domain/policies.js";
import { assertGateEvaluationEnvelope } from "./records.js";
import { currentSourceManifestHash } from "../source-manifest.js";

export const PACKAGE_FORMAT = "aletheia.evidence-package/v1";

export interface VerificationManifest {
  schema: "aletheia.verification-manifest/v1";
  manifestId: string;
  matterId: string;
  matterReference: string;
  institution: string;
  exportMode: "full" | "hashes-only";
  isSyntheticData: boolean;
  generatedAt: string;
  generatedBy: string;
  chainHead: { scope: string; seq: number; eventHash: string | null };
  entries: { collection: string; id: string; sha256: string }[];
  contentHashes: string[];
  /**
   * RFC-063: the hash of the Source Manifest of the tree that built the
   * running code, cited the way the chain head is cited. Absent when the
   * build carries no committed manifest — a deployment finding the
   * verifiers report as "unchecked", never as passed or failed.
   */
  sourceManifestHash?: string;
}

export interface EvidencePackage {
  format: typeof PACKAGE_FORMAT;
  notice: string;
  manifest: Envelope<VerificationManifest>;
  records: Record<string, unknown[]>;
  contents: Record<string, string>;
  embeddedKeyset: TrustedKeySet;
}

/** Collections whose items are plain records identified by the hash of their canonical JSON. */
export const RECORD_COLLECTIONS = [
  "matterCreation",
  "recommendations",
  "retrievalSnapshots",
  "actionRevisions",
  "approvals",
  "approvalRevocations",
  "consents",
  "consentRevocations",
  "redactionReviews",
  "policyVersions",
] as const;

/** Collections whose items are signed envelopes. */
export const ENVELOPE_COLLECTIONS = ["evaluations", "exportReceipts", "replayVerifications", "ledgerRecords"] as const;

export const ALL_COLLECTIONS = [...RECORD_COLLECTIONS, ...ENVELOPE_COLLECTIONS, "events"] as const;

/** Identifier of an item in the manifest. Each signed record type has its own identifier field. */
const ENVELOPE_ID_FIELD: Record<string, string> = {
  evaluations: "evaluationId",
  exportReceipts: "receiptId",
  replayVerifications: "replayId",
  ledgerRecords: "ledgerRecordId",
};

function itemId(collection: string, item: Record<string, unknown>): string {
  if (collection === "events") return String(item["eventId"]);
  const field = ENVELOPE_ID_FIELD[collection];
  if (field) return String((item["payload"] as Record<string, unknown>)[field]);
  if (collection === "retrievalSnapshots") return String(item["snapshotId"]);
  if (collection === "policyVersions") return `${String(item["policyId"])}@${String(item["version"])}`;
  if (collection === "actionRevisions") return `${String(item["actionId"])}#${String(item["revision"])}`;
  return String(item["id"]);
}

export async function buildEvidencePackageAsync(app: AppContext, matterId: string, mode: "full" | "hashes-only", userId: string): Promise<EvidencePackage> {
  const store = app.store;
  return store.transaction(async (tx) => {
    const matter = await getMatterRowAsync(tx, matterId);
    const scope = matterScope(matterId);
    const events: ChainEvent[] = await listEventsAsync(tx, scope);
    const head = await chainHeadAsync(tx, scope);
    const parse = (rows: { record_json: string }[]) => rows.map((r) => JSON.parse(r.record_json) as Record<string, unknown>);
    const parseEnv = (rows: { envelope_json: string }[]) => rows.map((r) => JSON.parse(r.envelope_json) as Record<string, unknown>);

    const creation = events.find((e) => e.type === "matter.created");
    const records: Record<string, unknown[]> = {
      matterCreation: creation ? [creation.payload["record"]] : [],
      recommendations: parse(await tx.all("SELECT record_json FROM recommendations WHERE matter_id = ? ORDER BY created_at, rowid", matterId)),
      retrievalSnapshots: parse(await tx.all("SELECT record_json FROM retrieval_snapshots WHERE matter_id = ? ORDER BY created_at, rowid", matterId)),
      actionRevisions: parse(
        await tx.all("SELECT r.record_json FROM action_revisions r JOIN actions a ON a.id = r.action_id WHERE a.matter_id = ? ORDER BY r.action_id, r.revision", matterId),
      ),
      approvals: parse(await tx.all("SELECT record_json FROM approvals WHERE matter_id = ? ORDER BY created_at, rowid", matterId)),
      approvalRevocations: parse(await tx.all("SELECT record_json FROM approval_revocations WHERE matter_id = ? ORDER BY created_at, rowid", matterId)),
      consents: parse(await tx.all("SELECT record_json FROM consents WHERE matter_id = ? ORDER BY created_at, rowid", matterId)),
      consentRevocations: parse(await tx.all("SELECT record_json FROM consent_revocations WHERE matter_id = ? ORDER BY created_at, rowid", matterId)),
      redactionReviews: parse(await tx.all("SELECT record_json FROM redaction_reviews WHERE matter_id = ? ORDER BY created_at, rowid", matterId)),
      evaluations: parseEnv(await tx.all("SELECT envelope_json FROM gate_evaluations WHERE matter_id = ? ORDER BY evaluated_at, rowid", matterId)),
      exportReceipts: parseEnv(await tx.all("SELECT envelope_json FROM export_receipts WHERE matter_id = ? ORDER BY created_at, rowid", matterId)),
      replayVerifications: parseEnv(await tx.all("SELECT envelope_json FROM replay_verifications WHERE matter_id = ? ORDER BY created_at, rowid", matterId)),
      ledgerRecords: parseEnv(await tx.all("SELECT envelope_json FROM ledger_records WHERE matter_id = ?", matterId)),
      events: events as unknown as unknown[],
    };

    // RFC-079 type separation: every item in the evaluations set must be
    // a signed gate evaluation envelope. A preflight record (a rehearsal,
    // type "release_preflight") offered here — or anything else that is
    // not a gate evaluation — fails the export closed, before any of it
    // is hashed into the manifest.
    for (const env of records["evaluations"] ?? []) assertGateEvaluationEnvelope(env, "evaluations");

    // Every policy version referenced by an evaluation or approval.
    const policyRefs = new Map<string, { policyId: string; version: number }>();
    for (const env of records["evaluations"] as { payload: { policyRef: { policyId: string; version: number } } }[]) {
      policyRefs.set(`${env.payload.policyRef.policyId}@${env.payload.policyRef.version}`, env.payload.policyRef);
    }
    for (const a of records["approvals"] as { policyId: string; policyVersion: number }[]) {
      policyRefs.set(`${a.policyId}@${a.policyVersion}`, { policyId: a.policyId, version: a.policyVersion });
    }
    const policyVersions: PolicyVersionRecord[] = [];
    for (const ref of [...policyRefs.values()].sort((x, y) => (x.policyId === y.policyId ? x.version - y.version : x.policyId < y.policyId ? -1 : 1))) {
      const pv = await getPolicyVersionAsync(tx, ref.policyId, ref.version);
      if (pv) policyVersions.push(pv.record);
    }
    records["policyVersions"] = policyVersions;

    const contents: Record<string, string> = {};
    if (mode === "full") {
      const hashes = new Set<string>();
      for (const r of records["actionRevisions"] as { payloadHash: string }[]) hashes.add(r.payloadHash);
      for (const r of records["recommendations"] as { draftContentHash: string | null }[]) if (r.draftContentHash) hashes.add(r.draftContentHash);
      for (const h of [...hashes].sort()) {
        const c = await getContentAsync(tx, h);
        if (c) contents[h] = c.body;
      }
    }

    const entries: VerificationManifest["entries"] = [];
    for (const collection of ALL_COLLECTIONS) {
      for (const item of records[collection] ?? []) {
        entries.push({ collection, id: itemId(collection, item as Record<string, unknown>), sha256: sha256Hex(canonicalize(item)) });
      }
    }
    const now = app.clock.now().toISOString();
    const view = matterView(matter);
    const manifest: VerificationManifest = {
      schema: "aletheia.verification-manifest/v1",
      manifestId: newId("man"),
      matterId,
      matterReference: matter.reference,
      institution: app.config.institutionName,
      exportMode: mode,
      isSyntheticData: view.isSynthetic,
      generatedAt: now,
      generatedBy: userId,
      chainHead: { scope, seq: head.seq, eventHash: head.eventHash },
      entries,
      contentHashes: Object.keys(contents).sort(),
      ...(currentSourceManifestHash() ? { sourceManifestHash: currentSourceManifestHash()! } : {}),
    };
    const signed = await signPayloadForPurposeAsync(app.releaseSigner, manifest, now, "release");
    const hash = envelopeHash(signed);
    await tx.run("INSERT INTO manifests (id, matter_id, envelope_json, envelope_hash, created_at) VALUES (?, ?, ?, ?, ?)", manifest.manifestId, matterId, JSON.stringify(signed), hash, now);
    // Recorded after the manifest is built, so the exported chain ends just before this event.
    await appendEventAsync(tx, {
      scope,
      type: "evidence.exported",
      actor: { kind: "user", userId },
      occurredAt: now,
      subjectHash: hash,
      payload: { manifestId: manifest.manifestId, exportMode: mode, envelopeHash: hash, entryCount: entries.length },
    }, { eventKeys: app.store.eventKeys });
    return {
      format: PACKAGE_FORMAT,
      notice: view.isSynthetic ? PACKAGE_NOTICES.synthetic : PACKAGE_NOTICES.real,
      manifest: signed,
      records,
      contents,
      embeddedKeyset: app.keystore.trustedKeys(app.config.institutionName, now),
    };
  });
}
