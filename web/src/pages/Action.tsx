import { useEffect, useMemo, useState } from "react";
import { execute, get, patch, post } from "../api";
import { actionLabel, checkLabel, findingLabel, originLabel, reason, when } from "../messages";
import { useLang } from "../i18n";
import { Field, Hash, LoadError, Notice, Status, errorText, useAction, useLoad } from "../ui";
import type { ActionDetail, Finding, GateCheck, GateResult, ReleasePreflight, User } from "../types";

/** The document exactly as it would be released, with automated findings highlighted. */
function DocumentView({ content, findings, selected, onToggle }: { content: string; findings: Finding[]; selected?: string[]; onToggle?: (fingerprint: string) => void }): React.JSX.Element {
  const { t } = useLang();
  const parts = useMemo(() => {
    const spans = [...findings].sort((a, b) => a.start - b.start);
    const out: { text: string; finding?: Finding }[] = [];
    let cursor = 0;
    for (const f of spans) {
      if (f.start < cursor) continue;
      out.push({ text: content.slice(cursor, f.start) });
      out.push({ text: content.slice(f.start, f.end), finding: f });
      cursor = f.end;
    }
    out.push({ text: content.slice(cursor) });
    return out;
  }, [content, findings]);
  return (
    <div className="document" aria-label={t("action.documentLabel")}>
      {parts.map((p, i) => {
        const f = p.finding;
        return f ? (
          <mark
            key={i}
            className={`${f.blocking ? "finding finding-blocking" : "finding"}${selected?.includes(f.fingerprint) ? " finding-selected" : ""}`}
            title={`${findingLabel(f.category)}${f.blocking ? ` ${t("action.neverReleasable")}` : ""}`}
            onClick={onToggle ? () => onToggle(f.fingerprint) : undefined}
            // Findings are interactive when a redaction choice is offered:
            // keyboard users must be able to select them too.
            tabIndex={onToggle ? 0 : undefined}
            role={onToggle ? "button" : undefined}
            aria-label={onToggle ? `${findingLabel(f.category)}: “${p.text}”` : undefined}
            aria-pressed={onToggle ? selected?.includes(f.fingerprint) : undefined}
            onKeyDown={
              onToggle
                ? (e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onToggle(f.fingerprint);
                    }
                  }
                : undefined
            }
          >
            {p.text}
          </mark>
        ) : (
          <span key={i}>{p.text}</span>
        );
      })}
    </div>
  );
}

/** The release gate rendered as a checklist: every condition, its state, and why. */
function GateChecklist({ result }: { result: { decision: string; checks: GateCheck[] } | null }): React.JSX.Element | null {
  const { t } = useLang();
  if (!result) return null;
  return (
    <ol className="gate" aria-label="Release conditions">
      {result.checks.map((c) => (
        <li key={c.id} className={c.passed ? "gate-pass" : "gate-fail"}>
          <span className="glyph" aria-hidden="true">
            {c.passed ? "✓" : "✗"}
          </span>
          <span className="gate-name">{checkLabel(c.id)}</span>
          <span className="gate-why">
            {c.passed ? (c.id === "approvals" ? t("action.ofRequired", { valid: String(c.detail.valid ?? 0), required: String(c.detail.required ?? 0) }) : c.detail && c.detail.required === false ? t("action.notRequiredByPolicy") : t("action.satisfied")) : reason(c.code)}
          </span>
          {!c.passed ? <code className="code">{c.code}</code> : null}
        </li>
      ))}
    </ol>
  );
}

/**
 * RFC-079: release preflights — recorded rehearsals of the gate. A
 * preflight shows what would block this release right now; it
 * authorizes nothing and changes nothing. A record whose evaluated
 * snapshot no longer matches the action's state shows as expired.
 */
function PreflightPanel({ data }: { data: ActionDetail }): React.JSX.Element {
  const { t } = useLang();
  const { action } = data;
  const list = useLoad(() => get<{ preflights: ReleasePreflight[] }>(`/api/actions/${action.id}/preflights`), [action.id]);
  const run = useAction();
  const mayRun = action.status === "draft" || action.status === "submitted";
  const runPreflight = async () => {
    const res = await run.run(() => post<{ preflight: ReleasePreflight }>(`/api/actions/${action.id}/preflights`, {}), t("action.preflightRecorded"));
    if (res) list.reload();
  };
  const preflights = list.data?.preflights ?? [];
  return (
    <section className="side-section">
      <h3>{t("action.preflightTitle")}</h3>
      <p className="muted small">{t("action.preflightNote")}</p>
      {mayRun ? (
        <div className="button-row">
          <button type="button" disabled={run.busy} onClick={runPreflight}>
            {run.busy ? t("action.runningPreflight") : t("action.runPreflight")}
          </button>
        </div>
      ) : null}
      <Notice notice={run.notice} />
      {list.error ? (
        <LoadError error={list.error} onRetry={list.reload} />
      ) : preflights.length === 0 ? (
        <p className="muted small">{t("action.preflightNone")}</p>
      ) : (
        <ul className="decisions">
          {preflights.map((p) => (
            <li key={p.preflightId}>
              <span className={`verdict verdict-${p.state === "current" ? "pass" : "block"}`}>
                {p.state === "current" ? t("action.preflightCurrent") : t("action.preflightExpired")}
              </span>
              <span>
                {p.predictedDecision === "PERMIT" ? t("action.preflightNoBlockers") : t("action.preflightWouldBlock")}
                <span className="muted small"> {when(p.createdAt)}</span>
                {p.predictedBlockers.length > 0 ? (
                  <span className="small">
                    {" "}
                    {t("action.preflightBlockersLabel")}: {p.predictedBlockers.map((b) => reason(b)).join("; ")}
                  </span>
                ) : null}
                <span className="muted small">
                  {" "}
                  {p.checkResults.filter((c) => c.result === "pass").length}/{p.checkResults.length} {t("action.preflightChecksPassed")}
                </span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function ApprovalsPanel({ user, data, reload }: { user: User; data: ActionDetail; reload: () => void }): React.JSX.Element {
  const { t } = useLang();
  const { action } = data;
  const decide = useAction();
  const revoke = useAction();
  const [rationale, setRationale] = useState("");
  const mayDecide = user.permissions.includes("actions.approve") && action.status === "submitted" && action.proposedBy !== user.id;
  const already = data.approvals.some((a) => a.reviewerId === user.id && a.actionRevision === action.revision && !a.revocation);
  const now = new Date().toISOString();
  return (
    <section className="side-section">
      <h3>{t("action.approvals")}</h3>
      {data.approvals.length === 0 ? <p className="muted small">{t("action.noneRecorded")}</p> : null}
      <ul className="decisions">
        {data.approvals.map((a) => {
          // A rejection never expires: it stands until its author withdraws it or the action gets a new revision.
          const state = a.revocation ? t("action.stateWithdrawn") : a.actionRevision !== action.revision ? t("action.stateForRevision", { rev: String(a.actionRevision) }) : a.decision !== "approve" ? t("action.stateRejected") : a.expiresAt <= now ? t("action.stateExpired") : t("action.stateApproved");
          const good = state === "Approved";
          return (
            <li key={a.id}>
              <span className={`verdict verdict-${good ? "pass" : "block"}`}>{state}</span>
              <span>
                {a.reviewerName}: “{a.rationale}”
                <span className="muted small"> {when(a.createdAt)}{a.decision === "approve" ? t("action.validUntil", { when: when(a.expiresAt) }) : t("action.standsUntil")}</span>
              </span>
              {a.reviewerId === user.id && !a.revocation && !SETTLED.has(action.status) ? (
                <button
                  type="button"
                  className="link"
                  disabled={revoke.busy}
                  onClick={() => {
                    const why = window.prompt(t("action.promptWithdrawDecision"));
                    if (why) revoke.run(() => post(`/api/approvals/${a.id}/revoke`, { reason: why }), t("action.decisionWithdrawn")).then((r) => r && reload());
                  }}
                >
                  {t("action.withdrawDecision")}
                </button>
              ) : null}
            </li>
          );
        })}
      </ul>
      <Notice notice={revoke.notice} />
      {mayDecide && !already ? (
        <div className="decide">
          <Field label={t("action.yourReasoning")} id="ap-rationale" hint={t("action.reasoningHint", { rev: String(action.revision) })}>
            <textarea id="ap-rationale" rows={3} value={rationale} onChange={(e) => setRationale(e.target.value)} />
          </Field>
          <div className="button-row">
            <button
              type="button"
              className="primary"
              disabled={decide.busy || rationale.trim().length < 3}
              onClick={() => decide.run(() => post(`/api/actions/${action.id}/approvals`, { expectedRevision: action.revision, decision: "approve", rationale }), t("action.approved")).then((r) => r && reload())}
            >
              {t("action.approve")}
            </button>
            <button
              type="button"
              className="danger"
              disabled={decide.busy || rationale.trim().length < 3}
              onClick={() => decide.run(() => post(`/api/actions/${action.id}/approvals`, { expectedRevision: action.revision, decision: "reject", rationale }), t("action.rejected")).then((r) => r && reload())}
            >
              {t("action.reject")}
            </button>
          </div>
        </div>
      ) : null}
      {action.proposedBy === user.id && user.permissions.includes("actions.approve") ? <p className="muted small">{t("action.proposerNote")}</p> : null}
      <Notice notice={decide.notice} />
    </section>
  );
}

function RedactionPanel({ user, data, reload }: { user: User; data: ActionDetail; reload: () => void }): React.JSX.Element {
  const { t } = useLang();
  const { action, findings } = data;
  const [ack, setAck] = useState<string[]>([]);
  const [notes, setNotes] = useState("");
  const rec = useAction();
  const mayReview = user.permissions.includes("redaction.review") && (action.status === "draft" || action.status === "submitted") && action.proposedBy !== user.id;
  const current = data.redactionReviews.filter((r) => r.actionRevision === action.revision);
  const blocking = findings.filter((f) => f.blocking);
  return (
    <section className="side-section">
      <h3>{t("action.redactionReview")}</h3>
      <p className="small">
        {findings.length === 0 ? t("action.scanNone") : t("action.scanFlagged", { count: String(findings.length), blocking: blocking.length ? t("action.scanBlocking", { count: String(blocking.length) }) : "" })} {t("action.scanNet")}
      </p>
      {current.map((r) => (
        <p key={r.id} className="small">
          <span className={`verdict verdict-${r.decision === "cleared" ? "pass" : "block"}`}>{r.decision === "cleared" ? t("action.cleared") : t("action.changesRequired")}</span> {when(r.createdAt)} {r.notes ? `“${r.notes}”` : ""}
        </p>
      ))}
      {mayReview ? (
        <div className="decide">
          {findings.map((f) => (
            <label key={f.fingerprint} className="check">
              <input type="checkbox" disabled={f.blocking} checked={ack.includes(f.fingerprint)} onChange={() => setAck(ack.includes(f.fingerprint) ? ack.filter((x) => x !== f.fingerprint) : [...ack, f.fingerprint])} />
              {findingLabel(f.category)}: “{(data.content ?? "").slice(f.start, f.end)}” {f.blocking ? t("action.findingMustRedact") : t("action.findingIntended")}
            </label>
          ))}
          <Field label={t("action.notes")} id="rr-notes">
            <input id="rr-notes" value={notes} onChange={(e) => setNotes(e.target.value)} />
          </Field>
          <div className="button-row">
            <button
              type="button"
              className="primary"
              disabled={rec.busy || blocking.length > 0}
              onClick={() =>
                rec.run(() => post(`/api/actions/${action.id}/redaction-reviews`, { expectedRevision: action.revision, decision: "cleared", acknowledgedFingerprints: ack, notes }), t("action.redactionRecorded")).then((r) => r && reload())
              }
            >
              {t("action.clearRelease")}
            </button>
            <button
              type="button"
              disabled={rec.busy}
              onClick={() =>
                rec.run(() => post(`/api/actions/${action.id}/redaction-reviews`, { expectedRevision: action.revision, decision: "changes_required", acknowledgedFingerprints: [], notes }), t("action.changesRequested")).then((r) => r && reload())
              }
            >
              {t("action.requestChanges")}
            </button>
          </div>
        </div>
      ) : null}
      <Notice notice={rec.notice} />
    </section>
  );
}

// Final states: nothing about the release can change any more, so withdrawing a decision would do nothing.
const SETTLED: ReadonlySet<string> = new Set(["delivered", "halted", "failed", "cancelled"]);

function ReleasePanel({ user, data, reload }: { user: User; data: ActionDetail; reload: () => void }): React.JSX.Element {
  const { t } = useLang();
  const { action } = data;
  const settled = action.status !== "draft" && action.status !== "submitted";
  const preview = useLoad(
    () => (settled ? Promise.resolve(null) : get<GateResult>(`/api/actions/${action.id}/gate-preview`)),
    [action.id, action.revision, action.status, data.approvals.length, data.redactionReviews.length],
  );
  const [result, setResult] = useState<GateResult | null>(null);
  const exec = useAction();
  const sched = useAction();
  const [runAt, setRunAt] = useState("");
  const mayExecute = user.permissions.includes("actions.execute") && action.status === "submitted";
  const mayAdminExecute = user.permissions.includes("admin.execute") && action.status === "submitted";
  const release = async () => {
    const res = await exec.run(() => execute<GateResult>(`/api/actions/${action.id}/execute`));
    if (res) {
      setResult(res);
      reload();
      preview.reload();
    }
  };
  const releaseAsAdmin = async () => {
    const res = await exec.run(() => execute<GateResult>(`/api/admin/actions/${action.id}/execute`));
    if (res) {
      setResult(res);
      reload();
      preview.reload();
    }
  };

  if (settled) {
    // Show the outcome and the recorded decision that authorized it, never a new preview.
    const settledText: Record<string, [string, string]> = {
      executed: ["pass", t("action.settledExecuted")],
      delivered: ["pass", t("action.settledDelivered")],
      halted: ["block", t("action.settledHalted")],
      failed: ["block", t("action.settledFailed")],
      cancelled: ["block", t("action.settledCancelled")],
    };
    const [tone, headline] = settledText[action.status] ?? ["block", action.status];
    const authorizing = data.evaluations.find((e) => e.phase === "execute" && e.decision === "PERMIT");
    return (
      <section className="release">
        <h2>{t("action.release")}</h2>
        <p className={`decision decision-${tone}`}>{headline}</p>
        {authorizing ? (
          <>
            <GateChecklist result={authorizing} />
            <p className="muted small">{t("action.authorizingNote", { when: when(authorizing.evaluatedAt) })}</p>
          </>
        ) : null}
      </section>
    );
  }

  const shown = result ?? preview.data;
  return (
    <section className="release">
      <h2>{t("action.release")}</h2>
      {action.status === "draft" ? <p className="small">{t("action.draftNote")}</p> : null}
      {shown ? (
        <>
          <p className={shown.decision === "PERMIT" ? "decision decision-pass" : "decision decision-block"} aria-live="polite">
            {result
              ? result.decision === "PERMIT"
                ? t("action.releasedHeadline")
                : t("action.notReleasedHeadline")
              : shown.decision === "PERMIT"
                ? t("action.everyCondition")
                : t("action.notReleasable")}
          </p>
          <GateChecklist result={shown} />
          {!result ? <p className="muted small">{t("action.previewNote")}</p> : null}
        </>
      ) : preview.error ? (
        <LoadError error={preview.error} onRetry={preview.reload} />
      ) : (
        <p className="muted">{t("action.checking")}</p>
      )}
      {mayExecute ? (
        <div className="button-row">
          <button type="button" className="primary release-button" disabled={exec.busy} onClick={release}>
            {exec.busy ? t("action.releasing") : t("action.releaseTo", { name: action.recipient.name })}
          </button>
        </div>
      ) : null}
      {mayAdminExecute ? (
        <div className="button-row">
          <button type="button" className="release-button" disabled={exec.busy} onClick={releaseAsAdmin}>
            {exec.busy ? t("action.releasing") : t("action.executeAdmin")}
          </button>
          <span className="small muted">{t("action.adminNote")}</span>
        </div>
      ) : null}
      <Notice notice={exec.notice} />
      {mayExecute || (user.permissions.includes("jobs.schedule") && action.status === "draft") ? (
        <details className="schedule">
          <summary>{t("action.scheduleInstead")}</summary>
          <p className="small">{t("action.scheduleNote")}</p>
          <div className="inline-form">
            <input type="datetime-local" aria-label={t("action.releaseTime")} value={runAt} onChange={(e) => setRunAt(e.target.value)} />
            <button type="button" disabled={sched.busy || !runAt} onClick={() => sched.run(() => post(`/api/actions/${action.id}/schedule`, { runAt: new Date(runAt).toISOString() }), t("action.scheduled")).then((r) => r && reload())}>
              {t("action.scheduleRelease")}
            </button>
          </div>
          <Notice notice={sched.notice} />
        </details>
      ) : null}
    </section>
  );
}

/** Single-evaluation detail (GET /api/evaluations/:evaluationId): the stored envelope and its signature check. */
function EvaluationDetails({ evaluationId }: { evaluationId: string }): React.JSX.Element {
  const { t } = useLang();
  const [open, setOpen] = useState(false);
  const detail = useLoad(
    () => (open ? get<{ envelope: { payload: { decision: string } }; envelopeHash: string; signatureCheck: { valid: boolean; reason: string } }>(`/api/evaluations/${evaluationId}`) : Promise.resolve(null)),
    [open, evaluationId],
  );
  return (
    <span>
      <button type="button" className="link" onClick={() => setOpen(!open)} aria-expanded={open}>
        {open ? t("common.hideDetails") : t("common.details")}
      </button>
      {open ? (
        <span className="small">
          {detail.loading ? (
            ` ${t("common.loading")}`
          ) : detail.error ? (
            ` ${errorText(detail.error)}`
          ) : detail.data ? (
            <>
              {" "}
              {t("action.storedHash")} <Hash value={detail.data.envelopeHash} />; {t("action.signatureCheck")} {detail.data.signatureCheck.valid ? t("action.signatureValid") : t("action.signatureInvalid", { reason: detail.data.signatureCheck.reason })}.
            </>
          ) : null}
        </span>
      ) : null}
    </span>
  );
}

function OutcomePanel({ user, data }: { user: User; data: ActionDetail }): React.JSX.Element | null {
  const { t } = useLang();
  const replay = useAction();
  const { receipt, execution, outbox } = data;
  if (!execution && data.evaluations.length === 0) return null;
  return (
    <section className="side-section">
      <h3>{t("action.whatHappened")}</h3>
      {execution && !receipt ? (
        <p className="small">
          {t("action.waitingSend", { when: when(execution.created_at), attempt: outbox?.attempts ? t("action.waitingAttempt", { n: String(outbox.attempts), error: outbox.last_error ? t("action.waitingLastError", { error: outbox.last_error }) : "" }) : "" })}
        </p>
      ) : null}
      {receipt ? (
        <div className="receipt">
          <p>
            <span className={`verdict verdict-${receipt.payload.outcome === "DELIVERED" ? "pass" : "block"}`}>{receipt.payload.outcome === "DELIVERED" ? t("action.deliveredOutcome") : receipt.payload.outcome === "HALTED" ? t("action.haltedOutcome") : t("action.notConfirmedOutcome")}</span>{" "}
            {receipt.payload.outcome === "HALTED"
              ? reason(receipt.payload.outcomeDetail.code)
              : receipt.payload.outcome === "FAILED"
                ? t("action.lastErrorAttempts", { code: receipt.payload.outcomeDetail.code, n: String(receipt.payload.outcomeDetail.attempts) })
                : t("action.deliveredTo", { name: receipt.payload.recipient.name, when: when(receipt.payload.completedAt) })}
          </p>
          {receipt.payload.outcomeDetail.reasons.length ? (
            <ul className="small">
              {receipt.payload.outcomeDetail.reasons.map((r) => (
                <li key={r}>{reason(r)}</li>
              ))}
            </ul>
          ) : null}
          <p className="small muted">
            {t("action.signedReceipt")} <Hash value={receipt.envelopeHash} /> {t("action.byKey")} <Hash value={receipt.signature.keyId} length={20} />
          </p>
        </div>
      ) : null}
      <h4>{t("action.recordedDecisions")}</h4>
      <ul className="decisions">
        {data.evaluations.map((e) => (
          <li key={e.evaluationId}>
            <span className={`verdict verdict-${e.decision === "PERMIT" ? "pass" : "block"}`}>{e.decision === "PERMIT" ? t("matter.permitted") : t("matter.denied")}</span>
            <span className="small">
              {e.phase === "dispatch" ? t("action.recheckBeforeSending") : t("action.releaseRequest", { origin: originLabel(e.origin) })}, {when(e.evaluatedAt)}
              {e.reasons.length ? `: ${e.reasons.map(reason).join(" ")}` : ""}
            </span>
            {user.permissions.includes("replay.run") ? (
              <button
                type="button"
                className="link"
                disabled={replay.busy}
                onClick={() => replay.run(() => post<{ envelope: { payload: { matches: boolean } } }>(`/api/evaluations/${e.evaluationId}/replay`, {}), (r) => (r.envelope.payload.matches ? t("action.replayMatched") : t("action.replayMismatch")))}
              >
                {t("action.replay")}
              </button>
            ) : null}
            <EvaluationDetails evaluationId={e.evaluationId} />
          </li>
        ))}
      </ul>
      <Notice notice={replay.notice} />
    </section>
  );
}

function DraftEditor({ data, reload }: { data: ActionDetail; reload: () => void }): React.JSX.Element {
  const { t } = useLang();
  const { action } = data;
  const [content, setContent] = useState(data.content ?? "");
  const [selected, setSelected] = useState<string[]>([]);
  const save = useAction();
  const flow = useAction();
  useEffect(() => setContent(data.content ?? ""), [data.content]);
  const toggle = (fp: string): void => setSelected(selected.includes(fp) ? selected.filter((x) => x !== fp) : [...selected, fp]);
  return (
    <div className="draft-tools">
      <DocumentView content={data.content ?? ""} findings={data.findings} selected={selected} onToggle={toggle} />
      {data.findings.length ? (
        <div className="button-row">
          <span className="small">{t("action.selectRedact")}</span>
          <button type="button" disabled={save.busy || selected.length === 0} onClick={() => save.run(() => post(`/api/actions/${action.id}/apply-redactions`, { expectedRevision: action.revision, fingerprints: selected }), t("action.redacted")).then((r) => r && (setSelected([]), reload()))}>
            {t("action.redactSelected", { count: String(selected.length) })}
          </button>
        </div>
      ) : null}
      <details>
        <summary>{t("action.editText")}</summary>
        <textarea className="document-input" rows={12} value={content} onChange={(e) => setContent(e.target.value)} aria-label={t("action.documentText")} />
        <div className="button-row">
          <button type="button" disabled={save.busy || content === data.content} onClick={() => save.run(() => patch(`/api/actions/${action.id}`, { content, expectedRevision: action.revision }), t("action.savedRevision")).then((r) => r && reload())}>
            {t("matter.saveChanges")}
          </button>
        </div>
      </details>
      <Notice notice={save.notice} />
      <div className="button-row">
        <button type="button" className="primary" disabled={flow.busy} onClick={() => flow.run(() => post(`/api/actions/${action.id}/submit`, { expectedRevision: action.revision }), t("action.submitted")).then((r) => r && reload())}>
          {t("action.submitApproval")}
        </button>
      </div>
      <Notice notice={flow.notice} />
    </div>
  );
}

export function ActionPage({ user, matterId, actionId }: { user: User; matterId: string; actionId: string }): React.JSX.Element {
  const { t } = useLang();
  const { data, error, reload } = useLoad(() => get<ActionDetail>(`/api/actions/${actionId}`), [actionId]);
  const flow = useAction();
  // While a released action is waiting to be sent, refresh until the outcome is recorded.
  useEffect(() => {
    if (data?.action.status !== "executed") return undefined;
    const t = setInterval(reload, 1500);
    return () => clearInterval(t);
  }, [data?.action.status, reload]);
  if (error) return <LoadError error={error} onRetry={reload} />;
  if (!data) return <p className="muted">{t("action.loading")}</p>;
  const { action } = data;
  const isProposer = action.proposedBy === user.id;
  const editable = isProposer && action.status === "draft" && user.permissions.includes("actions.update");
  return (
    <section>
      <p className="crumbs">
        <a href="#/matters">{t("nav.matters")}</a> / <a href={`#/matters/${matterId}`}>{t("action.matterCrumb")}</a> / {t("action.actionCrumb")}
      </p>
      <div className="action-head">
        <h1 className="doc-title">{action.title}</h1>
        <div className="matter-meta">
          <Status value={action.status} />
          <span>{actionLabel(action.type)}</span>
          <span>
            {t("action.toRecipient", { name: action.recipient.name, address: action.recipient.address })}
          </span>
          <span>{t("action.revisionWord", { rev: String(action.revision) })}</span>
          <span>
            {t("action.contentWord")} <Hash value={action.payloadHash} />
          </span>
        </div>
      </div>
      <div className="action-layout">
        <div className="action-main">
          {editable ? <DraftEditor data={data} reload={reload} /> : <DocumentView content={data.content ?? ""} findings={data.findings} />}
          {isProposer && action.status === "submitted" ? (
            <div className="button-row">
              <button type="button" disabled={flow.busy} onClick={() => flow.run(() => post(`/api/actions/${action.id}/withdraw`, {}), t("action.withdrawn")).then((r) => r && reload())}>
                {t("action.withdrawEdit")}
              </button>
            </div>
          ) : null}
          {(isProposer || user.roles.includes("reviewer")) && (action.status === "draft" || action.status === "submitted") ? (
            <div className="button-row">
              <button
                type="button"
                className="link danger-link"
                disabled={flow.busy}
                onClick={() => {
                  const why = window.prompt(t("action.promptCancel"));
                  if (why) flow.run(() => post(`/api/actions/${action.id}/cancel`, { reason: why }), t("action.cancelled")).then((r) => r && reload());
                }}
              >
                {t("action.cancelAction")}
              </button>
            </div>
          ) : null}
          <Notice notice={flow.notice} />
          <details className="revisions">
            <summary>{t("action.revisionHistory", { count: String(data.revisions.length) })}</summary>
            <ol>
              {data.revisions.map((r) => (
                <li key={r.revision}>
                  {t("action.revisionLine", { rev: String(r.revision), change: r.change.replaceAll("_", " "), when: when(r.createdAt) })} <Hash value={r.payloadHash} />
                </li>
              ))}
            </ol>
          </details>
        </div>
        <aside className="action-side">
          <ReleasePanel user={user} data={data} reload={reload} />
          <PreflightPanel data={data} />
          <ApprovalsPanel user={user} data={data} reload={reload} />
          <RedactionPanel user={user} data={data} reload={reload} />
          <OutcomePanel user={user} data={data} />
        </aside>
      </div>
    </section>
  );
}
