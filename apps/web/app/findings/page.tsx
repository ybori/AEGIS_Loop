"use client";
// 見つかった問題（AL-017 / AL-046 / AL-047）。
// 操作者表示では、判断（確認済み・誤検出・リスク受容）と、確認済みの問題からの修正の流れ
// （下書き → 送信の確認 → 差分の承認 → 隔離した環境で確かめる）を画面から進められる。
// 読者表示では操作を出さず、操作者への依頼だけを示す。
import Link from "next/link";
import { Suspense, useState } from "react";
import { useSearchParams } from "next/navigation";
import { api, ApiError } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import {
  SEVERITY_LABEL,
  sourceLabel,
  type Finding,
  type FindingList,
  type Project,
  type ProjectList,
  type VerificationDetail,
  type VerifyOut,
} from "@/lib/types";
import {
  DECISION_HINT,
  DECISION_LABEL,
  FINDING_STATUS_LABEL,
  allowedDecisions,
  decisionError,
  type Decision,
  type PlainError,
} from "@/lib/actionTexts";
import { Loading, ErrorBox, Empty } from "@/components/States";
import { useViewer } from "@/lib/viewer";
import {
  ApproveStep,
  CreateRepairStep,
  ErrorNotice,
  ProposalView,
  PublishNote,
  VerifyStep,
  type SentRepair,
} from "@/components/RepairSteps";
import { VerificationView } from "@/components/Verification";

function FindingsInner() {
  const params = useSearchParams();
  const [project, setProject] = useState<string | null>(params.get("project"));
  const projects = useApi<ProjectList>(() => api.get("/api/v1/projects"));
  const current = project ?? projects.data?.items[0]?.id ?? null;
  const currentProject = projects.data?.items.find((p) => p.id === current) ?? null;
  const findings = useApi<FindingList>(
    () => (current ? api.get(`/api/v1/projects/${current}/findings`) : Promise.resolve({ items: [], next_cursor: null })),
    [current],
  );
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const selected = findings.data?.items.find((f) => f.id === selectedId) ?? null;

  return (
    <main className="wrap" style={{ display: "flex", flexWrap: "wrap", gap: 24, alignItems: "flex-start", maxWidth: 1180 }}>
      <section style={{ flex: "1 1 360px", minWidth: 0, display: "flex", flexDirection: "column", gap: 12 }}>
        <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
          <h1 style={{ fontSize: 22, margin: 0 }}>見つかった問題</h1>
          {projects.data && projects.data.items.length > 0 && (
            <select aria-label="プロジェクト" value={current ?? ""} onChange={(e) => { setProject(e.target.value); setSelectedId(null); }}>
              {projects.data.items.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          )}
        </div>
        {findings.loading && !findings.data && <Loading />}
        {findings.error && <ErrorBox message={findings.error} />}
        {findings.data && findings.data.items.length === 0 && <Empty>このプロジェクトでは、まだ指摘が記録されていません。</Empty>}
        {findings.data?.items.map((f) => (
          <button key={f.id} onClick={() => setSelectedId(f.id)} className="card" aria-current={selectedId === f.id ? "true" : undefined}
            style={{ textAlign: "left", cursor: "pointer", font: "inherit", color: "inherit", border: selectedId === f.id ? "2px solid var(--accent)" : "1px solid var(--border)", display: "flex", flexDirection: "column", gap: 4 }}>
            <span style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              <span className={`chip sev-${f.severity}`}>{SEVERITY_LABEL[f.severity] ?? f.severity}</span>
              <span className="chip" style={{ background: "#f1f1ee", color: "#3d4047" }}>{f.category_label}</span>
              <SourceBadge f={f} />
            </span>
            <strong>{f.headline}</strong>
            <span className="muted" style={{ fontSize: 13 }}>{FINDING_STATUS_LABEL[f.status] ?? f.status}</span>
          </button>
        ))}
      </section>
      {selected && <Detail key={selected.id} finding={selected} project={currentProject} onChanged={findings.reload} />}
    </main>
  );
}

function SourceBadge({ f }: { f: Finding }) {
  const external = f.source === "external";
  return (
    <span className={`chip ${external ? "src-external" : "src-aegis"}`} title={external ? "外部の検査ツールや人のレビューから取り込んだ指摘" : "AEGIS の固定検査で見つけた指摘"}>
      <span className="visually-hidden">見つけたところ: </span>{sourceLabel(f)}
    </span>
  );
}

function tomorrow(): string {
  const d = new Date(Date.now() + 24 * 60 * 60 * 1000);
  return d.toISOString().slice(0, 10);
}

function Detail({ finding, project, onChanged }: { finding: Finding; project: Project | null; onChanged: () => void }) {
  const { viewer } = useViewer();
  const options = allowedDecisions(finding.status);
  const [choice, setChoice] = useState<Decision | null>(null);
  const decision: Decision | null = choice && options.includes(choice) ? choice : (options[0] ?? null);
  const [reason, setReason] = useState("");
  const [expiry, setExpiry] = useState("");
  const [error, setError] = useState<PlainError | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const needsExpiry = decision === "accepted_risk";
  const canSave = decision !== null && reason.trim() !== "" && (!needsExpiry || expiry !== "") && !busy;

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!canSave || decision === null) return;
    setBusy(true);
    setError(null);
    setSaved(null);
    try {
      const body: Record<string, unknown> = { decision, reason: reason.trim() };
      // 期限は、選んだ日の終わり（利用者の時刻）を UTC にして送る
      if (needsExpiry) body.expiry = new Date(`${expiry}T23:59:59`).toISOString();
      const updated = await api.patch<Finding>(`/api/v1/findings/${finding.id}`, body);
      setSaved(`判断を保存しました: ${FINDING_STATUS_LABEL[updated.status] ?? updated.status}`);
      setReason("");
      setExpiry("");
      setChoice(null);
      onChanged();
    } catch (err) {
      setError(decisionError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <aside className="card" style={{ flex: "999 1 520px", minWidth: 0, display: "flex", flexDirection: "column", gap: 14 }} aria-label="指摘の詳細">
      <h2 style={{ margin: 0, fontSize: 18 }}>{finding.headline}</h2>
      <p style={{ margin: 0 }}><SourceBadge f={finding} /></p>
      <p style={{ margin: 0 }}>いまの状態: <strong>{FINDING_STATUS_LABEL[finding.status] ?? finding.status}</strong></p>
      <p className="muted" style={{ margin: 0, fontSize: 14 }}>分類: {finding.category_label} / 深刻度: {SEVERITY_LABEL[finding.severity] ?? finding.severity}</p>
      {finding.decision_reason && <p className="muted" style={{ margin: 0, fontSize: 14 }}>前回の判断の理由: {finding.decision_reason}</p>}
      {viewer === "reader" ? (
        <div className="card" style={{ background: "var(--bg)" }}>
          <h3 style={{ margin: 0, fontSize: 15 }}>操作者に依頼すること</h3>
          <p style={{ margin: "6px 0 0", fontSize: 14 }}>この問題の対応可否を判断し、必要なら修正を依頼してください。</p>
        </div>
      ) : (
        <>
          {options.length > 0 && (
            <form onSubmit={save}>
              <fieldset style={{ border: "1px solid var(--border)", borderRadius: 8, display: "flex", flexDirection: "column", gap: 10, margin: 0, minWidth: 0 }}>
                <legend style={{ fontWeight: 600 }}>あなたの判断</legend>
                {options.map((v) => (
                  <label key={v} style={{ display: "flex", gap: 8, alignItems: "flex-start" }}>
                    <input type="radio" name="decision" checked={decision === v} onChange={() => setChoice(v)} disabled={busy} style={{ marginTop: 6 }} />
                    <span><strong>{DECISION_LABEL[v]}</strong><br /><span className="hint">{DECISION_HINT[v]}</span></span>
                  </label>
                ))}
                <label className="field">理由（必須）
                  <textarea rows={2} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} disabled={busy} />
                </label>
                {needsExpiry && (
                  <label className="field">いつまで受け入れるか（必須）
                    <input type="date" min={tomorrow()} value={expiry} onChange={(e) => setExpiry(e.target.value)} disabled={busy} />
                  </label>
                )}
                {error && <ErrorNotice err={error} />}
                <button className="btn" disabled={!canSave} style={{ alignSelf: "flex-start" }}>{busy ? "保存しています…" : "判断を保存"}</button>
              </fieldset>
            </form>
          )}
          {saved && <p role="status" className="notice notice-ok">{saved}</p>}
          {finding.status === "confirmed" ? (
            <RepairFlow finding={finding} project={project} />
          ) : (
            <p className="hint">「確認済みにする」で保存すると、この問題の修正案を AI に頼めるようになります。</p>
          )}
        </>
      )}
    </aside>
  );
}

// 確認済みの問題からの修正の流れ。状態はこの画面の中だけで持つ（AI の修正案はサーバーに保存されない）。
function RepairFlow({ finding, project }: { finding: Finding; project: Project | null }) {
  const [sent, setSent] = useState<SentRepair | null>(null);
  const [approved, setApproved] = useState(false);
  const [verifyError, setVerifyError] = useState<PlainError | null>(null);
  const [verification, setVerification] = useState<VerificationDetail | null>(null);
  const [finished, setFinished] = useState(false);

  async function onVerified(r: VerifyOut | null, err: PlainError | null, retryable: boolean) {
    setVerifyError(err);
    if (r === null) {
      // 承認済みのまま（始められなかった）なら、もう一度押せる。それ以外は確認の画面で状態を見る
      if (!retryable) setFinished(true);
      return;
    }
    setFinished(true);
    try {
      setVerification(await api.get<VerificationDetail>(`/api/v1/repairs/${r.id}/verification`));
    } catch (e) {
      if (!(e instanceof ApiError)) throw e;
    }
  }

  const repairsLink = sent ? `/repairs?project=${finding.project_id}&id=${sent.repairId}` : `/repairs?project=${finding.project_id}`;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14, minWidth: 0 }}>
      {sent === null ? (
        <CreateRepairStep findingId={finding.id} registeredSha={project?.registered_commit_sha ?? null} onSent={setSent} />
      ) : (
        <>
          <p className="notice notice-ok" role="status">確認した内容を送り、修正案を受け取りました。</p>
          <ProposalView sent={sent} />
          {!approved ? (
            <ApproveStep repairId={sent.repairId} initialDiff={sent.candidateDiff} initialBaseSha={sent.baseSha} onApproved={() => setApproved(true)} />
          ) : (
            <p className="notice notice-ok" role="status">差分を承認しました。まだ取り込んではいません。</p>
          )}
          {approved && !finished && <VerifyStep repairId={sent.repairId} onFinished={onVerified} />}
          {verifyError && <ErrorNotice err={verifyError} />}
          {verification && (
            <section className="step" aria-label="確認の結果" style={{ gap: 18 }}>
              <VerificationView v={verification} />
            </section>
          )}
          {finished && (
            <p style={{ margin: 0 }}>
              この修正の記録は <Link href={repairsLink}>修正の確認</Link> でいつでも見られます。
            </p>
          )}
        </>
      )}
      <PublishNote />
    </div>
  );
}

export default function Findings() {
  return (
    <Suspense fallback={<main className="wrap"><p className="muted">読み込み中…</p></main>}>
      <FindingsInner />
    </Suspense>
  );
}
