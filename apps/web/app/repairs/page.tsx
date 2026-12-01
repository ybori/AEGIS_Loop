"use client";
// 修正の確認（AL-046 / ADR-020「修正の確認に重心」、ADR-011 の 4 層）。
// 1 いま何が起きているか（見出し＋リード）→ 2 次にやること → 3 システムがやったこと → 4 詳細（既定で閉じる）。
// 「確かめられなかった」は成功と見分けがつくよう、色・枠・記号・文言を分ける。
// 説明文はサーバーの固定文（config/explanations/verification-reasons.json）を表示し、ここで作らない。
// AL-047: 操作者表示では、承認待ちの修正の差分の承認と、承認済みの修正の確認を画面から起動できる。
// 公開（ブランチ・PR）は画面からは行わない。
import { Suspense, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { api, ApiError } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import {
  REPAIR_STATUS_LABEL,
  type Project,
  type ProjectList,
  type RepairList,
  type RepairSummary,
  type VerificationDetail,
  type VerifyOut,
} from "@/lib/types";
import type { PlainError } from "@/lib/actionTexts";
import { Loading, ErrorBox, Empty } from "@/components/States";
import { useViewer } from "@/lib/viewer";
import { ResultBadge, SourceChip, VerificationView } from "@/components/Verification";
import { ApproveStep, ErrorNotice, PublishNote, VerifyStep } from "@/components/RepairSteps";

function RepairsInner() {
  const params = useSearchParams();
  const router = useRouter();
  const [project, setProject] = useState<string | null>(params.get("project"));
  const selectedId = params.get("id");
  const projects = useApi<ProjectList>(() => api.get("/api/v1/projects"));
  const current = project ?? projects.data?.items[0]?.id ?? null;
  const repairs = useApi<RepairList>(
    () => (current ? api.get(`/api/v1/projects/${current}/repairs`) : Promise.resolve({ items: [], next_cursor: null })),
    [current],
  );
  const selected = repairs.data?.items.find((r) => r.id === selectedId) ?? null;
  const currentProject = projects.data?.items.find((p) => p.id === current) ?? null;

  function select(r: RepairSummary) {
    const q = new URLSearchParams();
    if (current) q.set("project", current);
    q.set("id", r.id);
    router.replace(`/repairs?${q.toString()}`, { scroll: false });
  }

  return (
    <main className="wrap" style={{ display: "flex", flexWrap: "wrap", gap: 24, alignItems: "flex-start", maxWidth: 1180 }}>
      <section style={{ flex: "1 1 360px", minWidth: 0, display: "flex", flexDirection: "column", gap: 12 }} aria-labelledby="repairs-title">
        <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
          <h1 id="repairs-title" style={{ fontSize: 22, margin: 0 }}>修正の確認</h1>
          {projects.data && projects.data.items.length > 0 && (
            <select aria-label="プロジェクト" value={current ?? ""} onChange={(e) => { setProject(e.target.value); router.replace(`/repairs?project=${e.target.value}`); }}>
              {projects.data.items.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          )}
        </div>
        <p className="hint">
          修正が本当に効いたかを、隔離したコピーで修正前と修正後を比べて確かめた結果です。選ぶと説明が開きます。
        </p>
        {(repairs.loading || projects.loading) && !repairs.data && <Loading />}
        {repairs.error && <ErrorBox message={repairs.error} />}
        {repairs.data && repairs.data.items.length === 0 && <Empty>このプロジェクトには、まだ修正がありません。</Empty>}
        <ul style={{ listStyle: "none", margin: 0, padding: 0, display: "flex", flexDirection: "column", gap: 10 }}>
          {repairs.data?.items.map((r) => (
            <li key={r.id}>
              <button onClick={() => select(r)} className="card" aria-current={selectedId === r.id ? "true" : undefined}
                style={{ width: "100%", textAlign: "left", cursor: "pointer", font: "inherit", color: "inherit", border: selectedId === r.id ? "2px solid var(--accent)" : "1px solid var(--border)", display: "flex", flexDirection: "column", gap: 6 }}>
                <span style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  <ResultBadge result={r.verification_result} />
                  <SourceChip f={r.finding} />
                </span>
                <strong>{r.finding.headline}</strong>
                <span className="muted" style={{ fontSize: 13 }}>
                  {r.finding.category_label} ・ {REPAIR_STATUS_LABEL[r.status] ?? r.status} ・ {r.created_at.slice(0, 10)}
                </span>
              </button>
            </li>
          ))}
        </ul>
      </section>
      {selectedId && (
        <VerificationPanel key={selectedId} repairId={selectedId} summary={selected} project={currentProject} onChanged={repairs.reload} />
      )}
    </main>
  );
}

function VerificationPanel({
  repairId,
  summary,
  project,
  onChanged,
}: {
  repairId: string;
  summary: RepairSummary | null;
  project: Project | null;
  onChanged: () => void;
}) {
  const [verifyError, setVerifyError] = useState<PlainError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const loaded = useApi<VerificationDetail | null>(async () => {
    try {
      return await api.get<VerificationDetail>(`/api/v1/repairs/${repairId}/verification`);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) return null;
      throw e;
    }
  }, [repairId]);

  function afterVerify(r: VerifyOut | null, err: PlainError | null) {
    setVerifyError(err);
    setNotice(r ? "確かめ終わりました。結果を更新しました。" : null);
    onChanged();
    loaded.reload();
  }

  return (
    <aside className="card" style={{ flex: "999 1 520px", minWidth: 0, display: "flex", flexDirection: "column", gap: 18 }} aria-label="確認の結果">
      {loaded.loading && !loaded.data && <Loading />}
      {loaded.error && <ErrorBox message={loaded.error} />}
      {notice && <p role="status" className="notice notice-ok">{notice}</p>}
      {verifyError && <ErrorNotice err={verifyError} />}
      {!loaded.loading && !loaded.error && loaded.data === null && (
        <NotVerified summary={summary} project={project} onChanged={onChanged} onVerified={afterVerify} />
      )}
      {loaded.data && <VerificationView v={loaded.data} />}
      {loaded.data && <PublishNote />}
    </aside>
  );
}

function NotVerified({
  summary,
  project,
  onChanged,
  onVerified,
}: {
  summary: RepairSummary | null;
  project: Project | null;
  onChanged: () => void;
  onVerified: (r: VerifyOut | null, err: PlainError | null) => void;
}) {
  const { viewer } = useViewer();
  const status = summary?.status ?? null;
  const failed = status === "failed";
  return (
    <>
      <section className="card result-unknown" style={{ background: "#f6f6f3", color: "var(--text)", borderColor: "#c9c9c2" }}>
        <p style={{ margin: 0, fontSize: 13, fontWeight: 600 }}>{failed ? "確かめる処理が止まった" : "まだ確かめていない"}</p>
        <h2 style={{ margin: "4px 0 0", fontSize: 20 }}>{failed ? "この修正は、確かめる途中で止まりました" : "この修正は、まだ確かめていません"}</h2>
        <p style={{ margin: "6px 0 0" }}>修正が効いたかどうかは分かっていません。直ったとはみなしていません。</p>
        {status && <p style={{ margin: "6px 0 0", fontSize: 14 }}>いまの段階: <strong>{REPAIR_STATUS_LABEL[status] ?? status}</strong></p>}
      </section>
      <section>
        <h3 style={{ margin: 0, fontSize: 15 }}>次にやること</h3>
        <p style={{ margin: "6px 0 0" }}>{nextText(viewer === "reader", status)}</p>
      </section>
      {viewer === "operator" && summary && status === "awaiting_approval" && (
        <ApproveStep repairId={summary.id} initialDiff="" initialBaseSha={project?.registered_commit_sha ?? ""} onApproved={onChanged} />
      )}
      {viewer === "operator" && summary && status === "approved" && (
        <VerifyStep repairId={summary.id} onFinished={(r, err) => onVerified(r, err)} />
      )}
      {viewer === "operator" && <PublishNote />}
      {summary && (
        <details>
          <summary>詳細（開発者向け）</summary>
          <dl className="kv">
            <dt>repair</dt><dd>{summary.id}</dd>
            <dt>status</dt><dd>{summary.status}</dd>
            <dt>finding</dt><dd>{summary.finding.id}</dd>
          </dl>
        </details>
      )}
    </>
  );
}

function nextText(reader: boolean, status: string | null): string {
  if (reader) return "操作者に、この修正を確かめるよう依頼してください。";
  switch (status) {
    case "draft":
      return "送る前の下書きです。送る内容はサーバーに残していないため、「見つかった問題」でこの問題を選び、修正案を作り直してください。";
    case "awaiting_approval":
      return "下に、承認する差分を入れてください（AI の修正案は、送った直後の画面にだけ表示されます）。全行を読んでから承認すると、隔離したコピーで確かめられるようになります。";
    case "approved":
      return "下のボタンで、隔離したコピーに差分を当てて、修正が効いたかを確かめてください。";
    case "failed":
      return "承認した差分をコピーに当てられなかったなどの理由で止まりました。対象のコミットに合う差分で、修正案を作り直してください。";
    default:
      return "差分を承認したあと、隔離したコピーで確かめる処理を実行すると、ここに結果が出ます。";
  }
}

export default function Repairs() {
  return (
    <Suspense fallback={<main className="wrap"><p className="muted">読み込み中…</p></main>}>
      <RepairsInner />
    </Suspense>
  );
}
