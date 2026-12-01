"use client";
// 修正の確認（AL-046 / ADR-020「修正の確認に重心」、ADR-011 の 4 層）。
// 1 いま何が起きているか（見出し＋リード）→ 2 次にやること → 3 システムがやったこと → 4 詳細（既定で閉じる）。
// 「確かめられなかった」は成功と見分けがつくよう、色・枠・記号・文言を分ける。
// 説明文はサーバーの固定文（config/explanations/verification-reasons.json）を表示し、ここで作らない。
import { Suspense, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { api, ApiError } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import {
  REPAIR_STATUS_LABEL,
  RESULT_LABEL,
  sourceLabel,
  type ProjectList,
  type RepairList,
  type RepairSummary,
  type VerificationDetail,
  type VerificationResultCode,
} from "@/lib/types";
import { Loading, ErrorBox, Empty } from "@/components/States";
import { useViewer } from "@/lib/viewer";

const RESULT_MARK: Record<VerificationResultCode, string> = { pass: "✓", fail: "✕", unknown: "?" };

function ResultBadge({ result }: { result: VerificationResultCode | null }) {
  if (result === null) {
    return <span className="chip" style={{ background: "#f1f1ee", color: "#4a4d55" }}>まだ確かめていない</span>;
  }
  return (
    <span className={`chip result-${result}`}>
      <span aria-hidden="true">{RESULT_MARK[result]} </span>
      {RESULT_LABEL[result]}
    </span>
  );
}

function SourceChip({ f }: { f: { source: string; source_name: string | null } }) {
  return <span className={`chip ${f.source === "external" ? "src-external" : "src-aegis"}`}>{sourceLabel(f)}</span>;
}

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
        {(repairs.loading || projects.loading) && <Loading />}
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
        <VerificationPanel key={selectedId} repairId={selectedId} summary={selected} />
      )}
    </main>
  );
}

function VerificationPanel({ repairId, summary }: { repairId: string; summary: RepairSummary | null }) {
  const loaded = useApi<VerificationDetail | null>(async () => {
    try {
      return await api.get<VerificationDetail>(`/api/v1/repairs/${repairId}/verification`);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) return null;
      throw e;
    }
  }, [repairId]);

  return (
    <aside className="card" style={{ flex: "999 1 520px", minWidth: 0, display: "flex", flexDirection: "column", gap: 18 }} aria-label="確認の結果">
      {loaded.loading && <Loading />}
      {loaded.error && <ErrorBox message={loaded.error} />}
      {!loaded.loading && !loaded.error && loaded.data === null && <NotVerified summary={summary} />}
      {loaded.data && <VerificationView v={loaded.data} />}
    </aside>
  );
}

function NotVerified({ summary }: { summary: RepairSummary | null }) {
  const { viewer } = useViewer();
  return (
    <>
      <section className="card result-unknown" style={{ background: "#f6f6f3", color: "var(--text)", borderColor: "#c9c9c2" }}>
        <p style={{ margin: 0, fontSize: 13, fontWeight: 600 }}>まだ確かめていない</p>
        <h2 style={{ margin: "4px 0 0", fontSize: 20 }}>この修正は、まだ確かめていません</h2>
        <p style={{ margin: "6px 0 0" }}>修正が効いたかどうかは分かっていません。直ったとはみなしていません。</p>
      </section>
      <section>
        <h3 style={{ margin: 0, fontSize: 15 }}>次にやること</h3>
        <p style={{ margin: "6px 0 0" }}>
          {viewer === "reader"
            ? "操作者に、この修正を確かめるよう依頼してください。"
            : "差分を承認したあと、隔離したコピーで確かめる処理を実行すると、ここに結果が出ます。"}
        </p>
      </section>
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

function VerificationView({ v }: { v: VerificationDetail }) {
  const { viewer } = useViewer();
  const exp = v.explanation;
  const actions = Array.from(new Set(exp.reasons.map((r) => r.action).filter((a) => a)));
  const showReasons = v.result !== "pass";
  return (
    <>
      {/* 1. いま何が起きているか */}
      <section className={`card result-${v.result}`} style={{ color: "var(--text)" }} aria-labelledby="ver-headline">
        <p style={{ margin: 0, fontSize: 13, fontWeight: 700 }}>
          <span aria-hidden="true">{RESULT_MARK[v.result]} </span>{RESULT_LABEL[v.result]}
        </p>
        <h2 id="ver-headline" style={{ margin: "4px 0 0", fontSize: 21, lineHeight: 1.45 }}>{exp.headline}</h2>
        <p style={{ margin: "8px 0 0" }}>{exp.lead}</p>
        <p style={{ margin: "8px 0 0", fontSize: 14 }}>
          対象: <strong>{v.finding.headline}</strong> <SourceChip f={v.finding} />
        </p>
        {showReasons && exp.reasons.length > 0 && (
          <div style={{ marginTop: 10 }}>
            <h3 style={{ margin: 0, fontSize: 14 }}>理由</h3>
            <ul style={{ margin: "4px 0 0", paddingLeft: 20, fontSize: 14 }}>
              {exp.reasons.map((r, i) => <li key={`${r.code}-${i}`}>{r.text}</li>)}
            </ul>
          </div>
        )}
      </section>

      {/* 2. 次にやること */}
      <section aria-labelledby="ver-next">
        <h3 id="ver-next" style={{ margin: 0, fontSize: 16 }}>次にやること</h3>
        <p style={{ margin: "6px 0 0" }}>{viewer === "reader" ? `（操作者に依頼）${exp.next_action}` : exp.next_action}</p>
        {showReasons && actions.length > 0 && (
          <ul style={{ margin: "6px 0 0", paddingLeft: 20, fontSize: 14 }}>
            {actions.map((a) => <li key={a}>{a}</li>)}
          </ul>
        )}
      </section>

      {/* 3. システムがやったこと */}
      <section aria-labelledby="ver-did">
        <h3 id="ver-did" style={{ margin: 0, fontSize: 16 }}>システムがやったこと</h3>
        <ol style={{ margin: "6px 0 0", paddingLeft: 22, fontSize: 14 }}>
          {exp.steps.map((s) => <li key={s}>{s}</li>)}
        </ol>
        {v.repro.used && (
          <p style={{ margin: "8px 0 0", fontSize: 14 }}>
            再現テストの結果: 修正前 <strong>{v.repro.baseline_label}</strong> → 修正後 <strong>{v.repro.candidate_label}</strong>
            {exp.repro_expectation && <span className="muted">（{exp.repro_expectation}）</span>}
          </p>
        )}
      </section>

      {/* 4. 詳細（既定で閉じる） */}
      <details>
        <summary>詳細（開発者向け）</summary>
        <div style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 8 }}>
          <table style={{ fontSize: 13 }}>
            <caption className="visually-hidden">理由コード</caption>
            <thead><tr><th scope="col">理由コード</th><th scope="col">意味</th></tr></thead>
            <tbody>
              {exp.reasons.map((r, i) => (
                <tr key={`${r.code}-${i}`}><td style={{ fontFamily: "monospace" }}>{r.code}</td><td>{r.text}</td></tr>
              ))}
            </tbody>
          </table>
          <dl className="kv">
            <dt>result</dt><dd>{v.result}</dd>
            <dt>repair</dt><dd>{v.repair_id}（{v.repair_status}）</dd>
            <dt>verification</dt><dd>{v.verification_id}</dd>
            <dt>baseline run</dt><dd>{v.baseline_run_id}</dd>
            <dt>candidate run</dt><dd>{v.candidate_run_id}</dd>
            <dt>verified at</dt><dd>{v.created_at}</dd>
            <dt>repair created</dt><dd>{v.repair_created_at}</dd>
            <dt>repro tests</dt><dd>{v.repro.used ? `baseline=${v.repro.baseline} candidate=${v.repro.candidate}` : "not present"}</dd>
            <dt>finding source</dt><dd>{v.finding.source === "external" ? `external:${v.finding.source_name ?? ""}` : "aegis"}</dd>
          </dl>
        </div>
      </details>
    </>
  );
}

export default function Repairs() {
  return (
    <Suspense fallback={<main className="wrap"><p className="muted">読み込み中…</p></main>}>
      <RepairsInner />
    </Suspense>
  );
}
