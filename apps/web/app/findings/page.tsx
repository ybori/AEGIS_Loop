"use client";
import { Suspense, useState } from "react";
import { useSearchParams } from "next/navigation";
import { api } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { SEVERITY_LABEL, sourceLabel, type Finding, type FindingList, type ProjectList } from "@/lib/types";
import { Loading, ErrorBox, Empty } from "@/components/States";
import { useViewer } from "@/lib/viewer";

function FindingsInner() {
  const params = useSearchParams();
  const [project, setProject] = useState<string | null>(params.get("project"));
  const projects = useApi<ProjectList>(() => api.get("/api/v1/projects"));
  const current = project ?? projects.data?.items[0]?.id ?? null;
  const findings = useApi<FindingList>(
    () => (current ? api.get(`/api/v1/projects/${current}/findings`) : Promise.resolve({ items: [], next_cursor: null })),
    [current],
  );
  const [selected, setSelected] = useState<Finding | null>(null);

  return (
    <main className="wrap" style={{ display: "flex", flexWrap: "wrap", gap: 24, alignItems: "flex-start", maxWidth: 1180 }}>
      <section style={{ flex: "999 1 440px", minWidth: 0, display: "flex", flexDirection: "column", gap: 12 }}>
        <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
          <h1 style={{ fontSize: 22, margin: 0 }}>見つかった問題</h1>
          {projects.data && projects.data.items.length > 0 && (
            <select aria-label="プロジェクト" value={current ?? ""} onChange={(e) => setProject(e.target.value)}>
              {projects.data.items.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          )}
        </div>
        {findings.loading && <Loading />}
        {findings.error && <ErrorBox message={findings.error} />}
        {findings.data && findings.data.items.length === 0 && <Empty>確認した範囲では、問題は見つかっていません。</Empty>}
        {findings.data?.items.map((f) => (
          <button key={f.id} onClick={() => setSelected(f)} className="card"
            style={{ textAlign: "left", cursor: "pointer", border: selected?.id === f.id ? "2px solid var(--accent)" : "1px solid var(--border)", display: "flex", flexDirection: "column", gap: 4 }}>
            <span style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              <span className={`chip sev-${f.severity}`}>{SEVERITY_LABEL[f.severity] ?? f.severity}</span>
              <span className="chip" style={{ background: "#f1f1ee", color: "#3d4047" }}>{f.category_label}</span>
              <SourceBadge f={f} />
            </span>
            <strong>{f.headline}</strong>
            <span className="muted" style={{ fontSize: 13 }}>{f.status}</span>
          </button>
        ))}
      </section>
      {selected && <Detail finding={selected} onDone={() => { setSelected(null); findings.reload(); }} />}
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

function Detail({ finding, onDone }: { finding: Finding; onDone: () => void }) {
  const { viewer } = useViewer();
  const [decision, setDecision] = useState("confirmed");
  const [reason, setReason] = useState("");
  const [expiry, setExpiry] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function save() {
    setBusy(true);
    setError(null);
    try {
      const body: Record<string, unknown> = { decision, reason };
      if (decision === "accepted_risk" && expiry) body.expiry = new Date(expiry).toISOString();
      await api.patch(`/api/v1/findings/${finding.id}`, body);
      onDone();
    } catch (e) {
      setError(e instanceof Error ? e.message : "保存できませんでした");
    } finally {
      setBusy(false);
    }
  }

  return (
    <aside className="card" style={{ flex: "1 1 380px", minWidth: 0, display: "flex", flexDirection: "column", gap: 14 }}>
      <h2 style={{ margin: 0, fontSize: 18 }}>{finding.headline}</h2>
      <p style={{ margin: 0 }}><SourceBadge f={finding} /></p>
      <p className="muted" style={{ margin: 0 }}>分類: {finding.category_label} / 深刻度: {SEVERITY_LABEL[finding.severity] ?? finding.severity} / 現在: {finding.status}</p>
      {viewer === "reader" ? (
        <div className="card" style={{ background: "var(--bg)" }}>
          <h3 style={{ margin: 0, fontSize: 15 }}>操作者に依頼すること</h3>
          <p style={{ margin: "6px 0 0", fontSize: 14 }}>この問題の対応可否を判断し、必要なら修正を依頼してください。</p>
        </div>
      ) : (
        <fieldset style={{ border: "1px solid var(--border)", borderRadius: 8, display: "flex", flexDirection: "column", gap: 10 }}>
          <legend style={{ fontWeight: 600 }}>あなたの判断</legend>
          {[["confirmed", "本当の問題"], ["false_positive", "問題ではない（誤検出）"], ["accepted_risk", "期限付きで受け入れる"]].map(([v, label]) => (
            <label key={v} style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input type="radio" name="d" checked={decision === v} onChange={() => setDecision(v as string)} /> {label}
            </label>
          ))}
          <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 14 }}>理由（必須）
            <textarea rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />
          </label>
          {decision === "accepted_risk" && (
            <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 14 }}>受容期限
              <input type="date" value={expiry} onChange={(e) => setExpiry(e.target.value)} />
            </label>
          )}
          {error && <p role="alert" style={{ color: "var(--danger)", margin: 0 }}>{error}</p>}
          <button className="btn" onClick={save} disabled={busy || !reason}>{busy ? "保存中…" : "判断を保存"}</button>
        </fieldset>
      )}
    </aside>
  );
}

export default function Findings() {
  return (
    <Suspense fallback={<main className="wrap"><p className="muted">読み込み中…</p></main>}>
      <FindingsInner />
    </Suspense>
  );
}
