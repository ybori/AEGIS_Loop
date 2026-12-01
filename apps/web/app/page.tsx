"use client";
import { api } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { SEVERITY_LABEL, type WeeklyDigest } from "@/lib/types";
import { Loading, ErrorBox } from "@/components/States";

export default function Home() {
  const { data, loading, error } = useApi<WeeklyDigest>(() => api.get("/api/v1/digest"));
  return (
    <main className="wrap" style={{ display: "flex", flexDirection: "column", gap: 24 }}>
      {loading && <Loading />}
      {error && <ErrorBox message={error} />}
      {data && (
        <>
          <section style={{ borderBottom: "2px solid #1b1d21", paddingBottom: 20 }}>
            <p className="muted" style={{ margin: 0, fontSize: 13 }}>
              今週のまとめ ・ {data.period_start.slice(0, 10)} 〜 {data.period_end.slice(0, 10)}
            </p>
            <h1 style={{ margin: "6px 0 0", fontSize: 28 }}>{data.headline}</h1>
          </section>

          <section>
            <h2 style={{ fontSize: 14, color: "var(--danger)" }}>今週の要対応 ・ {data.needs_action.length} 件</h2>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {data.needs_action.length === 0 && <p className="muted">確認した範囲では、対応待ちはありません。</p>}
              {data.needs_action.map((it, i) => (
                <article key={i} className="card" style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
                  <span className={`chip sev-${it.severity}`}>{SEVERITY_LABEL[it.severity] ?? it.severity}</span>
                  <span className="chip" style={{ background: "#f1f1ee", color: "#3d4047" }}>{it.category_label}</span>
                  <strong style={{ flex: "1 1 320px" }}>{it.headline}</strong>
                </article>
              ))}
            </div>
          </section>

          <section style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
            <div className="card">
              <h2 style={{ fontSize: 14, color: "var(--ok)" }}>今週直ったこと ・ {data.fixed.length} 件</h2>
              {data.fixed.length === 0 ? <p className="muted">（なし）</p> : data.fixed.map((it, i) => <p key={i}>{it.category_label}: {it.headline}</p>)}
            </div>
            <div className="card" style={{ background: "var(--warn-bg)", borderColor: "#f0d9b0" }}>
              <h2 style={{ fontSize: 14, color: "var(--warn)" }}>まだ分からないこと</h2>
              <ul style={{ margin: 0, paddingLeft: 20, color: "#4a3000", fontSize: 14 }}>
                {data.unknowns.map((u, i) => <li key={i}>{u}</li>)}
              </ul>
              <p className="muted" style={{ fontSize: 13 }}>ここにあるものは「問題がない」という意味ではありません。</p>
            </div>
          </section>
        </>
      )}
    </main>
  );
}
