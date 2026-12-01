"use client";
import { api } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { Loading, ErrorBox, Empty } from "@/components/States";

interface AuditEvent {
  id: string;
  actor: string;
  action: string;
  entity_type: string;
  outcome: string;
  timestamp: string;
}
interface AuditList {
  items: AuditEvent[];
  next_cursor: string | null;
}

const ACTION_LABEL: Record<string, string> = {
  "auth.login": "ログイン",
  "project.create": "プロジェクトを登録",
  "finding.decide": "指摘を判断",
  "repair.send": "AI へ送信",
  "repair.approve": "修正を承認",
  "repair.verify": "修正を再検証",
  "repair.publish": "ブランチに公開",
  "schedule.set": "定期検査を設定",
};

export default function Audit() {
  const { data, loading, error } = useApi<AuditList>(() => api.get("/api/v1/audit"));
  return (
    <main className="wrap" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <h1 style={{ fontSize: 24 }}>これまでの記録</h1>
      <p className="muted">誰が・いつ・何をしたかを残しています。記録は後から書き換えられません。</p>
      {loading && <Loading />}
      {error && <ErrorBox message={error} />}
      {data && data.items.length === 0 && <Empty>まだ記録はありません。</Empty>}
      {data && data.items.length > 0 && (
        <ol style={{ margin: 0, padding: 0, listStyle: "none" }} className="card">
          {data.items.map((e) => (
            <li key={e.id} style={{ display: "flex", gap: 14, padding: "10px 0", borderTop: "1px solid #eeeee9" }}>
              <span className="muted" style={{ flex: "0 0 150px", fontSize: 13 }}>{e.timestamp.replace("T", " ").slice(0, 16)}</span>
              <span style={{ flex: "0 0 80px", fontSize: 13 }}>{e.actor === "system" ? "システム" : "あなた"}</span>
              <span style={{ flex: 1 }}>
                {ACTION_LABEL[e.action] ?? e.action}
                {e.outcome === "denied" && <span className="chip sev-high" style={{ marginLeft: 8 }}>拒否</span>}
              </span>
            </li>
          ))}
        </ol>
      )}
      <details className="card">
        <summary>詳細を見る（生データ）</summary>
        <pre style={{ fontFamily: "monospace", fontSize: 12, whiteSpace: "pre-wrap", margin: "10px 0 0" }}>
          {data ? JSON.stringify(data.items.slice(0, 20), null, 2) : ""}
        </pre>
      </details>
    </main>
  );
}
