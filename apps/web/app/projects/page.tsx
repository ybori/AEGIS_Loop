"use client";
import Link from "next/link";
import { api } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import type { ProjectList } from "@/lib/types";
import { Loading, ErrorBox, Empty } from "@/components/States";

export default function Projects() {
  const { data, loading, error } = useApi<ProjectList>(() => api.get("/api/v1/projects"));
  return (
    <main className="wrap" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <h1 style={{ fontSize: 24 }}>プロジェクト</h1>
      <p className="muted">許可ルート配下に登録された Git 作業コピーだけが検査対象になります。</p>
      {loading && <Loading />}
      {error && <ErrorBox message={error} />}
      {data && data.items.length === 0 && <Empty>まだプロジェクトが登録されていません。</Empty>}
      {data && data.items.length > 0 && (
        <div className="card" style={{ padding: 0, overflowX: "auto" }}>
          <table style={{ minWidth: 720 }}>
            <thead><tr><th>名前</th><th>対象</th><th>登録コミット</th><th>状態</th></tr></thead>
            <tbody>
              {data.items.map((p) => (
                <tr key={p.id}>
                  <td><Link href={`/findings?project=${p.id}`}>{p.name}</Link></td>
                  <td style={{ fontFamily: "monospace", fontSize: 12 }}>{p.display_path ?? "-"}</td>
                  <td style={{ fontFamily: "monospace", fontSize: 12 }}>{p.registered_commit_sha?.slice(0, 10) ?? "-"}</td>
                  <td>{p.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </main>
  );
}
