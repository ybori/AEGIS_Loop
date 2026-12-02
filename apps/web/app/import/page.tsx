"use client";
// 外部の指摘（SARIF 2.1.0）の取り込み（AL-044 / AL-046, ADR-020 §2, ADR-011 の 4 層）。
// ファイルはブラウザで読み、JSON として解釈してから送る。URL は取得しない・中身を実行しない。
import Link from "next/link";
import { Fragment, useState } from "react";
import { api, ApiError } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import type { ImportCounts, ProjectList, SarifImportResult } from "@/lib/types";
import { Loading, ErrorBox, Empty } from "@/components/States";
import { useViewer } from "@/lib/viewer";

const MAX_BYTES = 10 * 1024 * 1024; // サーバーの上限（10 MB）と同じ
const SHA_RE = /^[0-9a-f]{40}$/;
const SOURCE_RE = /^[A-Za-z0-9._-]{1,64}$/;

// サーバーの理由コード → 平易な説明（技術用語を前に出さない）
function plainError(e: unknown): string {
  if (!(e instanceof ApiError)) return "取り込めませんでした。通信できているか確認してください。";
  switch (e.code) {
    case "unauthenticated":
    case "not_authenticated":
      return "ログインが切れています。もう一度ログインしてください。";
    case "not_allowed":
      // ADR-028: 取り込みは独自の操作（import_findings）。既存のポリシーには自動で加えない
      return "このプロジェクトでは、いまは取り込みが許可されていません。プロジェクトの登録・所有確認と、ポリシーの期限、許可する操作に「取り込み（import_findings）」が含まれているかを確認してください。取り込みは検査の許可とは別で、以前からのポリシーでは許可されていません。";
    case "already_imported":
      return "同じファイルは、このプロジェクトとコミットにすでに取り込まれています。";
    case "body_too_large":
      return "ファイルが大きすぎます（10 MB まで）。";
    case "unknown_commit":
      return "指定したコミットが、登録したリポジトリに見つかりません。コミットの番号を確認してください。";
    case "invalid_sarif":
      return "SARIF 2.1.0 の形式として読めませんでした。検査ツールの出力形式を確認してください。";
    case "json_too_deep":
    case "invalid_json":
      return "ファイルの中身を JSON として読めませんでした。";
    case "validation_error":
      return "入力の形式が正しくありません。コミットの番号と取り込み元の名前を確認してください。";
    case "not_found":
      return "プロジェクトが見つかりません。";
    default:
      if (e.status === 401) return "ログインが切れています。もう一度ログインしてください。";
      return "取り込めませんでした。時間をおいて、もう一度試してください。";
  }
}

const DROP_LABELS: { key: keyof ImportCounts; label: string }[] = [
  { key: "dropped_unknown_path", label: "そのコミットに無いファイルを指していた" },
  { key: "dropped_invalid", label: "場所が読み取れない、またはリポジトリの外を指していた" },
  { key: "skipped_non_failure", label: "「問題なし」などの結果だったため対象外にした" },
];

export default function ImportPage() {
  const { viewer } = useViewer();
  const projects = useApi<ProjectList>(() => api.get("/api/v1/projects"));
  const [project, setProject] = useState<string | null>(null);
  const [sha, setSha] = useState<string | null>(null);
  const [source, setSource] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<SarifImportResult | null>(null);

  const current = project ?? projects.data?.items[0]?.id ?? null;
  const currentProject = projects.data?.items.find((p) => p.id === current) ?? null;
  const commit = sha ?? currentProject?.registered_commit_sha ?? "";
  const shaOk = SHA_RE.test(commit);
  const sourceOk = SOURCE_RE.test(source);

  function onFile(f: File | null) {
    setFile(null);
    setFileError(null);
    if (!f) return;
    if (f.size > MAX_BYTES) {
      setFileError("ファイルが大きすぎます（10 MB まで）。");
      return;
    }
    setFile(f);
  }

  function readFile(f: File): Promise<string> {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
      reader.onerror = () => reject(new Error("read"));
      reader.readAsText(f);
    });
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!current || !file || !shaOk || !sourceOk) return;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      let text: string;
      try {
        text = await readFile(file);
      } catch {
        setError("ファイルを読み込めませんでした。");
        return;
      }
      let sarif: unknown;
      try {
        sarif = JSON.parse(text);
      } catch {
        setError("ファイルの中身を JSON として読めませんでした。SARIF 形式のファイルを選んでください。");
        return;
      }
      if (typeof sarif !== "object" || sarif === null || Array.isArray(sarif)) {
        setError("SARIF 2.1.0 の形式として読めませんでした。");
        return;
      }
      const body = { commit_sha: commit, source_name: source, sarif };
      if (new Blob([JSON.stringify(body)]).size > MAX_BYTES) {
        setError("ファイルが大きすぎます（10 MB まで）。");
        return;
      }
      setResult(await api.post<SarifImportResult>(`/api/v1/projects/${current}/imports/sarif`, body));
    } catch (err) {
      setError(plainError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="wrap" style={{ display: "flex", flexDirection: "column", gap: 20, maxWidth: 820 }}>
      <section>
        <h1 style={{ fontSize: 24, margin: 0 }}>外部の指摘を取り込む</h1>
        <p style={{ margin: "6px 0 0" }}>
          ほかの検査ツールや人のレビューで見つかった指摘を、AEGIS の「見つかった問題」に加えます。
          取り込んだ指摘も、修正が効いたかどうかを隔離したコピーで確かめる対象になります。
        </p>
        <p className="hint">
          読み込めるのは SARIF 2.1.0 形式のファイル（多くの検査ツールが出力できる共通形式）です。ファイルの中のコードの断片や修正案は保存しません。
        </p>
      </section>

      {projects.loading && <Loading />}
      {projects.error && <ErrorBox message={projects.error} />}
      {projects.data && projects.data.items.length === 0 && <Empty>まだプロジェクトが登録されていません。</Empty>}

      {viewer === "reader" && (
        <div className="card" style={{ background: "var(--bg)" }}>
          <h2 style={{ margin: 0, fontSize: 15 }}>取り込みは操作者が行います</h2>
          <p style={{ margin: "6px 0 0", fontSize: 14 }}>取り込みたい検査結果があれば、ファイルを操作者に渡して依頼してください。</p>
        </div>
      )}

      {viewer === "operator" && projects.data && projects.data.items.length > 0 && (
        <form onSubmit={submit} className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }} aria-describedby="import-help">
          <p id="import-help" className="hint">すべての項目が必要です。</p>
          <label className="field">プロジェクト
            <select value={current ?? ""} onChange={(e) => { setProject(e.target.value); setSha(null); }}>
              {projects.data.items.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </label>
          <label className="field">指摘を見つけたときのコミット（40 文字の番号）
            <input value={commit} onChange={(e) => setSha(e.target.value.trim().toLowerCase())} spellCheck={false} autoComplete="off"
              aria-invalid={commit !== "" && !shaOk} aria-describedby="sha-hint" style={{ fontFamily: "monospace" }} />
            <span id="sha-hint" className="hint">登録したコミットを最初に入れています。別のコミットで検査した結果なら書き換えてください。</span>
          </label>
          <label className="field">取り込み元の名前（例: semgrep、review-2026-12）
            <input value={source} onChange={(e) => setSource(e.target.value)} spellCheck={false} autoComplete="off"
              aria-invalid={source !== "" && !sourceOk} aria-describedby="source-hint" maxLength={64} />
            <span id="source-hint" className="hint">英数字と「- _ .」だけ、64 文字まで。一覧で「外部: 名前」と表示されます。</span>
          </label>
          <label className="field">SARIF ファイル（10 MB まで）
            <input type="file" accept=".sarif,.json,application/json,application/sarif+json" onChange={(e) => onFile(e.target.files?.[0] ?? null)} aria-describedby="file-hint" />
            <span id="file-hint" className="hint">ファイルはこの画面で読み込み、ローカルの AEGIS にだけ送ります。</span>
          </label>
          {fileError && <p role="alert" style={{ color: "var(--danger)", margin: 0 }}>{fileError}</p>}
          {error && <p role="alert" style={{ color: "var(--danger)", margin: 0 }}>{error}</p>}
          <button className="btn" disabled={busy || !file || !shaOk || !sourceOk} style={{ alignSelf: "flex-start" }}>
            {busy ? "取り込み中…" : "取り込む"}
          </button>
        </form>
      )}

      {result && <ImportResultView result={result} projectId={current} />}
    </main>
  );
}

function ImportResultView({ result, projectId }: { result: SarifImportResult; projectId: string | null }) {
  const c = result.counts;
  const notImported = c.dropped_unknown_path + c.dropped_invalid + c.skipped_non_failure;
  return (
    <section className="card" aria-live="polite" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <div>
        <h2 style={{ margin: 0, fontSize: 20 }}>{c.imported} 件の指摘を取り込みました</h2>
        <p style={{ margin: "6px 0 0" }}>
          ファイルにあった {c.total_results} 件のうち、{c.imported} 件を取り込み、{notImported} 件は取り込みませんでした。
          {c.merged_duplicates > 0 && ` 同じ指摘が重なっていた ${c.merged_duplicates} 件は 1 つにまとめました。`}
        </p>
      </div>
      {notImported > 0 && (
        <div>
          <h3 style={{ margin: 0, fontSize: 15 }}>取り込まなかった理由</h3>
          <ul style={{ margin: "6px 0 0", paddingLeft: 20 }}>
            {DROP_LABELS.filter((d) => c[d.key] > 0).map((d) => <li key={d.key}>{d.label}: {c[d.key]} 件</li>)}
          </ul>
        </div>
      )}
      <div>
        <h3 style={{ margin: 0, fontSize: 15 }}>次にやること</h3>
        <p style={{ margin: "6px 0 0" }}>
          <Link href={projectId ? `/findings?project=${projectId}` : "/findings"}>見つかった問題</Link>
          で中身を確かめ、本当の問題かどうかを判断してください。修正したら「修正の確認」で、穴が塞がったかを確かめられます。
        </p>
      </div>
      <div>
        <h3 style={{ margin: 0, fontSize: 15 }}>システムがやったこと</h3>
        <ul style={{ margin: "6px 0 0", paddingLeft: 20, fontSize: 14 }}>
          <li>指摘の場所が、指定したコミットに実在するファイルかを確かめました。</li>
          <li>コードの断片・修正案・処理の流れの記述は保存せず、指摘の説明文は秘密らしき値を取り除いて短くしました。</li>
          {c.summarized_fixed > 0 && <li>{c.summarized_fixed} 件は、説明文を決まった文（「外部ツールの指摘」）に置き換えました。</li>}
          <li>取り込みを記録に残しました（AEGIS 自身の検査とは区別しています）。</li>
        </ul>
      </div>
      <details>
        <summary>詳細（開発者向け）</summary>
        <dl style={{ display: "grid", gridTemplateColumns: "max-content 1fr", gap: "4px 16px", fontSize: 13, margin: "8px 0 0" }}>
          <dt>run</dt><dd style={{ margin: 0, fontFamily: "monospace" }}>{result.run.id}</dd>
          <dt>status</dt><dd style={{ margin: 0, fontFamily: "monospace" }}>{result.run.status}</dd>
          <dt>commit</dt><dd style={{ margin: 0, fontFamily: "monospace" }}>{result.run.commit_sha}</dd>
          {Object.entries(c).map(([k, v]) => (
            <Fragment key={k}><dt style={{ fontFamily: "monospace" }}>{k}</dt><dd style={{ margin: 0 }}>{v}</dd></Fragment>
          ))}
        </dl>
      </details>
    </section>
  );
}
