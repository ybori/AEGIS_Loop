"use client";
// 確認結果の表示（AL-046 から切り出し。AL-047 で「見つかった問題」の流れからも使う）。
// 1 いま何が起きているか（見出し＋リード）→ 2 次にやること → 3 システムがやったこと → 4 詳細（既定で閉じる）。
// 「確かめられなかった」は成功と見分けがつくよう、色・枠・記号・文言を分ける。
// 説明文はサーバーの固定文（config/explanations/verification-reasons.json）を表示し、ここで作らない。
import { RESULT_LABEL, sourceLabel, type VerificationDetail, type VerificationResultCode } from "@/lib/types";
import { useViewer } from "@/lib/viewer";

export const RESULT_MARK: Record<VerificationResultCode, string> = { pass: "✓", fail: "✕", unknown: "?" };

export function ResultBadge({ result }: { result: VerificationResultCode | null }) {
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

export function SourceChip({ f }: { f: { source: string; source_name: string | null } }) {
  return <span className={`chip ${f.source === "external" ? "src-external" : "src-aegis"}`}>{sourceLabel(f)}</span>;
}

export function VerificationView({ v }: { v: VerificationDetail }) {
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
        {/* AL-072 / ADR-026: テストの結果の根拠（同じプロセスで動くテストの報告）。文はサーバーの固定文 */}
        {exp.test_basis_note && (
          <p className="notice notice-warn" style={{ margin: "8px 0 0" }}>
            <strong>テストの結果について:</strong> {exp.test_basis_note}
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
            <dt>test basis</dt><dd>{v.test_basis ?? "not recorded"}</dd>
            <dt>finding source</dt><dd>{v.finding.source === "external" ? `external:${v.finding.source_name ?? ""}` : "aegis"}</dd>
          </dl>
        </div>
      </details>
    </>
  );
}
