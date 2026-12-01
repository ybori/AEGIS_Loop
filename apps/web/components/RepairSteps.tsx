"use client";
// 修正の流れを画面から進める操作（AL-047 / ADR-020「修正の確認に重心」、ADR-015、ADR-011）。
// 1 修正案の下書き（送る内容の確認）→ 2 送信（送信先と内容を確認してから）→ 3 差分の承認（全行を読んでから）
// → 4 隔離した環境で確かめる。公開（ブランチ・PR）は画面からは行わない。
//
// 安全の約束:
// - すべての変更操作は既存の CSRF の流れ（lib/api.ts）を通す。実行中はボタンを押せない。
// - AI の出力（修正案・説明）は文字として表示するだけ。HTML として解釈しない・実行しない。
// - 送信は、サーバーが返したプレビュー（伏せ字済み）と送信先を見せ、確認のチェックが入るまで押せない。
// - 承認は、承認する差分の全行を見せ、確認のチェックが入るまで押せない。差分か対象コミットを
//   書き換えたらチェックは外れる（承認は内容に結び付く）。
// - 読者表示では、この部品を出さない（呼び出し側で判定）。
import { useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import {
  approveError,
  destinationText,
  draftError,
  sendError,
  verifyError,
  verifyRetryable,
  type PlainError,
} from "@/lib/actionTexts";
import type { RepairDraft, RepairOut, VerifyOut } from "@/lib/types";
import { DiffView, diffStats } from "./DiffView";

const SHA_RE = /^[0-9a-f]{40}$/;

export function ErrorNotice({ err }: { err: PlainError }) {
  return (
    <div className="notice notice-error" role="alert">
      <p><strong>{err.text}</strong></p>
      {err.reasons.length > 0 && (
        <ul>{err.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
      )}
      {err.next && <p style={{ marginTop: 6 }}>次にやること: {err.next}</p>}
    </div>
  );
}

export function PublishNote() {
  return (
    <p className="hint" style={{ borderTop: "1px solid var(--border)", paddingTop: 12 }}>
      取り込み（ブランチの公開や PR）は、この画面からは行いません。確かめた結果を人が読んで決め、
      明示的に承認したうえで、別の手順（API）で行います。
    </p>
  );
}

// --- 1・2 修正案の下書きと送信 ------------------------------------------------------

export interface SentRepair {
  repairId: string;
  baseSha: string;
  candidateDiff: string;
  rationale: string;
}

export function CreateRepairStep({
  findingId,
  registeredSha,
  onSent,
}: {
  findingId: string;
  registeredSha: string | null;
  onSent: (r: SentRepair) => void;
}) {
  const [baseSha, setBaseSha] = useState(registeredSha ?? "");
  const [excerpt, setExcerpt] = useState("");
  const [summary, setSummary] = useState("");
  const [draft, setDraft] = useState<RepairDraft | null>(null);
  const [agreed, setAgreed] = useState(false);
  const [busy, setBusy] = useState<"draft" | "send" | null>(null);
  const [error, setError] = useState<PlainError | null>(null);
  const shaOk = SHA_RE.test(baseSha);

  async function makeDraft(e: React.FormEvent) {
    e.preventDefault();
    if (busy || !shaOk) return;
    setBusy("draft");
    setError(null);
    setAgreed(false);
    try {
      const d = await api.post<RepairDraft>(`/api/v1/findings/${findingId}/repairs`, {
        base_sha: baseSha,
        code_excerpt: excerpt,
        summary,
      });
      setDraft(d);
    } catch (err) {
      setError(draftError(err));
    } finally {
      setBusy(null);
    }
  }

  async function send() {
    if (!draft || !agreed || busy) return;
    setBusy("send");
    setError(null);
    try {
      // 実モデルでは、確認したときと同じ内容を送り直す必要がある（サーバーは保存しない）。
      // サーバーは内容と送信先から計算し直したダイジェストが確認時と一致しなければ送らない。
      const r = await api.post<RepairOut>(`/api/v1/repairs/${draft.repair_id}/send`, {
        approved_digest: draft.send_digest,
        code_excerpt: excerpt,
        summary,
      });
      onSent({
        repairId: r.id,
        baseSha,
        candidateDiff: r.candidate_diff ?? "",
        rationale: r.rationale ?? "",
      });
    } catch (err) {
      setError(sendError(err));
    } finally {
      setBusy(null);
    }
  }

  function redo() {
    setDraft(null);
    setAgreed(false);
    setError(null);
  }

  const dest = draft?.destination ?? null;
  const dt = destinationText(dest?.data_location ?? "unknown");

  return (
    <section className="step" aria-labelledby="step-draft">
      <h3 id="step-draft">AI に修正案を頼む</h3>
      <form onSubmit={makeDraft} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <label className="field">対象のコミット（40 文字の番号）
          <input value={baseSha} onChange={(e) => setBaseSha(e.target.value.trim().toLowerCase())} readOnly={draft !== null}
            spellCheck={false} autoComplete="off" aria-invalid={baseSha !== "" && !shaOk} style={{ fontFamily: "monospace" }} />
          <span className="hint">登録したコミットを最初に入れています。</span>
        </label>
        <label className="field">問題の箇所のコード（抜き出し、4000 文字まで）
          <textarea className="code" rows={6} maxLength={4000} value={excerpt} onChange={(e) => setExcerpt(e.target.value)} readOnly={draft !== null} spellCheck={false} />
          <span className="hint">
            ここに入れた文は、確認のあと AI に送られることがあります。送る前に、パスワード・鍵・トークンなど秘密らしき値は伏せ字にします。
            伏せ字にした結果を次に表示するので、それを見てから送るかどうかを決めてください。
          </span>
        </label>
        <label className="field">何を直してほしいか（1000 文字まで）
          <textarea rows={3} maxLength={1000} value={summary} onChange={(e) => setSummary(e.target.value)} readOnly={draft !== null} />
        </label>
        {draft === null ? (
          <button className="btn" disabled={busy !== null || !shaOk} style={{ alignSelf: "flex-start" }}>
            {busy === "draft" ? "準備しています…" : "送る内容を確認する"}
          </button>
        ) : (
          <button type="button" className="btn secondary" onClick={redo} disabled={busy !== null} style={{ alignSelf: "flex-start" }}>
            内容を直す（確認をやり直す）
          </button>
        )}
      </form>

      {draft && (
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }} aria-labelledby="send-title">
          <h3 id="send-title">送る前の確認</h3>
          <div className={`notice ${dt.external ? "notice-warn" : "notice-ok"}`} role="group" aria-label="送信先">
            <p><strong>送信先: {dt.label}</strong></p>
            <p style={{ marginTop: 4 }}>{dt.detail}</p>
            {dest && (
              <dl className="kv" style={{ marginTop: 8 }}>
                <dt>種類</dt><dd>{dest.provider}</dd>
                <dt>接続先</dt><dd>{dest.host || "（なし）"}</dd>
                <dt>モデル</dt><dd>{dest.model}</dd>
                <dt>データの行き先</dt><dd>{dest.data_location}</dd>
              </dl>
            )}
          </div>
          <div>
            <p style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>実際に送る内容（伏せ字にしたあと）</p>
            <pre className="preview" role="region" aria-label="送る内容" tabIndex={0}>{draft.send_preview}</pre>
          </div>
          <label className="check">
            <input type="checkbox" checked={agreed} onChange={(e) => setAgreed(e.target.checked)} disabled={busy !== null} />
            この内容をこの送信先に送ることを確認しました
          </label>
          <button type="button" className="btn" onClick={send} disabled={!agreed || busy !== null} style={{ alignSelf: "flex-start" }}>
            {busy === "send" ? "送っています…" : "この内容を送る"}
          </button>
        </div>
      )}
      {error && <ErrorNotice err={error} />}
    </section>
  );
}

// --- AI の修正案（文字として表示） ----------------------------------------------------

export function ProposalView({ sent }: { sent: SentRepair }) {
  return (
    <section className="step" aria-labelledby="step-proposal">
      <h3 id="step-proposal">AI の修正案</h3>
      <p className="hint">
        AI の出力は文字として表示しているだけで、実行も自動の適用もしていません。この時点では、まだ何も変わっていません。
      </p>
      {sent.rationale && (
        <div>
          <p style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>AI の説明</p>
          <pre className="preview">{sent.rationale}</pre>
        </div>
      )}
      <DiffView text={sent.candidateDiff} label="AI の修正案の差分" />
    </section>
  );
}

// --- 3 差分の承認 --------------------------------------------------------------------

export function ApproveStep({
  repairId,
  initialDiff,
  initialBaseSha,
  onApproved,
}: {
  repairId: string;
  initialDiff: string;
  initialBaseSha: string;
  onApproved: () => void;
}) {
  const [diff, setDiff] = useState(initialDiff);
  const [baseSha, setBaseSha] = useState(initialBaseSha);
  const [agreed, setAgreed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<PlainError | null>(null);
  const shaOk = SHA_RE.test(baseSha);
  const stats = diffStats(diff);

  async function approve() {
    if (!agreed || busy || !shaOk || !diff.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await api.post<RepairOut>(`/api/v1/repairs/${repairId}/approve`, { diff_text: diff, base_sha: baseSha });
      onApproved();
    } catch (err) {
      setError(approveError(err));
      setAgreed(false);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="step" aria-labelledby="step-approve">
      <h3 id="step-approve">差分を読んで承認する</h3>
      <p className="hint">
        承認するのは、下に表示している差分そのものです。AI の提案をそのまま使わず、全行を人が読んで判断してください。
        書き換えたときは、書き換えた後の内容が承認の対象になり、確認のチェックは外れます。
      </p>
      <label className="field">承認する差分（git の形式）
        <textarea className="code" rows={10} value={diff} spellCheck={false} disabled={busy}
          onChange={(e) => { setDiff(e.target.value); setAgreed(false); }} />
      </label>
      <label className="field">対象のコミット（40 文字の番号）
        <input value={baseSha} spellCheck={false} autoComplete="off" disabled={busy} aria-invalid={baseSha !== "" && !shaOk}
          onChange={(e) => { setBaseSha(e.target.value.trim().toLowerCase()); setAgreed(false); }} style={{ fontFamily: "monospace" }} />
        <span className="hint">修正案を作ったときのコミットと同じでなければ、承認できません。</span>
      </label>
      <div>
        <p style={{ margin: 0, fontSize: 14, fontWeight: 600 }}>
          承認する差分の全行（{stats.lines} 行・追加 {stats.added} 行・削除 {stats.removed} 行
          {stats.files.length > 0 && `・ファイル: ${stats.files.join(", ")}`}）
        </p>
        <DiffView text={diff} label="承認する差分の全行" />
      </div>
      <label className="check">
        <input type="checkbox" checked={agreed} onChange={(e) => setAgreed(e.target.checked)} disabled={busy || !diff.trim()} />
        差分の全行を読み、この変更を承認します
      </label>
      <button type="button" className="btn" onClick={approve} disabled={!agreed || busy || !shaOk || !diff.trim()} style={{ alignSelf: "flex-start" }}>
        {busy ? "承認しています…" : "この差分を承認する"}
      </button>
      {error && <ErrorNotice err={error} />}
    </section>
  );
}

// --- 4 隔離した環境で確かめる -----------------------------------------------------

// 結果もエラーも呼び出し側へ渡す（失敗で修正の状態が変わり、この部品が消えても説明を残すため）。
export function VerifyStep({
  repairId,
  onFinished,
}: {
  repairId: string;
  onFinished: (r: VerifyOut | null, err: PlainError | null, retryable: boolean) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => () => { if (timer.current) clearInterval(timer.current); }, []);

  async function run() {
    if (busy) return;
    setBusy(true);
    setElapsed(0);
    const started = Date.now();
    timer.current = setInterval(() => setElapsed(Math.floor((Date.now() - started) / 1000)), 1000);
    try {
      const r = await api.post<VerifyOut>(`/api/v1/repairs/${repairId}/verify-run`);
      onFinished(r, null, false);
    } catch (err) {
      onFinished(null, verifyError(err), verifyRetryable(err));
    } finally {
      if (timer.current) clearInterval(timer.current);
      timer.current = null;
      setBusy(false);
    }
  }

  return (
    <section className="step" aria-labelledby="step-verify">
      <h3 id="step-verify">修正が効いたかを確かめる</h3>
      <p className="hint">
        承認した差分を隔離したコピーに当て、修正前と修正後を同じ検査とテストで比べます。対象のリポジトリそのものは変更しません。
        数十秒かかることがあります。
      </p>
      <button type="button" className="btn" onClick={run} disabled={busy} style={{ alignSelf: "flex-start" }}>
        {busy ? "確かめています…" : "隔離した環境で確かめる"}
      </button>
      {busy && (
        <p role="status" aria-live="polite" className="notice notice-ok">
          隔離したコピーで確かめています（{elapsed} 秒経過）。終わるまで、このままお待ちください。
        </p>
      )}
    </section>
  );
}
