// 操作（判断・修正案・承認・確認）の結果とエラーを平易な文に直す（AL-047 / ADR-011）。
// サーバーの理由コードだけを見て文を選び、サーバーの英語のメッセージをそのまま前に出さない。
// 断定・煽りの語（禁止語）は使わない。分からないことは分からないと書く。
import { ApiError } from "./api";

// --- 指摘の状態と判断 ---------------------------------------------------------------

export const FINDING_STATUS_LABEL: Record<string, string> = {
  new: "まだ判断していない",
  reviewed: "もう一度判断が必要",
  reopened: "もう一度判断が必要（再発）",
  confirmed: "本当の問題として確認済み",
  false_positive: "誤検出として閉じた",
  accepted_risk: "期限付きでリスクを受け入れた",
  resolved: "解消を確認済み",
};

export type Decision = "confirmed" | "false_positive" | "accepted_risk";

export const DECISION_LABEL: Record<Decision, string> = {
  confirmed: "確認済みにする",
  false_positive: "誤検出として閉じる",
  accepted_risk: "リスクを受け入れる（期限必須）",
};

export const DECISION_HINT: Record<Decision, string> = {
  confirmed: "本当の問題だと判断したとき。確認済みの問題にだけ、AI に修正案を頼めます。",
  false_positive: "問題ではない（検査の見間違い）と判断したとき。",
  accepted_risk: "いまは直さず、期限まで受け入れるとき。期限を過ぎると、もう一度判断が必要になります。",
};

// サーバーの許可する遷移（aegis_core.states.FINDING_DECISION_TRANSITIONS）と同じ。
// 最終的な判定はサーバーが行い、ここは表示する選択肢を絞るだけ。
const TRANSITIONS: Record<string, Decision[]> = {
  new: ["confirmed", "false_positive", "accepted_risk"],
  reviewed: ["confirmed", "false_positive", "accepted_risk"],
  reopened: ["confirmed", "false_positive", "accepted_risk"],
  confirmed: ["false_positive", "accepted_risk"],
  false_positive: ["confirmed", "accepted_risk"],
  accepted_risk: ["confirmed", "false_positive"],
};

export function allowedDecisions(status: string): Decision[] {
  return TRANSITIONS[status] ?? [];
}

// --- 共通 ---------------------------------------------------------------------------

function common(e: ApiError): string | null {
  if (e.status === 401 || e.code === "unauthenticated" || e.code === "not_authenticated") {
    return "ログインが切れています。もう一度ログインしてください。";
  }
  if (e.code === "csrf_failed" || e.code === "csrf") {
    return "画面の確認用の情報が古くなっています。ページを読み込み直してから、もう一度試してください。";
  }
  if (e.code === "not_found") return "対象が見つかりません。ページを読み込み直してください。";
  return null;
}

function network(e: unknown): string | null {
  if (!(e instanceof ApiError)) return "AEGIS に届きませんでした。AEGIS が動いているか、通信できているかを確認してください。";
  return null;
}

// ポリシー・登録・境界の理由コード（aegis_core.safety.Reason）
const POLICY_REASON: Record<string, string> = {
  target_not_registered: "プロジェクトが登録されていません。",
  owner_not_attested: "プロジェクトの所有確認が済んでいません。",
  policy_missing: "ポリシー（許可する操作と期限）が設定されていません。",
  policy_expired: "ポリシーの期限が切れています。",
  policy_revoked: "ポリシーが取り消されています。",
  policy_unknown: "ポリシーの状態が読み取れません。",
  operation_not_permitted: "ポリシーで、この操作が許可されていません。",
  profile_mismatch: "ポリシーの検査の種類と合っていません。",
  boundary_not_verified: "隔離した環境（コンテナ）が使える状態だと確かめられていません。",
  ai_disabled: "ポリシーで AI の利用が有効になっていません。",
  budget_unknown: "AI の予算が決まっていません。",
  budget_exhausted: "AI の予算を使い切ったか、今回の見積もりが残りの予算を超えています。",
  human_approval_missing: "人の承認が記録されていません。",
  clock_not_utc: "時刻の設定を確かめられません。",
  target_path_changed: "登録したリポジトリの場所が、登録後に変わっています。",
  send_approval_mismatch: "確認した送信内容と、いま送ろうとした内容（または送信先）が一致しません。",
  // AL-119: 送信の承認は 1 回だけ・期限つき。送信先の制限
  send_approval_used: "この確認（下書き）では、すでに 1 回送っています。同じ確認では送り直せません。",
  send_approval_expired: "送る内容を確認してから時間がたちすぎました。",
  policy_changed: "送る内容を確認したあとに、ポリシーが変わりました。",
  ai_price_unknown: "端末の外の AI の料金（単価）が設定されていないため、予算を数えられません。",
  agent_cli_not_accepted: "AI エージェントの CLI を使う了承が設定されていません。",
  agent_cli_unverified: "AI エージェントの CLI を閉じ込める仕組みが確かめられていないため、使えません。",
};

/** "not permitted by policy: a, b" や "a, b" から理由コードを取り出し、平易な文の一覧にする。 */
export function policyReasons(message: string): string[] {
  const tail = message.includes(":") ? message.slice(message.lastIndexOf(":") + 1) : message;
  const codes = tail.split(",").map((s) => s.trim()).filter((s) => /^[a-z_]+$/.test(s));
  const texts = codes.map((c) => POLICY_REASON[c] ?? `理由コード ${c}（説明はまだ用意されていません）`);
  return Array.from(new Set(texts));
}

export interface PlainError {
  text: string;
  reasons: string[];
  next: string;
}

function plain(text: string, next: string, reasons: string[] = []): PlainError {
  return { text, reasons, next };
}

// --- 判断の保存（PATCH /findings/{id}） ----------------------------------------------

export function decisionError(e: unknown): PlainError {
  const n = network(e);
  if (n) return plain(n, "通信を確かめてから、もう一度保存してください。");
  const err = e as ApiError;
  const c = common(err);
  if (c) return plain(c, "");
  switch (err.code) {
    case "invalid_decision":
      return plain("いまの状態からは、その判断に変えられません。", "ページを読み込み直し、表示されている選択肢から選んでください。");
    case "reason_required":
      return plain("理由が空です。", "判断の理由を書いてください。");
    case "expiry_required":
      return plain("リスクを受け入れるには期限が必要です。", "期限の日付を入れてください。");
    case "expiry_in_past":
      return plain("期限が過去の日付です。", "今日より後の日付を入れてください。");
    case "validation_error":
      return plain("入力の形式が正しくありません。", "理由は 1000 文字までにしてください。");
    default:
      return plain("判断を保存できませんでした。", "時間をおいて、もう一度試してください。");
  }
}

// --- 修正案の下書き（POST /findings/{id}/repairs） -----------------------------------

export function draftError(e: unknown): PlainError {
  const n = network(e);
  if (n) return plain(n, "通信を確かめてから、もう一度試してください。");
  const err = e as ApiError;
  const c = common(err);
  if (c) return plain(c, "");
  switch (err.code) {
    case "ai_disabled":
      return plain("このプロジェクトでは、AI に修正案を頼むことが許可されていません。", "ポリシーで AI の利用を有効にするかどうかを、管理する人と決めてください。");
    case "agent_cli_disabled":
      return plain("設定されている AI（AI エージェントの CLI）は、いまは使えません。", "閉じ込める仕組みが確かめられるまで使えません。運用する人と、別の AI の設定を検討してください。", policyReasons(err.message));
    case "not_allowed":
      return plain("いまはポリシーで、この操作が許可されていません。", "下の理由を確かめ、ポリシーを見直してから、もう一度試してください。", policyReasons(err.message));
    case "not_confirmed":
      return plain("確認済みの問題にだけ、修正案を頼めます。", "先に「確認済みにする」で判断を保存してください。");
    case "validation_error":
      return plain("入力の形式が正しくありません。", "コミットは 40 文字の番号、コードの抜き出しは 4000 文字まで、説明は 1000 文字までにしてください。");
    default:
      return plain("下書きを作れませんでした。", "時間をおいて、もう一度試してください。");
  }
}

// --- 送信（POST /repairs/{id}/send） ---------------------------------------------------

export function sendError(e: unknown): PlainError {
  const n = network(e);
  if (n) return plain(n, "通信を確かめてから、もう一度試してください。");
  const err = e as ApiError;
  const c = common(err);
  if (c) return plain(c, "");
  switch (err.code) {
    case "send_not_allowed":
      return plain("送信しませんでした。", "下の理由を確かめてください。内容を変えたとき・送り直すときは、下書きを作り直して確認し直してください。", policyReasons(err.message));
    case "send_content_required":
      return plain("確認した送信内容が届きませんでした。", "下書きを作り直してから、もう一度送ってください。");
    case "not_draft":
      return plain("この修正案は、すでに送信済みです。", "「修正の確認」で状態を確かめてください。");
    case "model_call_failed":
      return plain("AI からの返事を受け取れませんでした。送った内容の修正案はありません。", "送信先が動いているかを確かめてから、「内容を直す（確認をやり直す）」で下書きを作り直し、確認し直して送ってください（同じ確認では送り直せません）。");
    case "not_allowed":
    case "no_policy":
      return plain("いまはポリシーで、送信が許可されていません。", "下の理由を確かめ、ポリシーを見直してください。", policyReasons(err.message));
    default:
      return plain("送信できませんでした。", "時間をおいて、もう一度試してください。");
  }
}

// --- 差分の承認（POST /repairs/{id}/approve） -----------------------------------------

export function approveError(e: unknown): PlainError {
  const n = network(e);
  if (n) return plain(n, "通信を確かめてから、もう一度承認してください。");
  const err = e as ApiError;
  const c = common(err);
  if (c) return plain(c, "");
  const path = /forbidden path: (.+)$/.exec(err.message)?.[1];
  switch (err.code) {
    case "forbidden_path":
      return plain(
        "この差分は承認できません。変更してはいけないファイルを書き換えています。",
        "テスト・CI・設定・依存関係・秘密の置き場所などは、修正の差分では変えられません。該当するファイルの変更を差分から外してください。",
        path ? [`対象: ${path}`] : [],
      );
    case "test_weakening":
      return plain(
        "この差分は承認できません。テストや検査を弱める書き方（スキップ・検査の無効化など）が含まれています。",
        "テストや検査を止めずに直す差分にしてください。",
      );
    case "too_large":
      return plain("この差分は承認できません。変更する行が多すぎます（300 行まで）。", "直す範囲を絞った、小さな差分にしてください。");
    case "too_many_files":
      return plain("この差分は承認できません。変更するファイルが多すぎます（10 ファイルまで）。", "直す範囲を絞った、小さな差分にしてください。");
    case "rename_not_allowed":
      return plain("この差分は承認できません。ファイルの名前の変更・移動・複製は扱えません。", "既存のファイルの中身だけを直す差分にしてください。");
    case "add_delete_not_allowed":
      return plain("この差分は承認できません。ファイルの追加・削除は扱えません。", "既存のファイルの中身だけを直す差分にしてください。");
    case "no_files":
      return plain(
        "この差分は承認できません。どのファイルを変えるのかが読み取れません。",
        "「diff --git a/… b/…」で始まる、git の形式の差分を入れてください。",
      );
    case "non_canonical_path":
      return plain(
        "この差分は承認できません。ファイルのパスの書き方が正規の形ではありません（「./」「//」・前後の空白・制御文字など）。",
        "git diff が出力したままの差分（a/パス b/パス）を入れてください。",
      );
    case "malformed_header":
      return plain(
        "この差分は承認できません。ファイルの見出し（diff --git・---・+++ の行）が欠けているか、同じファイルを指していません。",
        "git diff が出力したままの差分を入れてください。",
      );
    case "malformed_hunk":
      return plain(
        "この差分は承認できません。変更のまとまり（@@ の行）の行数と、中身の行が合っていません。",
        "git diff が出力したままの差分を入れてください。",
      );
    case "line_break_in_line":
      return plain(
        "この差分は承認できません。行の途中に、改行として扱われうる文字（単独の CR・改ページ・行区切りなど）があります。",
        "差分の中の行は LF（または CRLF）でだけ区切ってください。",
      );
    case "control_character":
      return plain(
        "この差分は承認できません。追加する行に、制御文字または文字の向きを変える文字（双方向制御文字）が含まれています。",
        "見た目と実際の内容が食い違うおそれがあるため、これらの文字を除いた差分にしてください（タブは使えます）。",
      );
    case "invisible_character":
      return plain(
        "この差分は承認できません。追加する行に、画面に表示されない文字（幅の無い空白・書式文字・ハングルの埋め字など）が含まれています。",
        "承認の画面で見えない名前や文字列を作れるため、これらの文字を除いた差分にしてください。",
      );
    case "encoding_declaration":
      return plain(
        "この差分は承認できません。ファイルの 1・2 行目の文字コードの宣言（# -*- coding: … -*-）を追加・削除・変更しているか、宣言の効き方を変えています。",
        "宣言によっては、検査で見えるコードと Python が実行するコードが食い違います。ファイルの先頭 2 行の宣言（と BOM）には触れない差分にしてください。",
      );
    case "no_hunks":
      return plain("この差分は承認できません。変更の中身（@@ で始まる部分）が無いファイルがあります。", "既存のファイルの中身を直す差分にしてください。");
    case "duplicate_files":
      return plain("この差分は承認できません。同じファイルが 2 回以上出てきます。", "ファイルごとに 1 つにまとめた差分にしてください。");
    case "empty_patch":
      return plain("差分が空です。", "承認する差分を入れてください。");
    case "sha_mismatch":
      return plain(
        "対象のコミットが、修正案を作ったときと違います。承認は記録していません。",
        "コミットの番号を、修正案を作ったときと同じものにしてください。コードが変わったなら、修正案を作り直してください。",
      );
    case "not_awaiting_approval":
      return plain("この修正は、いまは承認を待っていません（すでに承認済みなど）。", "ページを読み込み直して状態を確かめてください。");
    case "not_allowed":
    case "no_policy":
      return plain("いまはポリシーで、承認が許可されていません。", "下の理由を確かめ、ポリシーを見直してください。", policyReasons(err.message));
    case "validation_error":
      return plain("入力の形式が正しくありません。", "コミットは 40 文字の番号、差分は 200000 文字までにしてください。");
    default:
      return plain("承認できませんでした。", "時間をおいて、もう一度試してください。");
  }
}

// --- 確かめる（POST /repairs/{id}/verify-run） ---------------------------------------

/** 修正の状態が変わらず（承認済みのまま）、同じ修正をもう一度確かめられる失敗か。 */
export function verifyRetryable(e: unknown): boolean {
  if (!(e instanceof ApiError)) return false; // 途中で切れたときは、終わったかどうかが分からない
  return (
    e.code === "verify_not_allowed" ||
    e.code === "csrf_failed" ||
    e.code === "unauthenticated" ||
    e.status === 401
  );
}

export function verifyError(e: unknown): PlainError {
  const n = network(e);
  if (n) {
    return plain(
      "画面と AEGIS のあいだの通信が途中で切れました。確かめる処理が終わったかどうかは、この画面では分かりません。",
      "少し待ってから「修正の確認」を開き直し、結果が出ているかを確かめてください。",
    );
  }
  const err = e as ApiError;
  const c = common(err);
  if (c) return plain(c, "");
  switch (err.code) {
    case "verify_not_allowed":
      return plain(
        "確かめる処理を始められませんでした。何も実行していません。",
        "下の理由を解消してから、もう一度試してください。",
        policyReasons(err.message),
      );
    case "apply_failed":
      return plain(
        "承認した差分を、隔離したコピーに当てられませんでした（コードの中身が差分と合いません）。この修正は「確かめる処理が止まった」状態になりました。",
        "対象のコミットに合う差分で、修正案を作り直してください。",
      );
    case "patch_tampered":
    case "no_patch":
      return plain(
        "保存してある承認済みの差分が、承認したときの内容と一致しません（または見つかりません）。確かめる処理は行っていません。",
        "差分の保存場所が書き換えられていないかを管理する人に確かめてもらい、修正案を作り直してください。",
      );
    case "snapshot_failed":
      return plain(
        "承認したときのコミットを取り出せませんでした。この修正は「確かめる処理が止まった」状態になりました。",
        "登録したリポジトリにそのコミットが残っているかを確かめてください。",
      );
    case "not_approved":
      return plain("この修正は、まだ承認されていないか、すでに確かめ終わっています。", "ページを読み込み直して状態を確かめてください。");
    default:
      if (err.status === 502 || err.status === 504) {
        return plain(
          "画面と AEGIS のあいだの通信が時間切れになりました。確かめる処理が終わったかどうかは、この画面では分かりません。",
          "少し待ってから「修正の確認」を開き直し、結果が出ているかを確かめてください。",
        );
      }
      return plain("確かめる処理を最後まで行えませんでした。直ったとはみなしていません。", "記録を確かめてから、もう一度試してください。");
  }
}

// --- 送信先（ADR-015 / AL-043） -------------------------------------------------------

export function destinationText(location: string): { label: string; detail: string; external: boolean } {
  switch (location) {
    case "none":
      return { label: "どこにも送りません（試験用のモデル）", detail: "この端末の中の試験用のモデルが答えます。外へは送りません。", external: false };
    case "local":
      return { label: "この端末の中で動くモデル", detail: "この端末（ループバック）の中のモデルに送ります。端末の外へは送りません。", external: false };
    case "external":
      return { label: "この端末の外のサービス", detail: "インターネットの先のサービスに送ります。送った内容は、そのサービスの扱いに従います。", external: true };
    default:
      return { label: "送信先の種類が分かりません", detail: "送る前に、管理する人に送信先の設定を確かめてもらってください。", external: true };
  }
}
