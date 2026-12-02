// API 応答の型（apps/api のモデルに対応）。
export interface SessionState {
  authenticated: boolean;
  expires_at: string | null;
}
export interface Project {
  id: string;
  name: string;
  display_path: string | null;
  registered_commit_sha: string | null;
  owner_attested_at: string | null;
  status: string;
  created_at: string;
}
export interface ProjectList {
  items: Project[];
  next_cursor: string | null;
}
export interface Finding {
  id: string;
  project_id: string;
  category: string;
  severity: string;
  confidence: string;
  status: string;
  first_seen: string;
  last_seen: string;
  decision_reason: string | null;
  risk_expires_at: string | null;
  headline: string;
  category_label: string;
  // 指摘の出どころ（AL-046）: aegis = AEGIS の検査 / external = 外部から取り込んだ指摘
  source: "aegis" | "external";
  source_name: string | null;
}
export interface FindingList {
  items: Finding[];
  next_cursor: string | null;
}
export interface DigestItem {
  headline: string;
  category_label: string;
  severity: string;
}
export interface WeeklyDigest {
  period_start: string;
  period_end: string;
  needs_action: DigestItem[];
  fixed: DigestItem[];
  unknowns: string[];
  headline: string;
}

export const SEVERITY_LABEL: Record<string, string> = {
  critical: "早めに対応",
  high: "早めに対応",
  medium: "確認推奨",
  low: "低",
  info: "低",
  unknown: "影響不明",
};

// --- 外部の指摘の取り込み（AL-044 / AL-046） ---
export interface ImportCounts {
  total_results: number;
  imported: number;
  dropped_unknown_path: number;
  dropped_invalid: number;
  skipped_non_failure: number;
  merged_duplicates: number;
  summarized_fixed: number;
}
export interface SarifImportResult {
  run: { id: string; status: string; commit_sha: string };
  counts: ImportCounts;
}

// --- 修正と確認結果（AL-046） ---
export type VerificationResultCode = "pass" | "fail" | "unknown";
// host_judged = ホスト側で判定する再現テスト（AL-073）
export type TestBasisCode = "in_process" | "host_judged" | "none";
// verify-run の応答 tests_not_run（ADR-028）。静的境界の受け入れなし / 境界の実測が VERIFIED でない /
// 対象のテスト実行の受け入れなし
export type TestsNotRunCode = "static_not_accepted" | "boundary_not_verified" | "tests_not_accepted";
export interface RepairFinding {
  id: string;
  headline: string;
  category_label: string;
  source: "aegis" | "external";
  source_name: string | null;
}
export interface RepairSummary {
  id: string;
  status: string;
  created_at: string;
  finding: RepairFinding;
  verification_result: VerificationResultCode | null;
  verified_at: string | null;
}
export interface RepairList {
  items: RepairSummary[];
  next_cursor: string | null;
}
export interface VerificationReasonText {
  code: string;
  text: string;
  action: string;
  known: boolean;
}
export interface VerificationDetail {
  repair_id: string;
  repair_status: string;
  verification_id: string;
  result: VerificationResultCode;
  reasons: string[];
  created_at: string;
  repair_created_at: string;
  baseline_run_id: string;
  candidate_run_id: string;
  repro: {
    used: boolean;
    baseline: string | null;
    candidate: string | null;
    baseline_label: string | null;
    candidate_label: string | null;
  };
  // 判定に使ったテストの結果の根拠（AL-072・AL-073）。in_process = 対象と同じプロセスで動くテスト、
  // host_judged = ホスト側で判定する再現テスト、none = テストを使っていない。
  // 記録の無い古い確認は null
  test_basis: TestBasisCode | null;
  finding: RepairFinding;
  explanation: {
    headline: string;
    lead: string;
    next_action: string;
    steps: string[];
    reasons: VerificationReasonText[];
    repro_expectation: string | null;
    // 判定の根拠の注記（サーバーの固定文）。注記の無い根拠・記録なしは null
    test_basis_note: string | null;
  };
}

// 修正の状態（一覧の表示用。判定の言い回しはサーバーの固定文を使う）
export const REPAIR_STATUS_LABEL: Record<string, string> = {
  draft: "下書き",
  awaiting_approval: "差分の承認待ち",
  approved: "承認済み・まだ確かめていない",
  verifying: "確かめている途中",
  verified: "確認済み",
  rejected: "取り込み見送り",
  failed: "確かめる処理が止まった",
  awaiting_publish: "公開の承認待ち",
  published: "公開済み",
};

export const RESULT_LABEL: Record<VerificationResultCode, string> = {
  pass: "塞がったことを確認",
  fail: "塞がっていない",
  unknown: "確かめられなかった",
};

export function sourceLabel(f: { source: string; source_name: string | null }): string {
  return f.source === "external" ? `外部: ${f.source_name ?? "名前なし"}` : "AEGIS の検査";
}

// --- 画面からの操作（AL-047） ---
export interface Destination {
  provider: string;
  host: string;
  model: string;
  // none = どこへも送らない（試験用） / local = この端末内 / external = 端末外
  data_location: string;
}
export interface RepairDraft {
  repair_id: string;
  status: string;
  send_preview: string;
  send_digest: string;
  destination: Destination | null;
}
export interface RepairOut {
  id: string;
  status: string;
  rationale: string | null;
  candidate_diff?: string | null;
}
export interface VerifyOut {
  id: string;
  status: string;
  result: VerificationResultCode;
  reasons: string[];
  test_basis: TestBasisCode;
  // ADR-028（AL-075）: 対象のテストを実行しなかった理由。実行したなら null（画面ではまだ表示しない）
  tests_not_run: TestsNotRunCode | null;
}
