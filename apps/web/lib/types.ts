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
