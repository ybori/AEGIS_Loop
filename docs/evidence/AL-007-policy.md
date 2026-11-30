# AL-007 ポリシー評価の記録

- 実施日: 2026-11-30 / 実装: `apps/api/src/aegis_api/`（policy, boundaries, routes/policy）、`aegis_core.safety`（AL-003）

## 方式（FR02, NFR12）
- ポリシーは project_id ごとにバージョン管理（`PUT /policy` で新版、GET で最新版）。
- 内容から正規ダイジェストを計算（許可操作は集合として順序非依存）。承認・run はこのダイジェストに紐付ける。
- `POST /preflight` が DB の最新ポリシー・プロジェクトの登録/所有状態・隔離境界から
  `SafetyContext` を組み、`aegis_core.safety.evaluate`（既定拒否）で開始可否を返す。
- 境界状態は `boundaries.current_boundaries`：静的コンテナは設定での明示受け入れ時のみ VERIFIED、
  動的 VM は常に UNVERIFIED（AL-009 まで動的・能動機能は無効）。
- 期限なし・UTC 以外の expires_at は 422 で拒否（期限必須）。

## 受入基準と試験
| 受入基準 / T02 | 試験 | 結果 |
|---|---|---|
| 失効済み（期限切れ）許可でジョブ開始不可 | test_t02_expired_policy_denies | PASS |
| ポリシー無しで開始不可 | test_t02_no_policy_denies | PASS |
| プロファイル不一致で開始不可 | test_t02_profile_mismatch_denies | PASS |
| 許可外操作で開始不可 | test_t02_operation_not_permitted_denies | PASS |
| 動的検査は境界未確認で開始不可 | test_dynamic_scan_denied_boundary_unverified | PASS |
| バージョン採番とダイジェスト変化 | test_policy_versions_increment_and_digest_changes | PASS |
| DB→スナップショット変換（取消・未知操作・壊れた JSON） | tests/unit/test_policy_mapping.py | PASS |

### 検出力確認（ミューテーション）
- 期限切れ判定を無効化 → `test_t02_expired_policy_denies` が失敗
- プロファイル一致判定を無効化 → `test_t02_profile_mismatch_denies` が失敗
- いずれも元に戻して全件 PASS

全体: `scripts/check-python.sh` 181 passed、safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- preflight は判定のみ。実際の run 生成・状態遷移は AL-008。
- 実行中のポリシー変更制限（409）は AL-008 の状態機械で扱う。
- 境界の実検証は AL-009。現状は設定による明示受け入れのみ。
