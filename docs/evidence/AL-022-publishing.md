# AL-022 Git ブランチと PR 連携の記録

- 実施日: 2026-11-30 / 実装: `aegis_core.publishing`、`apps/api/src/aegis_api/repairs.py`(record_publish), `routes/repairs.py`(publish)

## 方式（FR12, T12）
- 公開先は `aegis/` 接頭辞のブランチのみ。main/master/develop 等の保護ブランチと非接頭辞ブランチを拒否。
- 公開は repair が verified、対象コミット SHA が現在の HEAD と一致、公開承認ありのときだけ。
- ブランチ名は小文字・限定文字のみ（スペース・大文字・`..` 等を拒否）。
- 公開用権限（Git 資格情報）は公開工程だけに分離（権限表 AL-003）。判定・状態遷移・監査のみ本体で行い、実 push/PR は公開アダプター。

## 試験
- 単体 tests/unit/test_publishing.py（safety、15件）: 正常、保護/非接頭辞ブランチ、不正ブランチ名、SHA不一致、未検証、未承認、不正SHA。
- API tests/integration/test_publish_api.py（safety、7件）: aegis/ ブランチへ公開(published)、main/master/feature 拒否、SHA不一致拒否、未承認拒否、未認証拒否。

### 検出力確認（ミューテーション）
- 保護ブランチ判定を無効化 → 保護ブランチ拒否テストが失敗。SHA 照合を無効化 → SHA不一致テストが失敗。戻して全件 PASS。

全体: `scripts/check-python.sh` safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- 実際の push / PR 作成（GitHub 連携）は公開アダプター未実装。本 Issue は判定・承認・状態まで。
- PR 本文のテンプレート・レビュアー指定は配布時（AL-031）に整備。
