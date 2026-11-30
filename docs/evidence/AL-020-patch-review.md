# AL-020 差分検査と修正レビューの記録

- 実施日: 2026-11-30 / 実装: `aegis_core.patching`、`apps/api/src/aegis_api/repairs.py`(approve_patch), `routes/repairs.py`

## 方式（FR10, NFR02, T10）
- unified diff から変更対象を抽出し検証（validate_patch）:
  - 禁止パス（tests/ .github/ config/ infra/ migrations/ fixtures/、pyproject/lock/conftest/requirements/.env/scanners.lock.json 等）を拒否。
  - リネーム・ファイル追加削除を拒否（既存ファイルの最小修正のみ）。
  - サイズ上限（変更 300 行、10 ファイル）超過を拒否。
  - テスト・チェックを弱める変更（skip/xfail/assert True/# noqa/disable）を拒否。
  - 絶対パス・親参照を拒否。
- 承認は対象コミット SHA（repair.base_sha 一致）・差分ハッシュ・ポリシー版に紐付け、Approval に記録。SHA 変更で失効（409）。
- 承認済みでないと適用へ進めない。拒否は監査記録。適用自体（git apply）は隔離環境で AL-021。

## 試験
- 単体 tests/unit/test_patching.py（safety、23件）: 正常、CRLF 不変ダイジェスト、禁止パス 12 種、空、リネーム、追加削除、サイズ・ファイル数超過、弱体化 4 種。
- API tests/integration/test_repair_approve.py（safety、6件）: 正常承認で Approval 記録、SHA 不一致 409・Approval 0、禁止差分 3 種 422・Approval 0、未認証拒否。

### 検出力確認（ミューテーション）
- 禁止パス判定を無効化 → 禁止差分テストが失敗。SHA 照合を無効化 → SHA 不一致テストが失敗。戻して全件 PASS。

全体: `scripts/check-python.sh` safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- 差分の実適用（git apply）と適用後の再検証は AL-021（隔離環境）。
- 弱体化検出はヒューリスティック。固定テストマニフェストのハッシュ照合は AL-021 で併用。
