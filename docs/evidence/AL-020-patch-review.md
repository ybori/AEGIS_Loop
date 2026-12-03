# AL-020 差分検査と修正レビューの記録

- 実施日: 2026-11-30 / 実装: `aegis_core.patching`、`apps/api/src/aegis_api/repairs.py`(approve_patch), `routes/repairs.py`
- **更新（2026-12-03、AL-123）**: 本文は 2026-11-30 時点の記録。その後の変更を末尾の「2026-12-03 の時点との違い」にまとめた。
  本文の件数（23 件・12 種・6 件）は 2026-11-30 時点の実測のまま。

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
- 差分の実適用（git apply）と適用後の再検証は AL-021（隔離環境）。（**古い**: 適用は `git apply` を使わない自前の厳密な適用器で、AL-038 で実装した。ADR-013）
- 弱体化検出はヒューリスティック。固定テストマニフェストのハッシュ照合は AL-021 で併用。

## 2026-12-03 の時点との違い（AL-123 で追記。コードは `51e684d` で確かめた）
1. **適用**: `git apply` は使わない。`packages/core/src/aegis_core/applier.py`（AL-038）が、検証器と同じ解析（AL-079）で、文脈が完全に一致するときだけ
   作業コピーに当てる。対象リポジトリには書かない（ADR-013 決定 1・2）。
2. **検証の規則の追加**（`packages/core/src/aegis_core/patching.py`）:
   - AL-057: リポジトリ直下の標準ライブラリ名のファイル・`Dockerfile`・`Makefile` の変更を拒否。
   - AL-072: 内省・結果記録の無効化の語（`_getframe` 等 25 語）を禁止語に追加（ADR-026）。
   - AL-079: 検証器と適用器の解釈（パスの正規の形・ヘッダー・ハンクの行数）を揃えた。
   - AL-084: 行の定義を 1 つにし、ハンクの行の中の単独の `\r` 等・追加行の制御文字を拒否。禁止語は NFKC で正規化した行でも照合。
   - AL-086: 禁止パスの前方一致・後方一致を大文字と小文字を区別せずに照合。
   - AL-098: 符号化の宣言（PEP 263）を変える差分と、追加行の見えない文字を拒否。
   - AL-120: テスト・CI の定義・コンテナの定義・環境と依存のファイルを、木のどこにあっても拒否（G5-F1）。符号化の宣言の判定を Python の字句解析と同じ改行（単独の CR を含む）で行い、単独の CR の後ろの宣言も検査・再検証の書き出しで欠けにし、そうした差分は検証器・適用器も通さない（G5-F2、`source_encoding.py`、`tests/integration/test_encoding_cookie_line_breaks.py`）。
3. **承認の失効**: 承認したときのポリシーのダイジェストと期限を記録し、今と違えば 409 `approval_stale`（AL-120、G5-F3。`repairs.require_patch_approval`）。
4. **試験の件数**（2026-12-03 に `uv run pytest --collect-only -q` で数えた）: `tests/unit/test_patching.py` 33、`test_patching_shadowing.py` 30、
   `test_patching_introspection.py` 60、`test_patch_consistency.py` 81、`test_patch_line_breaks.py` 96、`test_patching_forbidden_case.py` 63、
   `test_patch_encoding_cookie.py` 98、`test_patch_invisible_chars.py` 29、`test_patching_forbidden_tree.py` 86、
   `tests/integration/test_repair_approve.py` 6、`test_approval_invalidation.py` 8。
5. **T18 の証跡は、この記録には無い**。AL-020 の Issue は試験に T18（リポジトリ内・検査器の出力の命令文が AI の指示や道具の権限に影響しない）を
   挙げるが、この記録は T10 だけを示す。T18 に当たる試験は AL-019・AL-043 のもの（`tests/integration/test_repairs_send.py`・
   `test_model_providers_api.py`）。AL-020 の差分検証が T18 を満たすことを、この記録だけでは示せない。
6. **残る制限**: 禁止パスは拒否の一覧（deny-list）で、一覧に無い自動実行のファイルは通る（AL-120 の既知の制限）。弱める語の検出は経験則で、
   言い換えには効かない。
