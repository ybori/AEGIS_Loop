# AL-038 差分の隔離適用と独立再検証の記録

- 実施日: 2026-11-30 / 設計: ADR-013（2026-11-30 時点は提案。2026-12-03 に ADR-034 の AI レビューで修正つきで採用）
- **更新（2026-12-03、AL-123）**: この記録の本文は 2026-11-30 時点のもの。その後に廃止・変更された設定と API を、下の「2026-12-03 の時点との違い」に
  まとめ、本文の該当箇所に注を付けた。件数・試験結果の数値は 2026-11-30 時点の実測のまま（今の数値ではない）。
- 実装: `apps/api/src/aegis_api/snapshot.py`, `packages/core/src/aegis_core/applier.py`,
  `apps/api/src/aegis_api/test_runner.py`, `apps/api/src/aegis_api/verify_worker.py`,
  `apps/api/src/aegis_api/repairs.py`（差分本文の保存と改ざん検出）, `routes/repairs.py`（`POST /repairs/{id}/verify-run`）

## 流れ（FR11, T11）
1. 既定拒否の安全判定（`verify_repair` がポリシーで許可、静的コンテナ境界が VERIFIED、承認済み）。拒否は監査に `denied`。
2. 承認時に保存した差分本文（`artifacts/patches/<sha256>.diff`）を読み、ファイルの sha256 と承認時の patch_digest の両方を照合。
3. 承認時コミットを gitsafe の `ls-tree` / `cat-file --batch` だけで「元」「候補」の 2 か所へ書き出す。
   checkout・フィルター・フック・fsmonitor は起動しない。シンボリックリンク・submodule は書き出さない。
4. 候補にだけ独自の厳密適用器で差分を当てる（`git apply` 不使用、validate_patch 必須、文脈完全一致、全ファイル検証後に書き込み）。
5. 元・候補を別 run として同じ検査器で検査。検査器の例外は「検査不能」として記録（合格にしない）。候補の結果は指摘一覧に取り込まない。
6. 固定テスト: 境界 VERIFIED かつ `accept_container_test_boundary=true` のときだけ（**廃止**: 今は 2 つの設定が要る。下の違い 1）、ダイジェスト固定の
   python:3.13-slim で `python -m unittest discover` を実行（`--network none --read-only --cap-drop ALL --user 65534` 等、スナップショットは読み取り専用マウント）。
   それ以外・テスト 0 件・タイムアウトは unknown。
7. AL-021 の `verify()` で判定し Verification を記録。作業ディレクトリは成否にかかわらず削除。

## 試験（すべて合成フィクスチャ）
| ファイル | 件数 | 内容 |
|---|---|---|
| tests/integration/test_snapshot.py | 6 | 作業ツリーではなくコミット内容、symlink を辿らない、smudge/process フィルター・fsmonitor・post-checkout フック不実行、書き出し先は空、不正 rev 拒否、実行ビット保持 |
| tests/unit/test_applier.py | 11 | 実 `git diff` 出力 6 種と同一結果、文脈不一致・途中失敗の原子性・禁止パス・symlink・存在しないファイルを拒否 |
| tests/unit/test_test_runner.py | 11 | 境界×受け入れの組合せでのみ実行、マニフェストがテスト変更を検出、テスト無し/docker 無しは unknown、実コンテナで passed/failed、コンテナ内からネットワーク接続とスナップショット書き込みが失敗 |
| tests/integration/test_verify_worker.py | 12 | 修正で verified かつ対象リポジトリ不変・作業ディレクトリ削除・指摘は 1 件のまま、直らない差分/新たな重大指摘/候補テスト失敗は fail、古い差分は apply_failed で repair=failed、保存差分の改ざんは patch_tampered、未承認は 409、検査失敗・検査器例外・テスト未受け入れは verified にならない、ポリシー未許可・境界未確認は 403 と監査 |

全体: `scripts/check-python.sh` 497 passed / 1 skipped（Trivy の DB 取得がこの環境のプロキシで失敗。safety マーカーではない）、safety SKIP なし。
ruff 0.17.6（check / format --check）、mypy strict 成功。

## 付随変更
- `ScannerAdapter.name` を読み取り専用プロパティに変更（frozen dataclass の実アダプターを型上も受け付けるため。挙動変更なし）。

## 既知制限
- 既定の検査器は Semgrep + Gitleaks（静的）。Trivy・動的検査は再検証に含めない。
- 固定テストは `python -m unittest` のみ（pytest 等は未対応）。依存パッケージの導入は行わないため、外部依存のあるテストは失敗（= verified にならない）。
- 実行は同期（API リクエスト内）。大規模リポジトリでは時間がかかる。キュー化は今後の課題。
- 手入力で結果を渡す旧 `POST /repairs/{id}/verify`（AL-021）は残置。運用では `verify-run` を使う前提で、旧エンドポイントの扱いは ADR-013 のレビューで決める。
  （**古い**: ADR-016 で製品から外した。下の違い 2）

## 2026-12-03 の時点との違い（AL-123 で追記。コードは `51e684d` で確かめた）
1. **受け入れ設定**: `accept_container_test_boundary` は廃止した（ADR-028、AL-075）。固定テストを動かすには、静的境界の実測が VERIFIED で、
   `accept_static_container_boundary` と `accept_target_test_execution` の両方が true であることが要る（`apps/api/src/aegis_api/test_runner.py` の
   `select_test_runner`）。旧キーは 1 版の間だけ `accept_static_container_boundary` の別名として読み、テスト実行の受け入れにはならない
   （`apps/api/src/aegis_api/settings.py` の `LEGACY_STATIC_BOUNDARY_KEY`）。
2. **手入力の検証 API**: `POST /repairs/{id}/verify` は ADR-016 で製品から外した。試験専用の設定 `test_only_manual_verify`（`config.toml` からは
   指定できない）が無ければ 404 `manual_verify_removed` を返す（`apps/api/src/aegis_api/routes/repairs.py` の `verify_repair`。本文の形が不正なら
   先に 422）。検証は `verify-run` だけ。
3. **テストの実行**: `python -I -B` で動かす（AL-057、`test_runner._PYTHON_FLAGS`）。依存パッケージは、3 つ目の設定
   `accept_test_dependency_install` があるときだけ PyPI の wheel を導入して使える（ADR-014、AL-042）。上の既知制限「依存パッケージの導入は行わない」は、
   この設定が無いときの動作として今も正しい。
4. **再検証の検査器**: 既定は Semgrep と Gitleaks。設定で Bandit・Opengrep を有効にしていれば再検証にも含める（ADR-017・ADR-019、
   `routes/repairs.py` の `_default_verify_scanners`）。
5. **承認の失効**: 承認したときのポリシーのダイジェスト・期限が今と違えば、適用・検証の前に 409 `approval_stale` で止める（AL-120、
   `repairs.require_patch_approval`）。
6. **差分の検証**: 禁止パス・禁止語は AL-057・079・084・086・098・120 で増えた（[AL-020 の記録](AL-020-patch-review.md) の追記）。
7. **試験の件数**: 2026-12-03 に `uv run pytest --collect-only -q` で数えた件数は、`tests/integration/test_snapshot.py` 8 件、
   `tests/unit/test_applier.py` 36 件、`tests/unit/test_test_runner.py` 11 件、`tests/integration/test_verify_worker.py` 15 件。
   上の表の件数（6・11・11・12）は 2026-11-30 時点のもの。
