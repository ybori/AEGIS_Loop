# AL-038 差分の隔離適用と独立再検証の記録

- 実施日: 2026-11-30 / 設計: ADR-013（提案・レビュー待ち）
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
6. 固定テスト: 境界 VERIFIED かつ `accept_container_test_boundary=true` のときだけ、ダイジェスト固定の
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
