# AL-021 独立再検証の記録

- 実施日: 2026-11-30 / 実装: `aegis_core.verification`、`apps/api/src/aegis_api/repairs.py`(record_verification), `routes/repairs.py`(verify)

## 方式（FR11, T11）
- 元コミットと候補コミットを、同じ固定テストマニフェストと同じ検査プロファイルで、別々の run で検査した結果を比較。
- verified は次を全て満たすときだけ: 対象の指摘が候補で解消／元・候補とも固定回帰テスト成功／マニフェスト一致／候補に重大な新規指摘なし／差分承認済み。
- 失敗なら fail、テスト不明が含まれれば unknown。いずれも verified/resolved にしない（02-design §8）。
- 結果は Verification（baseline_run_id ≠ candidate_run_id、manifest sha256）に記録。pass で repair=verified、それ以外で rejected。承認済みでないと検証不可。

## 試験
- 単体 tests/unit/test_verification.py（safety、10件）: 全条件 pass、対象未解消 fail、候補/元テスト失敗、テスト不明→unknown、マニフェスト不一致、新規重大指摘、検査未完了、未承認、既存の重大指摘は新規扱いしない。
- API tests/integration/test_verify_api.py（safety、5件）: pass で verified、fail で rejected、unknown で rejected(verifiedにしない)、同一run拒否、未認証拒否。

全体: `scripts/check-python.sh` safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- 実際の差分適用・隔離環境でのテスト実行（git apply → scan → test）は worker 実装（AL-023/037 と併せて）。本 Issue は結果の判定と記録。
- 固定テストマニフェストの生成・保管（AI が弱められない場所）は配布時に確定（AL-031）。
