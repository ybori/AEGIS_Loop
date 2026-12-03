# ADR-016 手入力の検証 API（POST /repairs/{id}/verify）の廃止

- 状態: 修正つきで採用（2026-12-03、ADR-034 の AI レビュー）
- 日付: 2026-11-30
- 関連: AL-021, AL-038, ADR-013, FR11, T11, [API 赤チーム検証](../evidence/redteam-api.md), [入力の赤チーム検証](../evidence/redteam-inputs.md)

## 背景
AL-021 の `POST /repairs/{id}/verify` は、元・候補の検査成功可否、テスト結果、重大指摘の指紋を**呼び出し側が申告**し、
その申告から verified を判定する。AL-038 で、承認済み差分を隔離コピーへ適用して元と候補を独立に再検査する
`POST /repairs/{id}/verify-run` を実装したため、手入力の経路は不要になった。

API 赤チーム検証では、この経路で「実行していない run を成功と申告して verified にする」攻撃が成立した（run の存在・完了・
対象コミットの確認を追加して塞いだ）。それでも、テスト結果と指紋は申告のままで、検証の独立性（FR11「独立した固定テストで検証」）を満たさない。

## 決定
- 製品では手入力の検証 API を使えなくする。呼ばれた場合は本文の内容を見る前に 404 `manual_verify_removed` を返す。
- 検証は `verify-run` だけとする。
- 既存の固定試験（AL-021 の判定経路、公開・赤チーム試験の前提づくり）を壊さないため、`Settings.test_only_manual_verify`
  （既定 false）が true のときだけ従来の処理を通す。この設定は**コードからのみ**指定でき、`config.toml` に書かれていれば起動時に拒否する。
- 判定ロジック（`aegis_core.verification.verify`）は変更しない。

## 影響
- 利用者・UI はこの API を使っていない（Web UI からの呼び出しなし）。
- 試験コードでは従来の経路を明示的に有効化して使い続ける。将来、試験を `verify-run` の代役（検査器・テスト実行の差し替え）へ移したら、エンドポイントの処理自体を削除する。

## 残リスク
- 試験専用の設定が誤って本番の構成コードで指定される可能性（`config.toml` からは不可。`create_app` に Settings を直接渡すコードだけ）。

## 決定（2026-12-03、ADR-034 の AI レビュー。人間のレビューではない）
P0 の AI レビュー（[記録](../review/P0-ai-review-2026-12-03.md) §3、[ADR-034](ADR-034-ai-review-for-p0.md) 条件 7）の推奨に従い、次の修正をつけて採用する。番号つきの項目は規範（守るべき決まり）で、元の決定と食い違う所はこちらが優先する。各項目に、2026-12-03 にコードで確かめた状態と、直す Issue を書く。

1. **決定の記述を直す**: 「本文の内容を見る前に 404 を返す」は正しくない。FastAPI が先に本文とパスの形を検証するため、形が不正なら 422 を返し、
   形が正しければ 404 `manual_verify_removed` を返す（`apps/api/src/aegis_api/routes/repairs.py` の `verify_repair`。AI レビュー G6-F7）。
   どちらの場合も、判定・記録・状態の変更はしない。決まりは「試験専用の設定が無ければ、判定の処理に入らずに 404 を返す」と読む。
   - 状態: 満たしている（記述の修正だけ。`tests/integration/test_manual_verify_removed.py`）。
2. **ハンドラを消す日程を決める**: 試験専用の設定 `test_only_manual_verify` を使う試験（`test_publish_api.py`・`test_verify_api.py`・
   `test_redteam_api.py`・`test_approval_invalidation.py`・`test_manual_verify_removed.py`）を `verify-run` の代役へ移し、その後でエンドポイントの
   処理と設定を消す。
   - 状態: **未達**。日程は決まっていない。直す Issue は **AL-126**（TODO）。それまでは、設定を `config.toml` から指定できないこと（起動時に拒否）で守る。

採否の判断はレビュー用エージェントの推奨を AI が記録したもので、人間のレビューではない（ADR-034 条件 6）。修正の Issue が統合された後も、別の新しい文脈のエージェントの再レビュー（ADR-034 条件 4）が済むまで、その項目を「満たした」とは確定しない。
