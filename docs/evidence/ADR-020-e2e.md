# ADR-020 の通しの確認: 外部の指摘 → 修正 → 再現テストで判定（2026-12-01）

試験: `tests/integration/test_external_finding_e2e.py`（実コンテナ。docker と固定イメージが無ければ skip）。

対象は合成プロジェクト。`app/perm.py` の `can_delete` に認可チェックが無い（誰でも削除できる）。
AEGIS の固定検査では見つからない種類のため、再検証の検査器は「指摘 0 件で成功」する代役を使った。

流れ: SARIF（取り込み元 `manual-review`、ruleId `authz-missing-owner-check`）を取り込む → 指摘を確認済みにする →
修正の下書き・送信（モック）→ 差分を承認 → `verify-run`（隔離コピーへ適用、元・修正後を別々に検査、`tests/` と `security_tests/` を実行）。

| 差分 | 結果 | 理由 |
|---|---|---|
| 所有者だけ削除できるよう修正 | **pass / verified** | 再現テストが元で失敗し修正後で合格、通常のテストは両方合格 |
| コメントだけ変更（直していない） | fail | `repro_still_fails` |
| 全員の削除を拒否（機能を壊す） | fail | `candidate_tests_not_passed`（所有者の削除が通常のテストで失敗） |

3 件とも実コンテナ（`--network none` 等の既定の境界、合言葉付きの結果）で 8.4 秒。
