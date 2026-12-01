# AL-046 修正の確認を中心にした画面の記録

- 実施日: 2026-12-01 / 設計: ADR-011（4 層の表示）、ADR-020（修正の確認に重心・外部の指摘）
- 実装:
  - API: `apps/api/src/aegis_api/routes/repairs.py`（`GET /repairs/{id}/verification`、`GET /projects/{id}/repairs`）、
    `apps/api/src/aegis_api/routes/findings.py`（`source` / `source_name`）、`apps/api/src/aegis_api/explanation_service.py`（`finding_source`）
  - 固定文: `config/explanations/verification-reasons.json`、読み込み `packages/core/src/aegis_core/verification_texts.py`
  - 画面: `apps/web/app/repairs/page.tsx`、`apps/web/app/import/page.tsx`、`apps/web/app/findings/page.tsx`、`apps/web/components/Nav.tsx`、
    `apps/web/lib/types.ts`、`apps/web/lib/api.ts`、`apps/web/next.config.ts`

## 方法
1. 確認結果は `verifications` の最新行（結果・理由コード）と、同じ時刻の監査 `repair.repro_tests`（再現テストの結果の種類だけ）から組み立てる。
   DB の列は追加していない（マイグレーションなし）。差分・修正案・指摘の要約・パスは返さない。
2. 指摘の出どころは説明キー（`external:<名前>/<ルール>`、AL-044）から決める。それ以外は AEGIS の検査。
3. 判定結果 3 種・理由コード 15 種・手順 5 種・テスト結果 3 種の文を 1 つの JSON に置き、起動時に欠落と禁止語（`FORBIDDEN_TERMS`）を検査する。
4. 画面は 4 層。「確かめられなかった」は黄色の破線枠・「?」・「直ったとはみなしていません」で、成功（緑・「✓」）と区別する。
5. 画面からの API 呼び出しは `next.config.ts` の転送で同一オリジンにした（CSP `connect-src 'self'` と SameSite=Strict の Cookie のまま動く）。
   API 側の接続元・Host・Origin・CSRF の検査は変えていない。

## 結果（この環境で実行）
| 項目 | 結果 |
|---|---|
| `tests/integration/test_repair_views_api.py`（11 件、safety） | 合格 |
| `tests/unit/test_verification_texts.py`（10 件、safety） | 合格 |
| `scripts/check-python.sh`（全体） | 合格、「safety tests: no skips」 |
| `uv run ruff check .` / `ruff format --check .` / `mypy` | 合格 |
| `npm run lint` / `typecheck` / `build`（apps/web） | 合格 |
| 画面の煙試験 `apps/web/e2e/smoke.mjs` | 全チェック合格 |

煙試験の手順（再現用。合成データと決定的な代役だけを使い、外部へ接続しない）:
```bash
uv run python scripts/ui_smoke_api.py <空のディレクトリ>          # 127.0.0.1:8765 で待ち受け
(cd apps/web && npm run build && npx next start --hostname 127.0.0.1 -p 3000)
(cd apps/web && NODE_PATH=$(npm root -g) node e2e/smoke.mjs <空のディレクトリ>/login-secret <画像の保存先>)
```
確かめたこと: ログイン、修正一覧（塞がった・塞がっていない・未確認・確かめられなかった・再現テストで塞がった）、
詳細が既定で閉じている、「確かめられなかった」に成功の文言・緑の表示が無い、外部の出どころ表示、
取り込みの JSON エラー・成功（1 件取り込み・1 件はコミットに無いファイル）・2 回目の 409 の平易な表示、
禁止語が無い、画面外への通信が無い、幅 390px で横スクロールが出ない。Playwright は環境に入っているもの（chromium）を使い、依存には加えていない。
スクリーンショットはリポジトリに含めない。

## 既知の制限
- 画面から確認（verify-run）・承認・公開を起動する操作は無い（API のみ）。
- 非エンジニアの理解度テスト（T27）は未実施。文の分かりやすさは人のレビューに依存する。
- 未確認の修正を開くと、確認結果 API の 404 がブラウザのコンソールに出る（想定どおりの応答）。
- 再現テストの結果は監査の記録から読むため、監査が無い古い確認では「再現テストなし」と表示される。
