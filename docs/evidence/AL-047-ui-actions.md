# AL-047 画面からの修正の操作の記録

- 実施日: 2026-12-01 / 設計: ADR-011（4 層の表示）、ADR-015（送信先の表示）、ADR-016、ADR-020（修正の確認に重心）
- 実装:
  - 画面: `apps/web/app/findings/page.tsx`、`apps/web/app/repairs/page.tsx`、`apps/web/components/RepairSteps.tsx`、
    `apps/web/components/DiffView.tsx`、`apps/web/components/Verification.tsx`（AL-046 の表示を切り出し）、
    `apps/web/lib/actionTexts.ts`（理由コード → 平易な文）、`apps/web/lib/types.ts`、`apps/web/app/globals.css`、`apps/web/next.config.ts`
  - 煙試験: `scripts/ui_smoke_api.py`（`flow-app`・代役の追加）、`apps/web/e2e/actions.mjs`（新規）
  - API・DB: 変更なし

## 方法
1. 画面は既存の API（`PATCH /findings/{id}`、`POST /findings/{id}/repairs`、`POST /repairs/{id}/send`、`POST /repairs/{id}/approve`、
   `POST /repairs/{id}/verify-run`、`GET /repairs/{id}/verification`）だけを呼ぶ。変更操作は既存の CSRF ヘッダーを付ける。
2. 送信はサーバーが返した `send_preview`（伏せ字済み）と `destination` を表示し、確認のチェック後に `approved_digest` と
   抜き出し・説明を送る。サーバーは内容と送信先から計算し直したダイジェストが一致しなければ送らない（既存の判定）。
3. 承認・確認の拒否理由はサーバーの理由コードから平易な文を選ぶ（サーバーの英語の文をそのまま出さない）。
4. 煙試験の代役（開発専用）: 送信先は 127.0.0.1 の `openai_compatible` として表示し（実際には接続しない）、AI の代わりに
   `SmokeModel` が `app/tasks.py` の `bad()` を `good()` にする差分を返す。確認は `bad()` を含む行を報告する代役の検査器と、
   `app/tasks.py` に `bad()` が残っていれば再現テストを不合格にする代役のテスト実行器で行う。外部通信・コンテナは使わない。
   既存のシード（AL-046 の修正 5 件）も、実モデルと同じく抜き出しと説明を再送する形に直した。

## 結果（この環境で実行）
| 項目 | 結果 |
|---|---|
| `apps/web/e2e/actions.mjs`（新規、59 チェック） | 全チェック合格 |
| `apps/web/e2e/smoke.mjs`（AL-046 の煙試験） | 全チェック合格 |
| `npm run lint` / `typecheck` / `build`（apps/web） | 合格 |
| `uv run ruff check .` / `ruff format --check .` / `mypy` | 合格 |
| `scripts/check-python.sh` | 1273 件合格・1 件スキップ（`test_trivy_docker.py`: Trivy の DB 取得失敗、safety ではない）、「safety tests: no skips」 |

`actions.mjs` で確かめたこと（Chromium、Playwright 1.63.0、Node v22.23.5、幅 1280px と 390px、deviceScaleFactor 1）:
- SARIF の取り込み → 指摘を開くと状態「まだ判断していない」と 3 つの選択肢。理由が空なら保存不可、リスク受容は期限が空なら保存不可。
  保存後は「確認済みにする」が選択肢から消える。
- 下書き: 対象コミットに登録コミットが入っている。プレビューに `[REDACTED:` があり、入力した合成の値（`password=…`）は出ない。
  送信先に「この端末の中で動くモデル」・`127.0.0.1:9`・`smoke-local-model`・`local` が出る。チェック前は送信ボタン無効、チェック後に有効。
- 送信後: AI の差分を文字として表示（`+run(good())`）、パネル内に `script` 要素なし。承認欄に AI の案が入り、全行表示は 8 行・
  追加 1 行と削除 1 行に色・行番号 1 から。チェック前は承認ボタン無効。承認後、公開・マージ・取り込みのボタンなし、取り込みの注記あり。
- 「隔離した環境で確かめる」→「この修正で、指摘された穴が塞がったことを確かめました」「塞がったことを確認」、再現テスト「修正前 不合格 → 修正後 合格」。
- 差分を `tests/test_tasks.py` を変えるものに書き換えると確認のチェックが外れ、承認ボタンが無効に戻る。承認すると
  「この差分は承認できません。変更してはいけないファイルを書き換えています。」「対象: tests/test_tasks.py」「次にやること: …」を表示し、
  理由コードそのもの（`forbidden_path`）は表示しない。
- `/repairs` の承認待ちの修正に承認欄（入力前は無効）、公開・マージのボタンなし。
- 読者表示: `/repairs` に承認欄・チェックボックスなし、依頼の文あり。`/findings` に判断・送信・承認・確認のボタンと入力欄なし。
- 禁止語（安全です・問題ありません・完全に・必ず・絶対に・100% など）なし、画面外への通信なし、ダイアログなし、
  幅 390px の指摘の詳細・送信の確認・差分の承認・確認結果で横スクロールなし。
- ブラウザのコンソールのエラーは、未確認の修正の確認結果（404）と拒否した承認（422）の想定どおりの応答だけ。

再現手順（合成データと決定的な代役だけを使い、外部へ接続しない。`actions.mjs` は取り込みを行うため、毎回新しい作業ディレクトリで API を起動する）:
```bash
uv run python scripts/ui_smoke_api.py <空のディレクトリ>          # 127.0.0.1:8765 で待ち受け
(cd apps/web && npm run build && npx next start --hostname 127.0.0.1 -p 3000)
(cd apps/web && NODE_PATH=$(npm root -g) node e2e/actions.mjs <空のディレクトリ>/login-secret <画像の保存先>)
```
スクリーンショット（12 枚）はリポジトリに含めない。依存（package.json / uv.lock）は追加していない。

## 既知の制限
- AI の修正案（候補差分）と送る内容はサーバーに保存されないため、送信直後の画面でしか差分を表示できない。画面を離れてからの承認では差分を貼り付ける。
- 確認（verify-run）は同期処理。転送の待ち時間は 10 分に延ばしたが、それを超える確認や通信の切断では画面に結果が出ず、「修正の確認」を開き直して確かめる。
- 実コンテナ・実モデルでの画面操作は確かめていない（煙試験は代役）。T27（非エンジニアの理解度テスト）は未実施。
- 表示の切り替え（操作者 / 読者）は画面の中だけで持ち、読み込み直すと操作者表示に戻る（AL-046 からの既存の挙動）。読者表示は権限ではない。
