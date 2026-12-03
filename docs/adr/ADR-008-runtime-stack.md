# ADR-008 実装スタックの固定版

- 状態: 採用（2026-12-03、ADR-034 の AI レビュー）
- 日付: 2026-11-30
- 関連: AL-001, AL-002, NFR08, T22

## 決定
02-design の技術選定に従い、2026-11-30 時点のパッケージ索引で確認した版を初期固定版とする。厳密な固定はロックファイル（`uv.lock`, `apps/web/package-lock.json`）を正とする。

| 領域 | 採用 | 初期版 | 備考 |
|---|---|---|---|
| Python | CPython | 3.13 | 検証環境 3.13.x |
| パッケージ管理 | uv | 0.11 系 | `uv sync --frozen` で再現 |
| API | FastAPI / Pydantic | 0.165.0 / 2.14.x | AL-005 以降で使用 |
| DB | SQLAlchemy / Alembic / SQLite | 2.1.x / 1.20.x | AL-004 で使用 |
| Lint/型 | ruff / mypy(strict) | lock 参照 | |
| テスト | pytest | lock 参照 | |
| UI | Node.js / Next.js / TypeScript | 22 LTS / 16.4.x / lock 参照 | |

## 理由
設計書の指定どおり。版は「実在し取得可能」であることのみ確認済みで、機能面の比較評価は行っていない。

## 未確認事項
- 依存の推移的ライセンス一覧（AL-031 で生成・確認）。
- Next.js 16 系の localhost 限定・CSP 設定の詳細（AL-024）。

## 決定（2026-12-03、ADR-034 の AI レビュー。人間のレビューではない）
P0 の AI レビュー（[記録](../review/P0-ai-review-2026-12-03.md) §3、[ADR-034](ADR-034-ai-review-for-p0.md) 条件 7）の推奨に従い、このまま採用する。

- 固定した版がロックファイルと一致することを 2026-12-03 に確かめた: `uv.lock` の fastapi 0.165.0・pydantic 2.14.4・SQLAlchemy 2.1.9・
  Alembic 1.20.1、`apps/web/package-lock.json` の next 16.4.6、`.python-version` の 3.13。表の「2.14.x」「2.1.x」「1.20.x」「16.4.x」は
  この範囲に入る。厳密な固定はロックファイルを正とする（決定のまま）。
- 注記: CI の Node.js は `.github/workflows/ci.yml` で `"22"`（主版だけの指定）で、版を厳密には固定していない。表の「22 LTS」と矛盾はしない。
- 「未確認事項」（推移的ライセンスの一覧、Next.js の localhost 限定・CSP）はこの採用で解消したとは扱わない。

採否の判断はレビュー用エージェントの推奨を AI が記録したもので、人間のレビューではない（ADR-034 条件 6）。修正の Issue が統合された後も、別の新しい文脈のエージェントの再レビュー（ADR-034 条件 4）が済むまで、その項目を「満たした」とは確定しない。
