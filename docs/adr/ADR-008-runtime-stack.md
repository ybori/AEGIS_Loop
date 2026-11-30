# ADR-008 実装スタックの固定版

- 状態: 提案（レビュー待ち）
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
