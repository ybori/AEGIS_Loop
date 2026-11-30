# AL-002 リポジトリ初期化と CI の記録

- 実施日: 2026-11-30 / 環境: linux/amd64, Ubuntu 24.04, Python 3.13.18, uv 0.11.32, Node 22.23.5, npm 10.9.9

## 構成
- Python: uv ワークスペース（`packages/core`=aegis-core, `apps/api`=aegis-api）。`uv.lock` で全依存を固定。
- Web: Next.js 16.4.6 / React 19.3.1 / TypeScript 6.0.3。`package.json` は exact 版、`package-lock.json` で固定。
- CI: `.github/workflows/ci.yml`。actions は SHA 固定、`permissions: contents: read`、`persist-credentials: false`、`npm ci --ignore-scripts`。

## ローカル実行結果
| 項目 | 結果 |
|---|---|
| `uv sync --frozen` | 成功 |
| `ruff check` / `ruff format --check` | 成功 |
| `mypy`（strict, src 4 ファイル） | 成功 |
| `scripts/check-python.sh` | 18 passed、safety SKIP なし |
| safety 試験を意図的に SKIP したプローブ | `check-python.sh` が rc=1 で失敗（検出機能の確認、プローブは削除済み） |
| `npm run lint` / `typecheck` / `build` | 成功 |

## T22 で機械検証している内容（tests/unit/test_supply_chain.py）
- 検査ツール 4 種の版が MAJOR.MINOR.PATCH、イメージが sha256 ダイジェスト固定、可変タグ（latest/stable 等）を拒否
- ライセンス状態が `legal_reviewed` 以外を含む間は `distribution_allowed()` が False
- Gitleaks の部分マスク禁止、Semgrep のメトリクス無効
- Python 依存が uv.lock に固定

## 既知制限
- GitHub Actions 上での実行は PR 作成後に確認する。actions の SHA は手元から GitHub API に到達できず照合していない（CI 実行で確認）。
- 推移的依存のライセンス一覧は未生成（AL-031）。
- OSS としてのライセンス（LICENSE ファイル）は未決定（04-references 未決事項）。
