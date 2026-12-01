# 新規環境での再現記録（2026-12-01）

関連: AL-002（新規環境で CI 再現）、AL-031（リリース判定）、NFR08、T22。
対象コミット: main d9ca896（PR #1 マージ後）。リポジトリを新しく clone したクラウドの使い捨てコンテナで、README の手順どおりに実行した。

## 環境（実測）
| 項目 | 値 |
|---|---|
| OS / カーネル | Linux x86_64 / 6.18.44 |
| CPU / メモリ | 4 コア / 15 GiB |
| Python / uv | 3.13.18 / 0.11.32 |
| Node.js | 22.23.5 |
| Docker | 29.9.3（overlayfs、cgroupfs、**cgroup v1**） |
| ネットワーク | HTTPS はエージェント用プロキシ経由（独自 CA） |

## 結果
| 手順 | 結果 |
|---|---|
| `uv sync --frozen` | 成功（2.7 秒） |
| `uv run ruff check .` | 成功（All checks passed） |
| `uv run ruff format --check .` | 成功（382 files already formatted） |
| `uv run mypy` | 成功（113 source files、strict） |
| `scripts/check-python.sh` | **1567 passed / 37 skipped**、3 分 30 秒、**safety SKIP なし** |
| `apps/web`: `npm ci --ignore-scripts` / `npm run lint` / `npm run typecheck` / `npm run build` | すべて成功 |
| `scripts/gen_licenses.py` の再生成 | docs/licenses-python.md と差分なし |

### SKIP 37 件の内訳と追試
初回は固定の Python イメージ（`test_runner.TEST_IMAGE`、ダイジェスト指定）が未取得だったため、Docker 依存の試験の多くが SKIP した。
`docker pull python@sha256:168d3a5d…82a7` で取得してから、SKIP した試験ファイルと能動検査の試験を再実行した。

| 区分 | 件数 | 追試の結果 |
|---|---|---|
| 固定 Python イメージ未取得（再現テスト・赤チーム・テスト実行器・外部指摘の通し・コードの地図・Codex コンテナ・依存導入） | 19 | 取得後に **合格**（再実行 48 件: 45 passed / 3 skipped。SKIP は下の 2 行の計 3 件） |
| 能動検査ラボ（`test_app_lab_docker.py`） | 2 | 下記の注意 1 のとおり、固定ダイジェストのイメージにローカルでタグを付けて **2 passed** |
| Trivy の脆弱性 DB 取得（`test_trivy_docker.py`） | 1 | **未解消**。コンテナ内の Trivy がプロキシの独自 CA を信頼せず `x509: certificate signed by unknown authority`。TLS 検証は無効化していない。環境起因（AL-031 初版と同じ） |
| Bandit・Opengrep のイメージ未ビルド（既定無効の検査器） | 15 | **未実施**。管理工程 `infra/scanners/*/build.sh` でのビルドが前提 |

能動検査の境界・検査器・無人実行の試験（`test_boundary_docker.py`、`test_active_tester_vulnlab.py`、`test_active_worker_e2e.py`、`test_active_campaign.py`）は再実行でも合格した。

## 注意（レビューで判断が必要）
1. （追記: AL-052 で修正済み。[記録](AL-052-image-digests.md)）**ダイジェストで固定していないイメージが 2 つある**。脅威モデル TH19 は「ダイジェスト固定、可変タグ拒否」だが、
   - `apps/api/src/aegis_api/boundary_check.py` の `PROBE_IMAGE = "busybox:1.37.0"`（隔離境界のプローブ）
   - `apps/api/src/aegis_api/active_netns.py` の `TESTER_IMAGE = "python:3.13-slim"`（能動検査器の実行イメージ）

   はタグ指定のまま。特に境界プローブは「隔離できているか」を判定する安全部品なので、イメージが差し替えられると判定を偽られうる。
   本記録では修正していない（コード変更は別 Issue で行う）。`test_runner.TEST_IMAGE` と同じくダイジェスト指定にすることを提案する。
2. cgroup v2 環境では未検証（本環境は cgroup v1）。

## 再現手順
```bash
uv sync --frozen
uv run ruff check . && uv run ruff format --check . && uv run mypy
docker pull python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
scripts/check-python.sh -q -rs
cd apps/web && npm ci --ignore-scripts && npm run lint && npm run typecheck && npm run build
```
