# AL-052 検査用コンテナイメージのダイジェスト固定

- 実施日: 2026-12-01 / 関連: AL-009, AL-034, TH19, T03, T22, NFR01, NFR08
- 起点: [新規環境での再現記録](fresh-env-repro-2026-12-01.md) 注意 1、[P0 レビューの手引き §3](../review/P0-review-guide.md)

## 変更内容
製品が `docker run` に渡すイメージ参照を、可変タグからダイジェスト（`repo@sha256:<64 桁>`）に変えた。
安全境界（`--network none`・読み取り専用・権限破棄・資源上限・netns 参加の固定テンプレート）は変更していない。

| 場所 | 変更前 | 変更後 |
|---|---|---|
| `apps/api/src/aegis_api/boundary_check.py` `PROBE_IMAGE`（境界プローブ・ラボの使い捨て対象） | `busybox:1.37.0` | `busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec` |
| `apps/api/src/aegis_api/active_netns.py` `TESTER_IMAGE`（能動検査器） | `python:3.13-slim` | `python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7` |
| `packages/adapters/src/aegis_adapters/gitleaks.py` `GITLEAKS_IMAGE`（秘密情報検査） | `zricethezav/gitleaks:v8.30.1` | `zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f` |
| `packages/adapters/src/aegis_adapters/trivy.py` `TRIVY_IMAGE`（依存・設定検査、DB 取得の管理工程も同じ参照） | `ghcr.io/aquasecurity/trivy:0.76.2` | `ghcr.io/aquasecurity/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb` |

Issue 本文が挙げた 2 件に加え、製品コード（apps/ packages/ worker/ infra/ config/）を走査して、
Gitleaks と Trivy の実行参照もタグ指定だったことを見つけた。`config/scanners.lock.json` には
`image_digest` が記録されていたが、実行時には使われていなかった（Trivy のコメントは
「ダイジェストでの実行は管理工程側で担保する」としていた）。lock の `image_digest` をそのまま実行参照にした。

既にダイジェスト固定だったもの（変更なし）: `test_runner.TEST_IMAGE`、Semgrep・Bandit・Opengrep の
`IMAGE_PIN.image_ref`、コードの地図（Semgrep と同じ参照）、`infra/` の Dockerfile の `FROM`
（python はダイジェスト、opengrep は scratch）、Codex コンテナ（設定値をダイジェスト必須で検証済み）。
ZAP は lock にダイジェストがあるが実行コードが無い（AL-009 まで無効）。

## ダイジェストの出所
いずれもマルチアーキの index（`application/vnd.oci.image.index.v1+json`）のダイジェスト。推測で書いたものは無い。

| イメージ | 確認方法（2026-12-01） | 結果 |
|---|---|---|
| busybox:1.37.0 | `docker pull busybox:1.37.0`（`Status: Image is up to date`）、`docker inspect --format '{{index .RepoDigests 0}}'`、`docker buildx imagetools inspect busybox:1.37.0` | 3 つとも `sha256:a7dbc319…89ec`。index 内 linux/amd64 は `sha256:66a6306d…86e4`（注記 `org.opencontainers.image.version: 1.37.0-glibc`） |
| python:3.13-slim | `docker buildx imagetools inspect python@sha256:168d3a5d…82a7` と `… python:3.13-slim` | 両方とも `sha256:168d3a5d…82a7`（`test_runner.TEST_IMAGE` の 2026-11-30 取得と同一） |
| gitleaks v8.30.1 | `docker buildx imagetools inspect docker.io/zricethezav/gitleaks:v8.30.1` | `sha256:c00b6bd0…b7f`（lock と一致） |
| trivy 0.76.2 | `docker buildx imagetools inspect ghcr.io/aquasecurity/trivy:0.76.2` | `sha256:8f6bb947…68fb`（lock と一致） |

## 回帰試験（`tests/unit/test_image_pinning.py`、全件 safety、24 件、Docker 非依存）
1. 実際の定数・ランナー既定値 14 個（上表の 4 つ、`TEST_IMAGE`、`ContainerUnittestRunner`・`DependencyUnittestRunner`・
   `GitleaksDockerRunner`・`DockerTrivyRunner` の `image` 既定値、`fetch_db` の `image` 既定値、Semgrep・Bandit・Opengrep の
   `IMAGE_PIN`、コードの地図の `IMAGE_REF`）が `repo@sha256:<64 桁小文字>` に一致する。タグ併記（`repo:tag@sha256:`）も拒否。
2. Trivy・Gitleaks の実行参照が `config/scanners.lock.json` の `image_digest` と一致する。
3. 製品ソース（apps/ packages/ worker/ の .py）の文字列リテラルを AST で走査し、`[registry/]name:tag` の形をしたものが
   無いこと。イメージでないと確認した 2 語（`gitleaks:allow`・`trivy:ignore`、patching.py の抑制コメント検出語）だけを
   完全一致で除外。走査対象に既知のファイルが含まれることも確かめる（対象が空になって素通りするのを防ぐ）。
4. 空白なしの `name@sha256:…` 形のリテラルは 64 桁で完結していること。
5. `infra/` の Dockerfile の `FROM` がダイジェスト固定または `scratch`。
6. `subprocess.run` を差し替え、静的境界プローブ・コンテナラボ（対象とプローブ）・能動検査器の `docker run` 引数に
   固定参照がそのまま入ることを確かめる。
7. 検出器そのもの（正規表現）が既知のタグ参照を拾い、ダイジェスト参照を通すこと。

修正前のコードで実行すると 10 failed / 14 passed。うち 9 件は実際のタグ指定（定数 7・lock 不一致 1・ソース走査 1）、
1 件は 4. の検査がエラーメッセージと検証用正規表現（`model_agent_cli.py`）を誤検出したもので、空白・記号を含む文字列を
対象外にするよう試験側を絞った。修正後は 24 passed。

## 実 Docker 試験（固定ダイジェストで実行）
- `tests/integration/test_boundary_docker.py`・`test_app_lab_docker.py`・`test_active_tester_vulnlab.py`・
  `test_active_worker_e2e.py`・`test_active_campaign.py`（`-rs -v`）: **16 passed / 0 skipped**（26.6 秒）。
  実行中に `docker events --filter event=create` で記録したコンテナのイメージ参照は
  `busybox@sha256:a7dbc319…89ec` 31 回、`python@sha256:168d3a5d…82a7` 4 回だけで、タグ参照のコンテナは 0。
  この環境には誰かが付けたローカルタグ `python:3.13-slim` があるが、製品コード・これらの試験はタグを参照していない。
- `tests/integration/test_gitleaks_docker.py`: 1 passed。`test_trivy_docker.py`: 1 skipped（脆弱性 DB 取得で
  プロキシの独自 CA を Trivy が信頼しない。TLS 検証は無効化していない。AL-031・再現記録と同じ環境起因）。
  このときのコンテナ作成も `zricethezav/gitleaks@sha256:c00b6bd0…` と `ghcr.io/aquasecurity/trivy@sha256:8f6bb947…` の
  ダイジェスト参照だった。

## 全体
- `uv run ruff check .`・`uv run ruff format --check .`（ruff 0.17.6）・`uv run mypy`（mypy 1.20.2、113 ファイル）: 成功。
- `scripts/check-python.sh -q -rs`: **1612 passed / 16 skipped**、`safety tests: no skips`（212 秒）。
  SKIP の内訳: Bandit イメージ未ビルド 7、Opengrep イメージ未ビルド 8、Trivy DB 取得 1（いずれも既知・環境起因）。
- 環境: linux/amd64、Ubuntu 24.04.5、Docker 29.9.3（containerd イメージストア、cgroup v1）、buildx v0.39.0、
  Python 3.13.18、pytest 9.2.0。

## 再現手順
```bash
uv sync --frozen
docker pull busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
docker pull python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run pytest -q tests/unit/test_image_pinning.py
uv run pytest -rs tests/integration/test_boundary_docker.py tests/integration/test_app_lab_docker.py \
  tests/integration/test_active_tester_vulnlab.py tests/integration/test_active_worker_e2e.py \
  tests/integration/test_active_campaign.py
scripts/check-python.sh -q -rs
```

## 既知制限
- `docker run` に `--pull never` は付けていない（変更前と同じ）。ローカルに無ければ Docker がダイジェスト指定で取得する。
  ダイジェストは内容に対して不変なので差し替えは起きないが、実行時にレジストリへ取得しに行くことはありうる。
- ダイジェストはマルチアーキ index。実際に動くのはホストのプラットフォーム向けマニフェストで、検証したのは linux/amd64 だけ。
- 利用者提供の対象イメージ（`docker_app_lab(image=…)`、自己所有アプリの隔離複製）はタグ指定も受け付ける（`_IMAGE_REF`）。
  これは検査ツール側のイメージではないので本 Issue では変えていない。対象の差し替えは境界の判定には影響しないが、
  「何を検査したか」の再現性には影響する。ダイジェストを必須にするかは別途判断が必要。
- ソース走査は文字列リテラル全体がタグ参照の形のものだけを拾う。名前とタグを実行時に連結する書き方や、タグなしの
  名前（暗黙の `latest`）は拾えない。これらは 1. の定数検査で補っているが、新しい実行箇所を足すときは 1. の一覧にも加える必要がある。
- 管理工程の `infra/*/build.sh` はビルド結果にローカルタグ（例 `aegis-local/bandit:1.9.4`）を付けるが、実行はダイジェストで行う。
- `docs/release-checklist.md`・`docs/review/P0-review-guide.md`・脅威モデルの記載は本 Issue では更新していない。
