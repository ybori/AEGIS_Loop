# AL-001 技術検証の実行記録

- 実施日: 2026-11-30（UTC）
- 実施者: AI 開発エージェント（人間レビュー前）
- 環境: linux/amd64, Ubuntu 24.04.5, Docker Engine 29.9.3 (cgroup v1), 4 vCPU, 15 GiB
- 入力: 一時ディレクトリに作成した合成ファイルのみ（リポジトリ外、検証後破棄）

## 実行コマンド（共通の隔離オプション）
```
R="docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL \
   --security-opt no-new-privileges --cpus 2 --memory 4g"
```

| # | コマンド概要 | 結果 |
|---|---|---|
| 1 | `docker pull` 各イメージ、`docker inspect` で RepoDigests 取得 | 4 イメージ取得成功（lock 参照）。`aquasec/trivy:0.76.2`（Docker Hub）は取得失敗、`ghcr.io/aquasecurity/trivy:0.76.2` は成功 |
| 2 | `$R -e HOME=/tmp -v <dir>:/src:ro semgrep/semgrep:1.187.0 semgrep scan --config /src/rules.yml --metrics=off --disable-version-check --json --quiet /src/app` | rc=0、1 件、`version=1.187.0` |
| 3 | `$R -v <app>:/src:ro zricethezav/gitleaks:v8.30.1 dir /src --redact --no-banner -f json -r /tmp/o.json --exit-code 0` | 1 件検出。`Secret`/`Match` は `REDACTED`、出力ファイル内にダミー値の部分文字列なし |
| 4 | 同 `--redact=20` | `Secret` に値の先頭 30 文字が出力 → 禁止オプションと判断 |
| 5 | 管理工程（ネットワークあり）で `trivy fs` を 1 回実行し DB を取得 | DB `UpdatedAt=2026-11-30T01:09:37Z`, `NextUpdate=2026-12-01T01:09:37Z` |
| 6 | `$R -v <cache>:/cache:ro -v <dep>:/src:ro ghcr.io/aquasecurity/trivy:0.76.2 --cache-dir /cache fs --skip-db-update --offline-scan --scanners vuln --format json --quiet /src` | rc=0、5 件（requests 2.19.0）。`--tmpfs /tmp` なしの `--read-only` では一時ディレクトリ作成に失敗 |
| 7 | `zap.sh -version`（network none） | 2.17.1。`stable` タグは 2.17.1 と同一ダイジェスト |

## 未実施
- 性能計測、他 OS、非 root 実行、ZAP の受動検査実行、ライセンス法務確認。
