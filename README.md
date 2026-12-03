# AEGIS Loop

自社または明示的に許可されたローカル Web アプリのセキュリティ検査、修正案、独立再検証を継続する OSS（開発中・未リリース）。
初期版は単一利用者・Next.js/FastAPI・Docker 対応の検証用アプリに限定する。
任意外部 URL に対する自律攻撃、侵入・悪用コード生成、実データの抽出、本番自動変更は対象外。

> 状態: 開発中（未リリース）。P0 の安全ゲートを通過するまで実アプリを起動・検査しない。

## 何をするツールか（ADR-020）
AEGIS Loop の中心は **「セキュリティ修正が本当に効いたことを、隔離した環境で独立に確かめる」** こと。

1. 指摘を集める: AEGIS の固定検査（Semgrep 固定ルール・Gitleaks ほか）に加えて、外部の検査ツール・人のレビュー・AI が見つけたものを
   SARIF で取り込む（AL-044）。
2. 修正案を承認する: 人が差分を確認して承認する（AI の提案も同じ流れ。AI 出力は実行しない）。
3. 独立に確かめる: 承認時のコミットの隔離コピーに差分を当て、元と修正後を別々に再検査し、固定テストと再現テスト（`security_tests/`、AL-045）で判定する。
   検査できない・テストが動かない・偽装の疑いがあるものは「検証済み」にしない。

**検出の網羅性には限りがある**。独立した実在の脆弱性（計 65 件）での静的検出の再現率は勧告単位で 13〜41% だった
（[最終評価](docs/evidence/final-evaluation-v2.md)、[独立データ](docs/evidence/benchmark-independent2.md)）。
「指摘 0 件＝安全」とは判断できない。他の検査ツールや人のレビューと併用し、AEGIS は修正の確認に使うことを前提にしている。

## ライセンス
Apache-2.0（[LICENSE](LICENSE)）。依存ライセンス一覧: [docs/licenses-python.md](docs/licenses-python.md) / [docs/licenses-node.md](docs/licenses-node.md)。

## リリース判定
[docs/release-checklist.md](docs/release-checklist.md)。開発・自社内利用は可、公開配布・本番相当は保留（検査ツールのライセンス法務確認・VM隔離・実適用ワーカー等が前提）。

## ドキュメント
| 文書 | 内容 |
|---|---|
| [docs/01-requirements.md](docs/01-requirements.md) | 要件定義（FR/NFR/KPI/リリース条件） |
| [docs/02-design.md](docs/02-design.md) | 詳細設計（構成・状態遷移・DB・API・アダプター契約） |
| [docs/03-testing.md](docs/03-testing.md) | テスト・受入仕様（T01〜T24） |
| [docs/04-references.md](docs/04-references.md) | 技術調査・初期ADR・未決事項 |
| [docs/adr/](docs/adr/) | ADR（技術検証の決定記録） |
| [docs/security/threat-model.md](docs/security/threat-model.md) | 脅威モデル・安全ポリシー・権限表 |
| [docs/evidence/](docs/evidence/) | 各 Issue の検証・実行記録 |
| [docs/review/P0-review-guide.md](docs/review/P0-review-guide.md) | P0 人間レビューの手引き（確認点・証跡・テストの対応） |
| [docs/issues/ISSUES.md](docs/issues/ISSUES.md) | 開発チケット対応表、[issues.csv](docs/issues/issues.csv)、個別チケット |
| [AGENTS.md](AGENTS.md) | AI 開発エージェント向け指示・Definition of Done |

読む順番: 01 → 02 → 03 → 04 → AGENTS.md → docs/issues。着手は AL-001 から。

## リポジトリ構成（02-design §3）
```
apps/api/           管理 API（FastAPI）
apps/web/           管理画面（Next.js、localhost 限定）
packages/core/      状態機械・ポリシー・共通スキーマ（aegis_core）
packages/adapters/  検査・モデル・Git アダプター（AL-011 以降）
worker/             隔離ジョブ制御（AL-008 以降）
fixtures/           合成アプリ・固定テスト・期待結果
infra/              Compose・検証 VM 定義
config/             固定版・ライセンス台帳（scanners.lock.json）
tests/              unit / contract（integration, e2e は後続）
docs/               仕様・ADR・証跡・チケット
```

## 開発環境
前提: Linux x86_64、Python 3.13、[uv](https://docs.astral.sh/uv/) 0.11 系、Node.js 22。

```bash
uv sync --frozen
```

```bash
scripts/check-python.sh
```

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

```bash
cd apps/web && npm ci --ignore-scripts && npm run lint && npm run typecheck && npm run build
```

### 起動（開発中）
```bash
uv run aegis init
```

表示されたログイン秘密を控えてから起動する（API は常に 127.0.0.1:8765）。

```bash
uv run aegis serve
```

作成した検査 run（queued）は別プロセスの実行器が処理する（AL-039）。`--once` は 1 回処理して終了。
実行時にポリシーと静的コンテナ境界を再判定し、許可されなければ blocked にする。

```bash
uv run aegis worker --once
```

隔離コンテナを使う機能は、データディレクトリの `config.toml` で利用者が明示的に受け入れたときだけ有効になる（ADR-028。既定はすべて false）。

| 設定 | 既定 | true にしたとき |
|---|---|---|
| `accept_static_container_boundary` | false | 起動時に静的検査の隔離境界を実測し、VERIFIED なら静的検査と修正の再検証（検査部分）を使える。対象のコードは実行しない |
| `accept_target_test_execution` | false | 対象のテスト（固定テスト・再現テスト・ホスト判定の再現テストの実行器。対象のコードの実行）を隔離コンテナで動かす。上の設定と境界の実測 VERIFIED も必要 |
| `accept_test_dependency_install` | false | テスト用に PyPI から wheel のみを導入する（ADR-014）。上のテスト実行の受け入れも必要 |
| `accept_host_judged_repro` | false | ホスト判定の再現テスト（`security_tests/*.repro.json`、AL-073）を修正の確認の根拠に使う。外部の指摘が verified になる唯一の経路で、独立した再レビューまで既定は無効（AL-122）。上のテスト実行の受け入れも必要 |

静的検査だけを受け入れた構成（上の 2 つが true / false）では、修正の再検証でテストを動かさないため、判定は「確かめられませんでした」（unknown）になり verified にならない。
旧キー `accept_container_test_boundary` は、この版の間だけ `accept_static_container_boundary` の別名として読み、起動時に警告と監査（`settings.notice`）を残す。テスト実行の受け入れにはならない。
旧キーと `accept_static_container_boundary` の値が食い違えば起動しない。次の版では旧キーが書かれていれば起動しない。

### 外部の検出結果（SARIF 2.1.0）の取り込み（AL-044 / ADR-020）
外部ツールの SARIF を、登録済みプロジェクトの特定コミットに対する指摘として取り込める（ログイン・CSRF トークン必須）。
取り込みにはポリシーで操作 `import_findings` を明示的に許可しておく（ADR-028。検査の開始 `start_static_scan` とは別の許可で、以前からのポリシーには自動で加わらない）。
取り込みは対象のコードを実行しないため、隔離境界の受け入れ設定には依らない。
SARIF は信頼しないデータとして扱い、コード片（`snippet` 等）は保存しない。コミットに無いパス・不正なパスは捨てて件数を返す。

```bash
curl -sS -X POST http://127.0.0.1:8765/api/v1/projects/<project_id>/imports/sarif \
  -H 'Content-Type: application/json' -H 'Origin: http://127.0.0.1:3000' \
  -H "X-CSRF-Token: $CSRF" -b "$COOKIES" \
  --data-binary @<(jq -n --arg sha "$COMMIT_SHA" --slurpfile s results.sarif \
    '{commit_sha: $sha, source_name: "semgrep", sarif: $s[0]}')
```

指摘は `external:<source_name>` の名前空間で一覧・レポートに出る（run の trigger は `import`）。上限: 本文 10 MB、
JSON の入れ子 64 段、run 50 件、結果 20,000 件。同じ SARIF の再送は 409。詳細は [AL-044 の記録](docs/evidence/AL-044-sarif-import.md)。
取り込んだ指摘の修正は、unittest 形式の再現テスト（`security_tests/test*.py`）の結果だけでは「確認済み」にならない（unknown・`repro_only_in_process`）。
テストは対象コードと同じプロセスで動き報告を偽れるため（ADR-026、[AL-072 の記録](docs/evidence/AL-072-repro-forgery.md)）。
判定をテストの外に置く宣言的な再現テスト（`security_tests/*.repro.json`。関数・JSON の入力・期待を書き、ホストが観測を期待と比べる）が
元で不一致・修正後に全件一致なら確認済みにできる（根拠 `host_judged`。試作、[AL-073 の記録](docs/evidence/AL-073-host-judged-repro.md)・ADR-026 追記）。

`scripts/check-python.sh` は `@pytest.mark.safety` の試験が SKIP された場合に失敗する（安全関連の SKIP はリリース不可）。
