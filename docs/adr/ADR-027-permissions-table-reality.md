# ADR-027 権限表（`permissions.py`）を実態に合わせる: 宣言の明示と実態の台帳、外向き通信の集約は段階的に

- 状態: 採用（2026-12-02 利用者決定: 推奨案と Q1〜Q5 の推奨回答）
- 日付: 2026-12-02（提案・採用）。実装: AL-074（[記録](../evidence/AL-074-permissions-registry.md)）
- 関連: AL-071, AL-053, AL-003, AL-042, AL-050, ADR-005, ADR-009, ADR-014, ADR-015, ADR-022, ADR-024, NFR01, NFR02, T02,
  [脅威モデル（改訂案 v2）](../security/threat-model.md) §6・§8 G6, [AL-071 の記録](../evidence/AL-071-adr-proposals.md)

## 背景
脅威モデル v2 §8 G6: `permissions.py` は「`network_egress` を誰にも与えない」とするが、外向き通信を持つ実行主体がある。
表に Principal が無い実行主体もあり、表は宣言で、資源を絞る処理は各モジュールに個別に書かれている。
`tests/unit/test_permissions.py::test_network_egress_granted_to_nobody` は弱めてはならない（AGENTS.md）。本 ADR は実装を含まない。

### 現状の事実（コード、2026-12-02 に確認。AL-074 の実装前の状態）
**表とその使われ方**
- `packages/core/src/aegis_core/permissions.py`: Principal 7 種（人間・管理 API・ワーカー制御・検査器・モデルアダプター・検証・公開）と
  Capability 9 種。`NETWORK_EGRESS` と `SHELL_EXEC` は誰も持たない。モジュールの説明文は「実装（AL-008 以降）は各構成要素を起動する際に
  この表から実際に渡す資源を決め、表にない資源を渡さない」とする。
- **製品コードはこの表を参照していない。** `aegis_core.permissions` を読み込むのは `tests/unit/test_permissions.py` だけ
  （`apps`・`packages`・`scripts`・`tests` を `grep` で確認）。説明文の約束は実装されていない（宣言と実装の食い違い）。
- 試験（9 件、safety）は表の値だけを確かめる。実際の起動引数・環境変数とは結び付いていない。

**実際の実行主体と資源**（製品コードの `subprocess.run`・`subprocess.Popen` の直接の呼び出しは、AST で数えて 11 ファイル・19 か所）

| 実行主体（実装） | 動く場所 | 外向き通信の実態 | 表の Principal | 表との食い違い |
|---|---|---|---|---|
| 管理 API（`aegis serve`、`main.create_app`） | ホストのプロセス | HTTP のモデルアダプター（`model_remote`、`urllib`）が**同じプロセスから**運用者設定の接続先へ送る | MANAGEMENT_API（DB・修正ブランチ） | 起動時に静的境界を測るため docker を使う（`boundaries.measure_static_boundary`）。verify-run（`routes/repairs.run_verify_repair`）は同じプロセスから検査器・テスト用コンテナを起動する。モデルの送信も同じプロセス。表では MANAGEMENT_API はコンテナ実行・AI API を持たない |
| ワーカー（`aegis worker`、`cli.cmd_worker`） | ホストのプロセス | なし（検査コンテナは `--network none`） | WORKER_CONTROLLER（コンテナ実行のみ） | 管理 DB を開く（`make_engine`・`process_queued(db, …)`）。`test_container_runtime_not_with_db_or_credentials` は表の上でだけ成り立つ |
| 検査コンテナ（Semgrep・Gitleaks・Trivy・Bandit・Opengrep） | コンテナ | なし（`--network none`） | SCANNER | 一致 |
| テスト実行コンテナ（`ContainerUnittestRunner`） | コンテナ | なし（`--network none`） | VERIFIER | 一致（対象コードを実行する点は ADR-013 の残リスク） |
| 依存導入器（`test_deps.UvInstaller`） | **ホスト**の子プロセス（管理 API の verify-run から起動） | PyPI（`--default-index https://pypi.org/simple` 固定）。運用者のプロキシ・CA の環境変数を引き継ぐ（`_PASS_ENV`） | なし | 表に無い外向き通信 |
| Claude Code CLI（`model_agent_cli.ClaudeCodeCliModel`） | **ホスト**の子プロセス | CLI 自身が提供元へ通信（宛先は AEGIS で制限しない）。`HOME` を渡す | なし（MODEL_ADAPTER は「テキストのみ」の想定） | 表に無い外向き通信。道具の無効化は CLI 依存（ADR-022） |
| Codex CLI（`model_agent_cli.CodexCliModel`） | コンテナ | `--network bridge`。**宛先の制限なし**（ADR-022 §6） | なし | 表の上では誰にも与えない「一般的な外向き通信」を実際に持つ |
| Trivy の DB 取得（`trivy.fetch_db`） | コンテナ（`--network` 指定なし = 既定のブリッジ） | 脆弱性 DB の取得 | なし | 製品コード・CLI からの呼び出しは無く、`tests/integration/test_trivy_docker.py` からだけ呼ばれる |
| 能動検査ラボの対象・固定検査器（`docker_app_lab`・`active_netns`） | コンテナ | 対象は `--network none`、検査器は対象の netns だけ（プローブで確認、ADR-024） | なし | 表に無い（ライブラリのみ、API・CLI からは未配線） |
| Docker デーモンのイメージ取得 | ホストのデーモン | Semgrep・Gitleaks・Trivy・テスト実行・境界プローブの `docker run` には `--pull never` が無い（Bandit・Opengrep・Codex にはある）。イメージが無ければデーモンが取得しうる（Docker の既定の挙動。本作業では実測していない） | なし | 表の外 |

公開アダプター（PUBLISHER）は実装が無い（`repairs.record_publish` は判定・記録だけで push しない）。

## 決める事項
1. 権限表を「強制する仕組み」にするか、「宣言」として明記するか。
2. 表に無い実行主体（依存導入器・エージェント CLI・ラボ・DB 取得）と、表と違う資源を持つ実行主体（管理 API・ワーカー）をどう扱うか。
3. `network_egress` を誰にも与えない、という約束を実態とどう一致させるか（試験は弱めない）。

## 選択肢

| 案 | 内容 | 長所 | 短所 |
|---|---|---|---|
| A. 表を拡張して強制 | Principal を追加（依存導入器・エージェント CLI（ホスト）・エージェント CLI（コンテナ）・ラボの対象・ラボの検査器・DB 取得）し、細かい Capability（例: `pypi_fetch`、`ai_provider_via_cli`）を設ける。各起動箇所は表から起動引数（ネットワーク・uid・マウント・環境変数）を組み立てる関数を通す。外向き通信は**1 つの通信可能な部品**（宛先を許可リストで絞る中継プロキシのコンテナ等）に集約し、ほかは `--network none` か内部網だけにする | 表が実態を決めるので食い違いが原理的に起きない。宛先を AEGIS が強制できる | 大規模。Codex の宛先（OpenAI の複数ホスト）・PyPI の取得先（`pypi.org`・`files.pythonhosted.org`）の許可リストの保守。**ホスト上の Claude Code と依存導入器は、プロキシの環境変数を無視されると強制できない**（OS のネットワーク名前空間・ファイアウォールが必要で、OS ごとに違う）。管理 API とワーカーのプロセス分離（DB を持たないワーカー）は設計の作り直しになる |
| B. 宣言として明記 + 実態の台帳 + 台帳の試験 | 表を「設計上の宣言（強制しない）」と明記し、説明文の約束を削る。別に**実態の台帳**（実行主体ごとに: 実装の場所、対応する Principal、網の種別（`none` / `target_netns` / `host_pypi` / `host_cli_provider` / `bridge_unrestricted`）、uid、既定で有効か、根拠の ADR）を置く。表と違うものは「逸脱」として台帳に書く。試験で台帳と実装を照合する | 小さく、すぐできる。食い違いが隠れずに一覧になる。新しい起動箇所を黙って足せなくなる（試験が落ちる） | 強制ではない（台帳は起動を止めない）。照合の試験は起動引数の組み立てを確かめるだけで、実行時の振る舞い（CLI の内部通信）は確かめない |
| C. 表の Capability を実態に合わせて付け替える | Codex に `NETWORK_EGRESS` を与える等 | 表が実態になる | `test_network_egress_granted_to_nobody` が落ちる。試験を変えることは安全境界を緩めることになり不可 |
| D. 外向き通信を持つ機能を無効化して表に合わせる | 依存導入・エージェント CLI を製品から外す | 表と実態が一致する | 利用者が明示的に有効化した機能（ADR-014・ADR-022、既定は無効）を失う。人の決定事項 |

## 推奨: B を先に行い、A の「外向き通信の集約」は対象を絞って後続で検討する
1. **今回（採用後すぐ）: B。**
   - `permissions.py` の説明文を「設計上の宣言。起動時の強制はしない。実態は台帳を参照」に改める。表の値と既存の試験 9 件は変えない
     （`network_egress` は宣言の上で誰にも与えないまま）。
   - `aegis_core` に実態の台帳（例: `runtime_components.py`）を置く。上の表の実行主体を全て載せ、表と食い違うものは
     `deviation`（理由・根拠 ADR・既定で無効か）を必須にする。`bridge_unrestricted`（Codex）と `host_*`（依存導入器・Claude Code）は逸脱として明記する。
   - 脅威モデル §6 の「実態」表は台帳から作る（手で二重に書かない）。脅威モデルの改訂は人のレビューで行う。
2. **後続（別 Issue・別 ADR）: A のうち、コンテナで動くものの外向き通信を 1 つの中継に集約する。** 対象は Codex のコンテナ（宛先を OpenAI に限る）と、
   依存導入器をコンテナに移したうえでの PyPI 取得。ホストで動く Claude Code は強制できないため、逸脱のまま残す（ADR-022 の残リスク）。
   管理 API・ワーカーのプロセス分離は、DB を持たないワーカーの設計が要るため、さらに別に扱う。
3. 逸脱を持つ実行主体はすべて**既定で無効**であることを試験で保つ（依存導入: `accept_test_dependency_install`、エージェント CLI: `[model] provider`）。

## 残るリスク
- B は宣言と実態の食い違いを見えるようにするだけで、外向き通信を止めない。Codex のコンテナは宛先を制限しない外向き通信を持ち、
  認証ファイルをプロンプト注入で外部へ送られる可能性は残る（ADR-022）。
- ホストで動く依存導入器・Claude Code は、ホストの網をそのまま使う。AEGIS は宛先を強制できない（依存導入器は取得先を引数で固定しているだけ）。
- 管理 API がコンテナ実行・モデル送信を、ワーカーが管理 DB を持つことは変わらない（同じ OS ユーザー・同じデータディレクトリ）。
  権限分離は現状プロセス単位では成り立っておらず、ADR-005 の「権限分離」は部品の責務の分離にとどまる。
- 台帳の照合は起動引数の静的な確認で、Docker デーモンのイメージ取得のような間接的な通信は台帳の記述に頼る。
- 台帳の試験は「起動箇所の数え上げ」に依存する。`subprocess` 以外の起動（例: `os.exec*`・`multiprocessing`）を将来使うと漏れうる。

## 受入テスト案（採用後の実装で追加。既存の試験は変更しない）
| ID | 内容 | 期待 |
|---|---|---|
| T02-P1 | 既存の `test_permissions.py` 9 件 | 無変更で合格（`network_egress`・`shell_exec` は誰にも与えない） |
| T02-P2 | 製品コードの `subprocess.run`/`subprocess.Popen` の呼び出し箇所を AST で数え上げ、台帳の実装の場所と照合 | 台帳に無い起動箇所があれば失敗（2026-12-02 時点で 11 ファイル・19 か所） |
| T02-P3 | 台帳の網の種別と起動引数の照合: 検査器・テスト実行・境界プローブは `--network none`、ラボの検査器は `--network container:<対象>`、Codex は `--network bridge`、依存導入器は `--default-index https://pypi.org/simple` と `--no-config` | 台帳と一致。食い違えば失敗 |
| T02-P4 | 表（`PERMISSIONS`）と違う資源を持つ台帳の項目は `deviation` を持ち、根拠 ADR の番号が `docs/adr/` に実在する | 逸脱の記述漏れで失敗 |
| T02-P5 | 外向き通信を持つ逸脱（`bridge_unrestricted`・`host_pypi`・`host_cli_provider`）は、既定の `Settings()` で無効 | 既定値で使われない（`select_test_runner` は依存導入器を選ばない、`ModelConfig` の既定は `mock`） |
| T02-P6 | `permissions.py` の説明文に「強制しない」旨があり、「表から実際に渡す資源を決め」の約束が残っていない | 文書と実装の一致（文字列の確認） |
| T02-P7 | 脅威モデル §6 の実態表の行と台帳の項目が一致（脅威モデルの改訂後） | 一致 |

## 決定してほしいこと（人のレビュー）
- Q1: 推奨 B（宣言の明示 + 実態の台帳 + 照合の試験）を先に行い、強制（A）を後続にしてよいか。
- Q2: 台帳を `aegis_core` に置くか（推奨。試験から読める）、文書（脅威モデル）だけに置くか。
- Q3: 外向き通信の集約（A の一部）の最初の対象を Codex のコンテナにしてよいか。依存導入器をコンテナへ移すことを同じ Issue で扱うか。
- Q4: 管理 API がコンテナ実行・モデル送信を持ち、ワーカーが DB を持つ現状を、ADR-005 の権限分離の「既知の逸脱」として受け入れるか、
  プロセス分離の設計 Issue を起こすか。
- Q5: `--pull never` を全ての `docker run` に付ける（イメージの暗黙の取得をなくす）変更を、本 ADR の範囲で行うか（脅威モデル G3 とも関係）。

## 採らない場合
権限表は実態と食い違ったままで、説明文の「表から資源を決める」という約束は守られていない状態が続く。脅威モデル §8 G6 は未解決のまま。

## 決定（2026-12-02 利用者決定）
利用者の「推奨で進めて」により、推奨案（B を先に行い、A の外向き通信の集約は後続）と各質問の推奨回答を採用した。

| 質問 | 回答 |
|---|---|
| Q1 | B（宣言の明示 + 実態の台帳 + 照合の試験）を先に行う。強制（A）は後続 |
| Q2 | 台帳は `aegis_core` に置く（`aegis_core.components`） |
| Q3 | 外向き通信の集約の最初の対象は Codex のコンテナ。依存導入器のコンテナ化とあわせて**後続の Issue** で扱う（AL-074 では実装しない） |
| Q4 | 管理 API（コンテナ実行・モデル送信）とワーカー（管理 DB）の権限の重なりは、当面 ADR-005 の既知の例外として台帳に明記して受け入れる |
| Q5 | 全ての `docker run` に `--pull never` を付ける（本 ADR の範囲。AL-074 で実装） |

### 実装（AL-074）
- `permissions.py`: 説明文を「設計上の宣言。実行時には強制しない」に改め、`ENFORCED_AT_RUNTIME = False` を置いた。表の値と既存の試験 9 件は不変。
- `aegis_core/components.py`: 実態の台帳（21 項目）。部品ごとに目的・動く場所・網の到達先・`--network` の値・Principal・使う Capability・
  起動箇所・例外（根拠 ADR と理由）・既定で有効か。案の `runtime_components.py`・`deviation` はそれぞれ `components.py`・`Deviation` とした。
- `tests/unit/test_components.py`（safety）: T02-P2〜P6 に相当（起動箇所の AST 照合 26 か所・14 ファイル、例外の要否と ADR の実在、
  起動引数の網と `--pull never`、外向き通信の例外が既定で無効、説明文）。T02-P7（脅威モデル §6 の実態表との一致）は脅威モデルの改訂後で、未実装。
- `--pull never`: Semgrep（コードの地図を含む）・Gitleaks・Trivy（検査・DB 取得）・テスト実行・境界プローブ・ラボのプローブ・
  ラボの対象（固定・利用者提供）・能動検査器に追加（Bandit・Opengrep・Codex は既存）。Trivy の DB 取得は `--network bridge` を明示した
  （Docker の既定と同じ網。コンテナ自身は DB を取得するが、イメージは取得しない）。

### 後続（未実施）
- Codex のコンテナの外向き通信を、宛先を提供元に限る中継（集約プロキシ）に通す。
- 依存導入器（`UvInstaller`）をコンテナへ移し、PyPI の取得を同じ中継に通す。
- 管理 API・ワーカーのプロセス分離（DB を持たないワーカー）の設計。
- 権限表からの起動引数の組み立て（強制、案 A）。脅威モデル §6 の実態表を台帳から作る（T02-P7）。
