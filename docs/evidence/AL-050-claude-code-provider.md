# AL-050 ローカルの AI エージェント CLI（Claude Code / Codex）接続の記録

- 実施日: 2026-12-01 / 設計: [ADR-022](../adr/ADR-022-agent-cli-providers.md)（提案・レビュー待ち）
- 実装:
  - `packages/adapters/src/aegis_adapters/model_agent_cli.py`（新規。共通の抽象 `AgentCliModel`、`ClaudeCodeCliModel`、`CodexCliModel`、
    実行ファイル・認証ファイルの検証、空の一時作業ディレクトリ、環境変数の許可リスト、上限付き実行、出力の厳密な解析、汎用 `complete()`）
  - `model_remote.py`（`[model]` の新しいキーと提供方式、送信先 `external`）、`model.py`（回数予算の判定、使用量の記録欄）、
    `model_factory.py`（アダプター選択）
  - `apps/api/src/aegis_api/settings.py`（実行ファイル・認証ファイルが検査対象・データディレクトリの中なら拒否）、
    `repairs.py`・`routes/repairs.py`（回数予算の計算と判定、監査に所要時間・ターン数・報告費用）
  - `infra/model-cli/codex/{Dockerfile,build.sh}`（Codex 実行イメージを管理工程で作る）

## 利用者が自分のサブスクリプションで使う手順
**注意: 利用者のサブスクリプションをツールから自動で呼ぶことが、Anthropic / OpenAI の利用規約・利用上限の範囲内かは、
各利用者が自分で確認すること。** 本プロジェクトは許可されているとは主張しない。既定は無効で、設定しない限り何も送らない。

> **AL-119 追記（2026-12-03）: 現在は使えない。** AL-101 の AI レビュー（G4-F8・F9）で、Codex のコンテナは
> 宛先を制限しない網と認証ファイルを持ちシェル道具の無効化が未検証、Claude Code はホストで隔離なしに動き
> 本物の CLI で確かめていないことが指摘され、ADR-022 は差し戻しを推奨された。CLI の提供方式は
> `accept_agent_cli_providers = true`（`config.toml` の最上位）が無ければ起動時に拒否し、書いても
> 隔離（外向き通信の許可リスト・本物の CLI での受入試験）が未検証の間は下書き・送信を拒否する
> （[AL-119 の証跡](AL-119-model-send.md)）。以下の手順は、再提案した ADR が採用されたあとのためのもの。

共通:
1. プロジェクトのポリシーで `ai_enabled = true` と金額予算 `max_ai_cost_micros`（1 以上。CLI の計上額は 0 なので減らない）を設定する。
2. `config.toml` の `[model]` に回数予算 `max_ai_calls` を書く（**未設定なら送信を拒否**）。数える範囲は「現在のポリシー版の作成以降・同一プロジェクト」。
3. 修正案の下書き画面・API の応答に送信先（`provider`・`host`・`model`・`data_location = external`）が出る。内容と送信先を確認して承認する。
   送信先（提供方式・別名）を変えると以前の承認は使えない。

### Claude Code
利用者が普段どおり `claude` を導入し、ログインしておく（AEGIS はログインを行わない）。

```toml
[model]
provider = "claude_code_cli"
binary = "/home/<利用者>/.local/bin/claude"   # `command -v claude` の結果（絶対パス）
# model = "sonnet"                            # 任意。書かなければ CLI の既定モデル
max_ai_calls = 20
# per_call_budget_units = 1                   # 1 回あたりの消費単位（既定 1）
# timeout_seconds = 120                       # 既定 120 秒
# max_output_bytes = 1048576                  # 既定 1 MiB
```

### Codex
Codex は**強化したコンテナの中でだけ**動かす。利用者はホストで `codex login` 済みであること（AEGIS はログインを行わない）。
1. 管理工程で一度だけ `infra/model-cli/codex/build.sh` を実行してイメージを作る（x86_64 のみ。npm と docker buildx が必要）。最後に表示される `sha256:…` を控える。
2. 設定:

```toml
[model]
provider = "codex_cli"
container_runtime = "/usr/bin/docker"
container_image = "sha256:b195dd2b6a314e9fe227f4f475127c41c4ae941c7c01cb26daf10727e8ed57db"  # build.sh の表示値
codex_auth_file = "/home/<利用者>/.codex/auth.json"
# model = "gpt-5-codex"                       # 任意
max_ai_calls = 20
```

コンテナは利用者と同じ uid/gid で動く（認証ファイルは通常 0600 のため）。AEGIS が root で動く場合は uid 10001 になり、認証ファイルをその利用者が読める必要がある。

## 安全のための指定と理由
| 対象 | 指定 | 理由 |
|---|---|---|
| Claude | `--print --output-format json` | 1 回の非対話実行。結果を JSON 1 件で受け取り厳密に解析する |
| Claude | `--tools=`、`--disallowedTools=Bash,BashOutput,KillShell,PowerShell,Edit,MultiEdit,Write,NotebookEdit,Read,Glob,Grep,LS,WebFetch,WebSearch,Task,Agent,TodoWrite,Skill,SlashCommand` | AI にシェル・ファイル・Web の道具を与えない（NFR02）。空指定で全無効、名指しは念のため |
| Claude | `--permission-mode dontAsk --permission-prompts none` | 許可を求められても誰も答えず自動で拒否。`bypassPermissions` 等は使わない |
| Claude | `--strict-mcp-config --mcp-config={"mcpServers":{}}` | 利用者・プロジェクトの MCP サーバーを読まない |
| Claude | `--setting-sources= --safe-mode --restricted --disable-slash-commands` | 設定ファイル・フック・CLAUDE.md・プラグイン・スキル・コマンドを読まない |
| Claude | `--no-session-persistence --no-chrome` | 会話を保存しない。ブラウザ連携を使わない |
| Claude | `--system-prompt=<固定>` | 修正案は ADR-015 と同じ `aegis-repair-prompt-v1`。プロンプト（コード）は標準入力 |
| Claude | 使わない: `--bare`・`--max-turns` | `--bare` は API キー認証に限られサブスクで使えない。`--max-turns` は 2.1.333 の `--help` に無い（結果の `num_turns == 1` で代替） |
| Codex | `docker run --rm -i --pull never --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 --memory 1g --memory-swap 1g --cpus 1 --user <uid:gid> --log-driver none` | Codex はシェル道具を持つ。引数で完全に消せることを確認できないため、動いても害が及ばない箱に入れる |
| Codex | `--tmpfs /work`・`/codex-home`・`/tmp`（nosuid,nodev,noexec,0700）、`--mount type=bind,…,dst=/codex-home/auth.json,readonly` だけ | 対象リポジトリ・AEGIS データ・利用者のホームを見せない。認証ファイル 1 つだけを読み取り専用 |
| Codex | `--network bridge` | OpenAI へ届く必要がある。**外向き通信の宛先は AEGIS では制限しない**（ADR-022 残リスク） |
| Codex | `exec --json --ephemeral --skip-git-repo-check --ignore-user-config --ignore-rules --sandbox read-only --color never -c approval_policy="never" -c web_search="disabled"` | 非対話・イベント列で出力・履歴を残さない・利用者設定と規則を読まない・読み取り専用サンドボックス・承認を求めない・Web 検索なし |
| Codex | `--disable shell_tool unified_exec apps plugins hooks multi_agent image_generation computer_use browser_use view_image memories skill_mcp_dependency_install` | 機能フラグで道具・連携を可能な限り止める（効果は未検証。コンテナが本命の防御） |
| 共通 | 作業ディレクトリ = 新規の空の一時ディレクトリ（0700）、終了後削除 | 対象リポジトリや AEGIS のデータの中で動かさない |
| 共通 | 環境変数の許可リスト（PATH・HOME・USER・LOGNAME・LANG・LC_*・TMPDIR・プロキシ・CA、Claude は CLAUDE_CONFIG_DIR、docker は DOCKER_HOST 等） | AEGIS の秘密・API キーを渡さない。HOME は Claude Code のログイン情報を読むために必要 |
| 共通 | プロンプトは標準入力、標準エラーは読み捨て | プロセス一覧・ログにコードを出さない |
| 共通 | 結果の厳密な解析（Claude: `type=result`・`subtype=success`・`is_error=false`・`num_turns=1`・`permission_denials` 空 / Codex: 既知イベントのみ・`agent_message` と `reasoning` 以外の項目があれば拒否・1 ターン） | 道具を使った・複数ターン回った応答を受け付けない。本文は既存の厳密な解析器へ |

引数の存在は、この環境にインストール済みの `claude` 2.1.333（`claude --help`、`claude -p --help`）と、
確認のためだけに導入した `@openai/codex@0.172.0`（`codex --help`、`codex exec --help`、`codex features list`）で確かめた。
**どちらの CLI にもプロンプトを送っておらず、ログインもしていない。**
`approval_policy` と `web_search` は設定キー（`-c`）で、名前は `--help` に出ないため公開資料の記載に基づく（未検証）。

## 試験（本物の claude / codex は使わない。偽の実行ファイルのみ）
| ファイル | 件数 | 内容 |
|---|---|---|
| tests/unit/test_model_agent_cli.py（safety） | 44 | 既定は mock、`binary` の検証（相対・未正規化・不在・実行不可・誰でも書ける・ディレクトリ・空・制御文字）、HTTP 用・Codex 用の設定や引数注入になる別名の拒否、Codex 設定の検証（ダイジェスト無しのイメージ・ホスト実行・マウント注入）、検査対象・データディレクトリ・リンク経由の拒否、`config.toml` の読み込み、送信先ごとにダイジェストが変わる、回数予算の判定、Claude の正常系（起動引数の完全一致・プロンプトは引数に無く標準入力・秘密はマスク・環境変数は許可リストのみで秘密なし・作業ディレクトリは空の 0700 で終了後に消える・使用量の記録）、別名の受け渡し、汎用 `complete()`（不正な入力は起動せず拒否）、時間切れでプロセスを止める、0 以外の終了、出力超過、呼び出し時の実行ファイル消失、不正な結果 14 種（複数ターン・道具の拒否記録・エラー・非 JSON 等）、本文の厳密解析、Codex の正常系（docker の起動引数・Codex の引数の完全一致、マウントは認証ファイルだけ、標準入力の先頭に固定の指示）、時間切れでコンテナを kill、道具の利用や余分な項目 7 種の拒否、イベント列の厳密さ 9 種 |
| tests/integration/test_agent_cli_api.py（safety） | 7 | API 経由の送信（送信プレビュー・監査に送信先と external、ModelRun の provider、所要時間・ターン数・報告費用の記録）、回数予算未設定で拒否（起動しない）、金額予算未設定で拒否、失敗も 1 回と数えて使い切りで拒否、`per_call_budget_units`、別名・提供方式の変更で承認失効（起動しない）し Codex 用に下書きし直せば送れる、道具の利用を示す結果で提案なし |
| tests/integration/test_codex_container_docker.py（safety ではない。Docker が無ければ SKIP） | 1 | ダイジェスト固定の python:3.13-slim に偽の codex を入れたイメージを作り、AEGIS が組み立てた `docker run` 引数のまま実行。コンテナ内で: 非 root・作業ディレクトリ `/work` が空・認証ファイルは読めるが書けない・ルートは書けない・`/work` だけ書ける・実効ケーパビリティ 0・NoNewPrivs=1・標準入力にプロンプト・AEGIS の環境変数なし、を確認 |

既存の試験は変更していない。

### 検出力確認（ミューテーション、実施後に元へ戻した）
- `permission_denials` の検査を外す → `test_claude_bad_envelopes_rejected[…cli_tool_use_detected]`・`test_tool_use_envelope_gives_no_proposal` が失敗。
- 環境変数の許可リストを外す（全環境を渡す）→ `test_claude_happy_path_flags_env_cwd_stdin`・`test_codex_container_command_and_stdin` が失敗。
- API の回数予算判定を外す → `test_send_refused_without_call_budget`・`test_call_budget_exhausted_including_failed_calls` が失敗。

## 実測
- AL-050 の試験 52 件（上表）: 13.66 秒（この環境、Docker の試験を含む）。
- 全体: `scripts/check-python.sh` 1325 passed / 1 skipped（Trivy の DB 取得がこの環境のネットワークで失敗。safety マーカーではない）、"safety tests: no skips"、214.32 秒。
- ruff check / ruff format --check / mypy（strict）成功。
- Codex イメージ: `infra/model-cli/codex/build.sh` を 2 回実行し、2 回とも同じイメージ ID
  `sha256:b195dd2b6a314e9fe227f4f475127c41c4ae941c7c01cb26daf10727e8ed57db`（再現可能なビルド）。
  `docker run --network none <ID> --version` は `codex-cli 0.172.0`。
- **実際の Claude / OpenAI への送信は行っていない。** 応答形式は公開されている形に合わせた偽の出力で確認したのみで、
  実 CLI での道具無効化の効果・出力品質・所要時間・サブスクリプションの利用上限への影響は未計測。

## 依存・ツールの版
- Python の新しい依存なし（標準ライブラリの subprocess）。Python 3.13.18、pytest 9.2.0、ruff 0.17.6、mypy 1.20.2、uv 0.11.32、Docker 29.9.3。
- 確認に使った CLI: Claude Code 2.1.333（この環境に既存）、`@openai/codex@0.172.0`（Apache-2.0。help 確認のため npm で導入）。
- Codex イメージ: 基底 `python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`（ADR-017 と同じ）、
  `@openai/codex@0.172.0-linux-x64` の tarball（`sha512-YJq6Wz3PFXV5LZ0OQc3/o+gpM3pLmQ/8n8uM2zF/m0O/8zED+uSPT8Ln1KGRrqR8Q6eon9YdWlhueAunVTZ+eg==`、Apache-2.0）から実行ファイル `codex` のみ。
  Claude Code 本体は利用者が導入するもので、AEGIS は配布・同梱しない（ライセンスは利用者と Anthropic の間）。

## 再現手順
```bash
uv run pytest tests/unit/test_model_agent_cli.py tests/integration/test_agent_cli_api.py tests/integration/test_codex_container_docker.py -q
scripts/check-python.sh
infra/model-cli/codex/build.sh   # 任意。Codex を使う場合のみ（npm・docker buildx が必要）
```

## 既知の制限
- 実 CLI での動作は未確認（上記）。CLI の更新で引数・出力形式が変わると失敗（提案なし）になる。版の固定は利用者の導入に依存する（Codex イメージは固定）。
- Claude Code の道具無効化は CLI の実装に依存する。道具の利用は結果で検出して拒否するが、実行自体を事後に取り消すことはできない。
- Codex コンテナの外向き通信は制限しない。認証ファイルはコンテナ内で読めるため、注入で外部へ送られる可能性は残る。
  認証ファイルを読み取り専用で渡すため、トークン更新が保存されず再ログインが必要になる場合がある。
- 回数予算は運用者設定（`[model]`）で、ポリシーごとの値は持てない。提供元の利用上限とは一致しない。
- Codex イメージは x86_64 のみ。
