# ADR-022 ローカルの AI エージェント CLI（Claude Code / Codex）を利用者自身のサブスクで使う接続口

- 状態: 差し戻し（2026-12-03、ADR-034 の AI レビュー）
- 日付: 2026-12-01
- 関連: AL-050, AL-043, ADR-001, ADR-004, ADR-005, ADR-012, ADR-015, FR10, NFR02, NFR05, NFR06

## 背景
AEGIS Loop はオープンソースで、各利用者が自分の端末で動かす。ADR-015 の接続先（OpenAI 互換・Anthropic）は
API キーと従量課金が前提で、Claude や ChatGPT のサブスクリプションを持つ利用者はそれを使えない。
利用者の端末には、利用者自身がログイン済みの Claude Code（`claude`）や OpenAI Codex（`codex`）が入っていることが多い。
これらを「AI に修正案を作らせる手段」として呼ぶ接続口を加える。

ただしこれらは単なるモデル API ではなく **道具（シェル・ファイル編集・Web 取得・MCP 等）を持つエージェント** である。
AGENTS.md と NFR02 は「AI にシェル・ネットワーク・git の資格情報を与えない」「AI 出力を実行しない」を求める。
本 ADR はこの境界を緩めずに使える条件を決める。

## 決定
1. **提供方式を 2 つ追加する。既定は無効（mock のまま）。**
   - `claude_code_cli`: 利用者の Claude Code を `claude --print`（1 回の非対話実行）で呼ぶ。
   - `codex_cli`: 利用者の Codex を `codex exec` で呼ぶ。**強化したコンテナの中でだけ**実行する（後述 6）。
   - 共通部分（実行ファイル検証・空の一時作業ディレクトリ・環境変数の最小化・標準入力でのプロンプト・
     出力上限・時間上限・厳密な出力解析・回数予算・送信先の表示）は 1 つの抽象（`AgentCliModel`）にまとめる。
2. **設定は運用者だけ（`config.toml` の `[model]`）。** 対象リポジトリ・API 要求・モデル出力からは選べない。
   - `claude_code_cli`: `binary`（claude の絶対パス）、`model`（任意。`--model` に渡す別名）。
   - `codex_cli`: `container_runtime`（docker 互換の絶対パス）、`container_image`（`sha256:…` のイメージ ID か
     `name@sha256:…`）、`codex_auth_file`（利用者の Codex 認証ファイルの絶対パス）、`model`（任意。`--model`）。
   - 共通: `timeout_seconds`（既存キー）、`max_output_bytes`（1 KiB〜8 MiB、既定 1 MiB）、`max_ai_calls`、`per_call_budget_units`。
   - 実行ファイル: 正規化済みの絶対パス・実在・通常ファイル（リンクは解決）・実行可・誰でも書ける状態でないこと。
     **検査対象（`allowed_roots`）とデータディレクトリ（スナップショット・作業領域）の中は拒否**（書かれたパスとリンク解決後の両方）。
     未信頼リポジトリ内に置かれた `claude` を起動させないため。起動直前にも再検証する。
   - `model` は英数字で始まる別名だけ（`-` で始まる値で引数を注入させない）。`base_url`・`api_key_env`・単価は書けない。
3. **送信先は `external`。** データは利用者のログインを通じて提供元（Anthropic / OpenAI）へ渡る。
   送信プレビュー・承認ダイジェストに `provider`（`claude_code_cli` / `codex_cli`）・`host`（`claude-code-cli` / `codex-cli`）・
   `model`（別名、未指定なら `cli-default`）・`data_location=external`・プロンプト版を含める（ADR-015 と同じ仕組み）。
   **提供方式・別名が変われば以前の承認は一致せず送らない。**
4. **予算。** サブスクリプションは呼び出しごとの料金が分からないため、金額見積もり（`estimate_cost_micros`）は 0 とし、
   代わりに**回数予算**を設ける。
   - `max_ai_calls`: 現在のポリシー版の作成以降、同一プロジェクトで CLI へ送ってよい回数。**未設定なら送信を拒否**（`ai_call_budget_unknown`）。
   - `per_call_budget_units`: 1 回の呼び出しが回数予算から消費する単位（既定 1）。残り = `max_ai_calls` − 呼び出し回数 × 単位。
     残りが単位未満なら拒否（`ai_call_budget_exhausted`）。単位を変えると過去の回数も新しい単位で数え直す。
   - 回数は ModelRun（CLI の provider）で数え、**失敗した呼び出しも 1 回と数える**（少なく数えない方向）。
   - 従来の金額予算の判定（ポリシーの `max_ai_cost_micros` が未設定・残り 0 なら拒否）はそのまま残る。
     CLI の計上額は 0 なので金額予算は減らない。CLI が報告する費用（`total_cost_usd` 等）は記録のみで判定に使わない。
5. **Claude Code の起動条件**（2.1.333 の `claude --help` に存在を確認した引数だけを使う）。
   `--print --output-format json --tools= --disallowedTools=<既知の道具の一覧> --permission-mode dontAsk --permission-prompts none
   --strict-mcp-config --mcp-config={"mcpServers":{}} --setting-sources= --safe-mode --restricted --disable-slash-commands
   --no-session-persistence --no-chrome --system-prompt=<固定> [--model <別名>]`
   - `--tools=`（空）で組み込みの道具を無効化し、念のため `--disallowedTools` で既知の道具を名指しで拒否する。
   - 許可の求めは誰も答えず自動で拒否（`--permission-prompts none`）、許可モードは `dontAsk`。`bypassPermissions` 等は使わない。
   - MCP は空の設定だけ（`--strict-mcp-config`）。設定ファイル・フック・CLAUDE.md・プラグイン・スキルを読まない
     （`--setting-sources=`・`--safe-mode`・`--restricted`・`--disable-slash-commands`）。セッションを保存しない。
   - `--bare` は使わない（OAuth を読まず API キー認証に限られ、サブスクリプションで使えないため）。
   - `--max-turns` はこの版の `--help` に無いため使わない。代わりに結果の `num_turns == 1` を要求する。
6. **Codex はコンテナの中でだけ実行する。** Codex はシェル道具を常に持ち、引数・設定でそれを完全に消せることを
   実機で確認できない（`--disable shell_tool` 等の機能フラグはあるが、ログイン・実行をしない本作業では効果を検証できない）。
   NFR02 を守るため、ホスト上では動かさない。
   - 起動: `docker run --rm -i --pull never --network bridge --read-only --cap-drop ALL --security-opt no-new-privileges
     --pids-limit 256 --memory 1g --memory-swap 1g --cpus 1 --user <ホストの uid:gid（root なら 10001）> --log-driver none
     --tmpfs /work --tmpfs /codex-home --tmpfs /tmp（いずれも nosuid,nodev,noexec,0700）
     --mount type=bind,src=<認証ファイル>,dst=/codex-home/auth.json,readonly --workdir /work
     --env CODEX_HOME=/codex-home --env HOME=/work [--env <プロキシ>] --entrypoint /usr/local/bin/codex <固定イメージ>`
   - Codex の引数（0.172.0 の `codex exec --help` / `codex features list` で確認）: `exec --json --ephemeral --skip-git-repo-check
     --ignore-user-config --ignore-rules --sandbox read-only --color never -c approval_policy="never" -c web_search="disabled"
     --disable <shell_tool, unified_exec, apps, plugins, hooks, multi_agent, image_generation, computer_use, browser_use, view_image, memories, skill_mcp_dependency_install>
     --cd /work [--model <別名>] -`（プロンプトは標準入力）。
   - マウントは認証ファイル 1 つ（読み取り専用）だけ。**対象リポジトリ・AEGIS のデータ・利用者のホームは見えない。**
     コンテナ内でシェルが動いたとしても、届くのは空の tmpfs と読み取り専用のイメージだけ。
   - **ネットワーク:** Codex は OpenAI へ接続する必要があるため、コンテナの外向き通信は AEGIS では制限しない（ブリッジ）。
     この構成で守るのは「利用者のファイル・資格情報（認証ファイル以外）に触れさせない」ことであり、外向き通信の宛先制限ではない。
   - イメージは管理工程で `infra/model-cli/codex/build.sh` が作る（基底は ADR-017 と同じダイジェスト固定の python:3.13-slim、
     codex は npm の `@openai/codex@0.172.0-linux-x64` を sha512 で検証して実行ファイルだけを入れる、ネットワークなしでビルド）。
     実行時は `--pull never` で取得しない。設定には `sha256:` のイメージ ID を書く。
   - 時間切れ・出力超過では docker クライアントを止め、`docker kill <名前>` でコンテナも止める。
   - Codex には system prompt の引数が無いため、固定の指示（修正案と同じ `aegis-repair-prompt-v1`）を標準入力の先頭に置き、
     その後に未信頼データを JSON として置く。
7. **共通の実行条件。**
   - 作業ディレクトリは呼び出しごとに新しく作る空の一時ディレクトリ（0700）。終了後に削除。
   - 環境変数は許可リストだけ: `PATH`・`HOME`・`USER`・`LOGNAME`・`LANG`・`LC_*`・`TMPDIR`・プロキシ（`HTTP(S)_PROXY` 等）・
     CA（`SSL_CERT_FILE`・`SSL_CERT_DIR`・`NODE_EXTRA_CA_CERTS`）。Claude には `CLAUDE_CONFIG_DIR`、docker クライアントには
     `DOCKER_HOST` 等を加える。AEGIS の秘密・API キー類（`ANTHROPIC_API_KEY` 等）は渡さない。
     `HOME` は Claude Code が利用者のログイン情報（`~/.claude` 等）を読むために必要（コンテナ内の Codex は `HOME=/work`）。
   - プロンプトは標準入力で渡す（引数に載せない。プロセス一覧に出さない）。標準エラーは読み捨て、記録しない。
   - シェルは使わない（引数リストで起動）。CLI の出力は実行しない。
8. **出力の厳密な解析。**
   - Claude: 標準出力全体が JSON オブジェクト 1 つ。`type=result`・`subtype=success`・`is_error=false`・`num_turns=1`（整数）・
     `permission_denials` が空（道具を使おうとして拒否された記録が無い）・`result` が文字列、でなければ失敗。
   - Codex: JSONL の各行が既知のイベント（`thread.started`・`turn.started`・`turn.completed`・`item.*`）だけ。
     `turn.failed`・`error`・未知イベントは失敗。項目は `agent_message` と `reasoning` だけを許し、
     `command_execution`・`file_change`・`mcp_tool_call`・`web_search`・`todo_list` 等が 1 つでもあれば失敗（道具の利用）。
     ターンは 1 つ、完了した `agent_message` はちょうど 1 つ。
   - 取り出した本文は、修正案なら ADR-015 と同じ厳密な解析器（`parse_proposal_text`）に渡す。
     ほかの用途（例: 監査）向けに、固定のシステムプロンプトと未信頼データの JSON を渡して本文を返す汎用の
     `complete(system_prompt, user_payload_json) -> str` を設ける（データは再マスクし、JSON として妥当でなければ送らない）。
   - 0 以外の終了コード・時間切れ・出力上限超過は失敗。失敗は ModelRun(failed)・監査 error（理由コード）として残し、提案なし。
9. **記録。** ModelRun に provider・model・（報告があれば）入出力トークンを、監査に所要時間・ターン数・報告費用（文字列）を残す。
   これらは記録のみで、予算判定には使わない。

## 検討した代替案
- `claude` / `codex` をホスト上でそのまま実行し、プロンプトで「道具を使うな」と指示する: 指示はプロンプト注入で破られうる。不採用。
- Codex もホスト上で `--sandbox read-only` と機能フラグだけで動かす: 読み取り専用サンドボックスでもシェルで利用者のファイルを読める。
  機能フラグで道具が完全に消えることを確認できない。不採用（コンテナ必須）。
- Codex のコンテナでネットワークを `none` にする: OpenAI へ届かず使えない。宛先を制限する中継（プロキシ）は本 ADR の範囲外（残リスク）。
- Claude Code もコンテナに入れる: 道具を引数で全て無効化でき、ログイン情報（OS のキーチェーン等）をコンテナに渡す方法が環境ごとに異なるため、
  今回は採らない。道具の無効化が将来の版で効かなくなった場合に再検討する。
- 回数予算をポリシー（DB）に持たせる: DB スキーマ変更が要る。運用者設定で足りるため今回は `[model]` に置き、数える範囲はポリシー版ごととした。

## 残リスク
- **実 CLI での確認をしていない。** 引数はインストール済みの `claude` 2.1.333 / `codex` 0.172.0 の `--help`（と `codex features list`）で
  存在を確認しただけで、実際にプロンプトを送って挙動（道具が本当に無効か、`--setting-sources=` の空指定の扱い、JSON の形）を確かめていない。
  出力形式は公開されている形に合わせた偽の実行ファイルで確認したのみ。CLI の更新で引数・出力形式が変わると失敗（提案なし）になる。
- **利用規約。** 利用者のサブスクリプションをツールから自動で呼ぶことが、Anthropic / OpenAI の利用規約・利用上限の範囲内かは
  利用者自身が確認する必要がある。本プロジェクトは許可されているとは主張しない。
- Claude Code の道具無効化は CLI 自身の実装に依存する（AEGIS 側で強制する隔離は無い）。道具の利用は結果の `num_turns`・
  `permission_denials` で検出して拒否するが、検出できない副作用（道具の実行自体）を事後に防ぐことはできない。
- Codex のコンテナは外向き通信を制限しない。コンテナ内で動いたコマンドが外部へ通信しうる（ただし見えるのは空の tmpfs・固定イメージ・
  読み取り専用の認証ファイルだけ）。認証ファイルはコンテナ内から読めるため、プロンプト注入で中身を外部へ送られる可能性は残る。
  認証ファイルを読み取り専用で渡すため、Codex がトークンを更新して保存できない（期限切れ後は利用者がホストで再ログインが必要になりうる）。
- 回数予算は呼び出し回数であり、提供元側の利用上限（時間あたりの回数等）とは一致しない。
- `HOME` を渡すため、Claude Code は利用者のホームの設定・ログイン情報を読む（設定ファイルは無視させているが、管理者設定（managed settings）は適用される）。

## 決定（2026-12-03、ADR-034 の AI レビュー。人間のレビューではない）
P0 の AI レビュー（[記録](../review/P0-ai-review-2026-12-03.md) §3、[ADR-034](ADR-034-ai-review-for-p0.md) 条件 7）の推奨に従い、この ADR を差し戻す。

理由（AI レビュー G4-F8 ほか）:
- Codex のコンテナはブリッジの網で、外向き通信に制限が無い。コンテナの中から読める認証ファイルを、プロンプト注入で外部へ送られうる（high）。
- Claude Code の道具を無効にする引数が効くことを、実際の CLI で試していない（試験は代役の実行ファイル）。管理者設定（managed settings）のフックは動く。

決まり（規範）:
1. 外向き通信の許可リスト（提供元の宛先だけ）と、実際の CLI での試験ができるまで、エージェント CLI の接続先（`claude_code_cli`・`codex_cli`）は
   無効のままにする。
2. 再び提案するときは、上の 2 つを満たした証跡をつけて、新しい ADR か、この ADR への追記で出し直す。

現状（2026-12-03、AL-119 の統合後）: 決まり 1 は**実装済み（AL-119、2026-12-03 統合。ADR-034 条件 4 の再レビュー待ち）**。
`[model] provider` に `claude_code_cli`・`codex_cli` を選ぶには最上位の `accept_agent_cli_providers = true` が要り、無ければ起動時に拒否する
（`apps/api/src/aegis_api/settings.py:114-123`）。了承があっても、隔離（外向き通信の許可リストと本物の CLI での試験）が未検証の間は
下書き・送信を 403 `agent_cli_disabled` で拒否する（`packages/adapters/src/aegis_adapters/model_agent_cli.py:98`、`routes/repairs.py:226`）。
隔離の検証済みを表す `test_only_agent_cli_isolation_verified` は試験専用で、`config.toml` からは設定できない（`settings.py:268-270`）。
製品には隔離の実測が無いので、エージェント CLI は送信に使えない。Codex の外向き通信は今も無制限（コードは残る）。
部品の台帳（`packages/core/src/aegis_core/components.py`）は、有効にする条件の記述は AL-119 で直したが、表との食い違いの根拠（`adrs`）に
差し戻した ADR-022 を挙げたまま。整理は **AL-126**（TODO）。

採否の判断はレビュー用エージェントの推奨を AI が記録したもので、人間のレビューではない（ADR-034 条件 6）。修正の Issue が統合された後も、別の新しい文脈のエージェントの再レビュー（ADR-034 条件 4）が済むまで、その項目を「満たした」とは確定しない。
