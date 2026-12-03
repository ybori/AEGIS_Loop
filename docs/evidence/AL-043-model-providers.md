# AL-043 AI モデル接続（ローカル/クラウドの任意モデル）の記録

- 実施日: 2026-11-30 / 設計: ADR-015（提案・レビュー待ち）
- 実装: `packages/adapters/src/aegis_adapters/model_remote.py`（設定・送信先規則・HTTP・固定プロンプト・厳密な出力解析）、
  `model_openai.py`（OpenAI 互換）、`model_anthropic.py`（Anthropic Messages）、`model_factory.py`（アダプター選択・送信先込みプレビュー/ダイジェスト）、
  `apps/api/src/aegis_api/settings.py`（`[model]` 表 → `Settings.model`、既定 mock）、
  `apps/api/src/aegis_api/repairs.py`（送信先込みダイジェスト・送信内容の再照合・失敗記録・累計使用額）、
  `apps/api/src/aegis_api/routes/repairs.py`（設定からアダプターを選択。従来の `MockModel()` 固定を置換）

## 方法（FR10, NFR02, NFR05, NFR06）
1. 接続先は運用者の `config.toml` の `[model]` だけで決まる。API 要求・対象リポジトリ・モデル出力からは選べない。未知キーは起動時に拒否。
2. `base_url` は http(s) のみ。ループバック（`127.0.0.1` / `::1` / `localhost`）だけ http を許可（プロキシを通さない）。他は https 必須。
   資格情報・クエリ・フラグメント入りは拒否。リダイレクトは追わない。時間上限・応答 1 MiB 上限。
3. API キーは `api_key_env` で名前を指定した環境変数から送信直前に読み、ヘッダーにだけ載せる。DB・監査・ログ・本文に入れない。
4. 下書き（`POST /findings/{id}/repairs`）の応答に `destination`（provider・host・model・data_location）を返し、
   送信プレビューにも送信先を含める。承認ダイジェストは送信先込みのプレビューの sha256。mock は従来どおり。
5. 送信（`POST /repairs/{id}/send`）では、実モデルの場合、承認した `code_excerpt` と `summary` の再提示を必須とし、
   再計算したダイジェストが draft 時の承認と一致しなければ送らない（403）。再提示なしは 422 `send_content_required`。
6. 固定のシステムプロンプト（`aegis-repair-prompt-v1`）でコード・指摘を未信頼データと明示。データはマスク済みで JSON としてのみ埋め込む。ツール定義は送らない。
7. 出力は JSON オブジェクト `{rationale, diff, tests_suggested}` だけを受け付ける。それ以外は失敗（提案なし、502 `model_call_failed`、ModelRun failed、監査 error）。
   `tool_calls` / `tool_use` は読まない。提案は再マスクし、差分は承認時の `validate_patch` と隔離再検証を従来どおり通る。
8. 予算は既存の `check_send_approval`（AI 有効・承認一致・予算既知・見積もり ≤ 残予算）をそのまま使い、残予算は「ポリシー上限 − 同一プロジェクトの累計計上額」。

## 試験（すべて 127.0.0.1 の偽サーバー。外部ネットワーク・実キーなし。キー・秘密らしき文字列は実行時生成）
| ファイル | 件数 | 内容 |
|---|---|---|
| tests/unit/test_model_providers.py（safety） | 35 | 既定は mock、危険な `base_url` 9 種の拒否、ループバック=local / https=external、anthropic のキー必須・環境変数名/モデル名の検査、`config.toml` の非ループバック http・未知キー（`api_key` 直書き）拒否、送信先ごとにダイジェストが変わる（mock は従来値）、OpenAI 互換の正常系（要求本文はマスク済み・キーなし・tools なし・システムプロンプト固定・注入文はデータ欄内のみ・Bearer ヘッダー）、キー未設定時は Authorization なし、tool_calls 無視・content なしは拒否、不正出力 10 種の拒否、出力中の秘密のマスク、リダイレクト不追従（転送先に要求が届かない）、時間切れ、応答上限超過・HTTP 500、キー未設定で何も送らない、運用者単価による見積もりと実使用量からの費用、Anthropic の正常系（`x-api-key`・`anthropic-version`・tool_use 無視）と厳密解析 |
| tests/integration/test_model_providers_api.py（safety） | 10 | API 経由で OpenAI 互換・Anthropic の送信が通り、プレビュー・監査に送信先と data_location、要求本文・DB（sqlite と WAL のバイト列）・監査・ログにキーと秘密が残らない、再提示なし 422・内容差し替え 403（送信なし）、モデル名・ホスト変更で承認失効（送信なし）し元に戻すと送れる、mock 下の承認は実モデルで無効、不正出力で提案なし・draft のまま、時間切れで見積もりを計上し累計で予算超過なら次の送信を事前拒否、リダイレクト不追従、`tests/`・`.github/` を変える差分は承認時に `forbidden_path` |

既存試験（`test_repairs_send.py`・`test_repair_approve.py` ほか）は変更していない。

### 検出力確認（ミューテーション、実施後に元へ戻して全件 PASS）
- ダイジェストから送信先を外す → `test_digest_binds_destination`・`test_destination_change_invalidates_approval`・`test_mock_draft_approval_not_valid_for_real_provider` が失敗。
- リダイレクト拒否ハンドラーを外す → `test_redirect_is_not_followed`・`test_redirect_not_followed_via_api` が失敗。
- 送信データのマスクを外す → `test_openai_happy_path_request_is_minimal_and_redacted`・`test_send_via_real_provider_end_to_end[openai/anthropic]` が失敗。
- 送信内容の再照合を外す → `test_real_provider_requires_resending_approved_content` ほかが失敗。

## 実測
- AL-043 の試験 45 件: 7.28 秒（この環境、偽サーバー込み）。
- 全体: `scripts/check-python.sh` 683 passed / 1 skipped（Trivy の DB 取得がこの環境のプロキシで失敗。safety マーカーではない）、"safety tests: no skips"、100.02 秒。ruff check / format --check、mypy strict 成功。
- 実モデル（Ollama・LM Studio・OpenAI・Anthropic）への実接続は**行っていない**（この環境にローカルモデルサーバーもキーもない）。
  応答形式は各提供元の公開仕様に合わせた偽サーバーで確認したのみで、実モデルの出力品質・遵守率・費用は未計測。

## 依存・ツールの版
- 新たな依存なし（HTTP は標準ライブラリ `urllib`）。Python 3.13.18、pytest 9.2.0、ruff 0.17.6、mypy 1.20.2。

## 設定例（データディレクトリの `config.toml`）
単価は micros（100 万分の 1 通貨単位）/ 1,000 トークン。値は例であり、実際の単価は運用者が提供元の料金表で確認して設定する。
AI の利用にはプロジェクトのポリシーで `ai_enabled = true` と予算（`max_ai_cost_micros`）の設定が別途必要（単価 0 のローカルでも同じ）。

Ollama（ローカル、http://127.0.0.1:11434）:
```toml
[model]
provider = "openai_compatible"
base_url = "http://127.0.0.1:11434/v1"
model = "qwen2.5-coder:7b"
```

LM Studio（ローカル、既定ポート 1234）:
```toml
[model]
provider = "openai_compatible"
base_url = "http://127.0.0.1:1234/v1"
model = "読み込んだモデルの識別子"
```

OpenAI（外部）:
```toml
[model]
provider = "openai_compatible"
base_url = "https://api.openai.com/v1"
model = "使用するモデル名"
api_key_env = "AEGIS_OPENAI_API_KEY"
input_micros_per_1k = 0      # 料金表から設定
output_micros_per_1k = 0     # 料金表から設定
```
（AL-119 追記: 端末外の宛先で単価が 0 のままだと、起動時に拒否する。料金表の値（1 以上）を入れること。）

Anthropic（外部）:
```toml
[model]
provider = "anthropic"
base_url = "https://api.anthropic.com"
model = "使用するモデル名"
api_key_env = "AEGIS_ANTHROPIC_API_KEY"
max_output_tokens = 2048
timeout_seconds = 120
```
キーは API サーバーを起動するシェルの環境変数として与える（`config.toml` には書かない。書くと未知キーとして起動拒否）。

## 再現手順
1. `uv run pytest tests/unit/test_model_providers.py tests/integration/test_model_providers_api.py`
2. 全体: `uv run ruff check . && uv run ruff format --check . && uv run mypy && scripts/check-python.sh`

## 既知制限
- 実モデルでの動作・出力品質は未検証（上記）。厳密な JSON 出力に従わないモデルでは提案が得られない（失敗として扱い、合格にはしない）。
- `local` は「宛先がこの端末のループバック」という意味で、ローカルサーバー自身が外部へ中継する構成は検出できない。
- `external` ではマスク済みとはいえコードの一部が外部事業者へ渡る。マスクは網羅を保証しない（NFR06）。
- トークン数の見積もりは 4 文字 = 1 トークンの概算。費用は運用者設定の単価に基づく推定で、請求額とは一致しない場合がある。
  時間切れ後に提供元が課金した場合の実額は把握できず、見積もり（出力上限込み）で計上する。
- 累計使用額はプロジェクト単位・全期間。期間でのリセットは未対応。
- 送信入力の `relative_path` は、指摘の最初の観測の相対パス（無い場合は従来どおりルール ID）。複数ファイルにまたがる指摘は最初の 1 件のみ。
- ストリーミング・関数呼び出し・画像入力・`response_format` は使わない。
- UI（apps/web）からの修正案送信は未実装で、送信先表示・内容の再提示は API のみ。
