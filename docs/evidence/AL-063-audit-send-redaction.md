# AL-063 AI 監査レビューの送信経路のマスク（slice_id・パスの仮名化）と評価専用の境界の記録

- 実施日: 2026-12-02 / 起点: [AL-059 の残課題](AL-059-ai-send-redaction.md)（対象外の送信経路）、脅威モデルの G10
- 要件: FR10, FR21, NFR02, NFR05, NFR06 / 試験: T18, T23
- 基準コミット: `a46d69a`（AL-059 の変更はこの基準に含まれていない。AL-059 が触る `model.py`・`model_remote.py`・`sarif.py`・`redaction.py` は変更していない）
- 実装:
  - `packages/adapters/src/aegis_adapters/audit_review.py`（`SendAliases`・`plan_audit`・`AuditPlan`・`payload_digest`、
    `ReviewInput.data()` の仮名化、仮説の仮名 → 実パスの戻し、`AuditApproval.input_digests` と `AuditRun` の照合、プロンプト版 v2）
  - `scripts/ai_audit_bench.py`（評価専用の明記、`--acknowledge-evaluation-only`、固定のベンチマーク対象の確認、送信前の表示、
    承認を送る本文から作る）
  - `docs/adr/ADR-021-ai-deep-audit.md`（§N 追補。状態は「提案」のまま）
  - `docs/evidence/AL-049-ai-review.md`（使い方の例に了承フラグを追記）

## 指摘（変更前の挙動）
1. AI 深掘り監査（AL-049）の送信本文 `ReviewInput.data()` は、`slice_id`（例 `<対象>/<パス>:<開始>-<終了>`）とスパンのパス、
   経路の要約（`path_summary`）中の入口・シンクのパスを **そのまま** 送っていた。`path_summary` は `redact_text` を通すが、
   `slice_id` とスパンのパスは通さず、通したとしても既存のマスクは「秘密らしい塊」だけを伏せる。
   合成の秘密（github 形・AWS 形）をディレクトリ名・ファイル名・slice_id に埋め込むと、送信本文にそのまま残ることを先に失敗する試験で確認した（下記）。
2. 承認（`AuditApproval`）は送信先・最大切り出し数・予算・見積もりだけで、**送る本文に結び付いていなかった**。
   承認後に送る内容が変わっても検出できなかった。
3. G10: AI 監査は `scripts/ai_audit_bench.py` からだけ到達でき、`--yes` が承認になり、製品の登録・所有確認・ポリシー・`ai_enabled` の確認を通らない。
   評価専用であることが文書・コードのどちらにも明記されていなかった。

## 方法
### 1. 送信ごとの仮名化（`SendAliases`）
1. 切り出しから決定的に対応表を作る: 切り出しは `S001`（1 回の送信は 1 切り出し）、ファイルは スパン → シンク → 入口 の初出順に
   `F001`・`F002`…。拡張子は `^\.[A-Za-z0-9]{1,8}$` に合い、かつ `redact_text` で変わらないものだけ残す（言語の手がかり。例 `F001.py`）。
   長い・記号を含む拡張子（例 `.AKIA…`）は捨てる（`F001`）。
2. 送信本文（`data()`）は `slice_id` に仮名、`spans[].path` に仮名を入れる。`path_summary` は仮名で組み立て、ラベル（入口・シンクの説明）の中に
   実パス・slice_id の出現があれば長いものから仮名に置き換えたうえで、従来どおり `redact_text` を通す。
   対応表に無いパスは送らず `SliceRejected("alias_missing")`（実パスのまま送る経路を作らない）。
3. コードの本文は従来どおり `redact_text` だけ（行番号付き）。本文中のパス文字列は仮名化しない（既知の制限）。
4. 対応表は手元の報告（`slices[].path_aliases`、仮名 → 実パス）にだけ残す。送信本文・承認前の表示（`AuditPlan.preview()`）には実パス・slice_id を含めない。
5. 固定のシステムプロンプトに「パスと slice_id は不透明な仮名。そのまま使う」を加え、版を `aegis-audit-prompt-v2` に上げた。

### 2. 仮説のパスの検査（維持）
- 仮説の `path` は **送った仮名** でなければならない。手元の対応表で実パスに戻し、従来どおり「切り出しのスパンのパスか」「その範囲内の行か」を確かめる。
- 未知の仮名（`F009.py`）・実パス（送っていない）・拡張子を落とした形（`F001`）・切り出しの仮名（`S001`）・`../F001.py`・小文字化（`f001.py`）は、
  従来の「切り出し外のパス」と同じ `path_outside_slice` として捨てて数える。入口だけのパス（スパンに無い）の仮名も従来どおり捨てる。
- 戻した後の `Hypothesis.path` は実パスなので、採点（`benchmark_oss` の照合）・SARIF 書き出し（AL-051）は変更不要。
- 外部査読者モード（`score_external_hypotheses`）も同じ規則（査読パケットの本文は仮名化済みなので、回答の `path` は仮名）。

### 3. 承認を送る本文に結び付ける
1. `plan_audit(model, snapshots, slices, max_slices)` が、先頭から読める切り出しを最大 `max_slices` 件まで、送る本文（仮名化・マスク後）を先に作って見積もる（送らない）。
   `estimate_run` はこの見積もりを返す（従来は先頭 `max_slices` 件のうち読めたものだけ。読めない切り出しがあると、実際に送る切り出しと見積もりの対象がずれていた）。
2. `AuditApproval.for_plan` は、送信先・最大切り出し数・予算・見積もりに加えて、本文ごとの `input_digest`（= sha256(プロンプト版 + "\n" + 利用者メッセージ)、従来と同じ定義）を持つ。
   報告の `approval` には `input_count` と `payload_digest`（ダイジェストの並び全体の sha256）を載せる。
3. `AuditRun` は、承認に本文のダイジェストが無い・最大切り出し数より多い・64 桁 16 進でない場合は開始しない（`payload_not_approved`）。
   送信時に作り直した本文のダイジェストが承認に無い切り出しは送らない（`rejected` / `input_not_approved`）。予算・最大切り出し数の判定は従来どおり。
4. スクリプトは送信前に、送信先・送る切り出し数・読めない数・パスの仮名の数・見積もり・予算・`payload digest` を表示し、`--yes` のときだけこの計画から承認を作る。

### 4. 評価専用の境界（G10）
- スクリプトの docstring・`--help`（epilog）に「評価専用・固定のベンチマーク集合だけ・製品の確認を通らない・製品の機能ではない」を明記した。
- 対象は `--set`（固定の選択肢）の `config/benchmark/*.json` からだけ来る。任意の対象パス・URL の引数は無い。引数の省略形を無効にした（`allow_abbrev=False`）。
- 取得の前に、各対象が固定コミット（40 桁 16 進）・https か本リポジトリ自身（`self`）・安全で重複の無い名前であることを確かめ、外れれば拒否する
  （`benchmark_target_problem`。全 6 集合の実際の設定は通ることを試験で確認）。取得後は従来どおり HEAD が固定コミットであることを確かめ、
  書き出しは固定コミットの git オブジェクトから行う（作業ツリーの内容は使わない）。
- モデル呼び出しモード（`--model-config`）は `--acknowledge-evaluation-only` が無ければ、取得・検査の前に拒否する（終了コード 2）。
  了承があり `--yes` が無ければ、表示だけして送らない（終了コード 3、従来どおり）。mock・キー無し・単価未設定の拒否は従来どおり先に行う。
- 製品の API・画面には結線していない（`apps/` は変更していない）。

## 先に失敗する試験で指摘を確認
基準コミット `a46d69a` に新しい試験ファイル `tests/unit/test_audit_send_redaction.py` だけを置いて実行: **14 failed / 0 passed**。
- 漏えいそのものを示した失敗 3 件（assert で失敗）: `test_review_input_hides_secret_path_and_slice_id`・
  `test_label_containing_real_path_or_slice_id_is_aliased`・`test_entry_only_path_alias_is_not_a_span_path`。
  例: 送信本文に `"path": "app/ghp_…/AKIA….py"`・`"path": "lib/ghp_…/helper.py"` が残っていた。
- 残り 11 件は新しい API（`plan_audit`・`SendAliases`・`ReviewInput.aliases`）が無いための失敗（AttributeError）。

## 試験（すべて合成フィクスチャ・safety マーカー付き。外部ネットワーク・実キー・実モデルなし。偽サーバーは 127.0.0.1）
| ファイル | 件数 | 内容 |
|---|---|---|
| tests/unit/test_audit_send_redaction.py（新規） | 14 | 合成秘密（github 形をディレクトリ名、AWS 形をファイル名と slice_id）を含むパス・slice_id が、送信本文・ラベル経由・入口だけのパス・記録用の偽モデルが受け取った本文・査読パケットの本文・偽サーバー（OpenAI 互換 / Anthropic）の要求本文のどれにも無い。仮名 `F001.py`/`F002.py` の仮説が実パスに戻り slice_id も実の値。未知の仮名・実パス等 6 種は `path_outside_slice`、既知の仮名でも範囲外の行は `line_outside_span`。対応表は決定的で送信データに無い。危険な拡張子は仮名に残らない。承認の `input_digests` = 実際に送った本文の sha256 の並び、`payload_digest` も一致、報告・承認前の表示も同じ値で実パスを含まない。承認後に内容が変わると送らない（`input_not_approved`、送信 0 回）。本文の承認が無い・多すぎる・形が違う承認は `payload_not_approved`。計画は読める切り出しだけを最大件数まで数える。 |
| tests/unit/test_ai_audit_bench.py（10 件追加） | 17 | 了承フラグが無ければ `--yes` があっても取得前に拒否・省略形 `--ack` は不可。固定コミットでない・`file://`・ローカルパス・`../` 名・名前の重複の対象は取得前に拒否。実際の 6 集合は通る。`--target`/`--repo`/`--url`/`--snapshot`/`--path` は引数エラー。`--set` にパス・URL は不可。`--help` と docstring に評価専用の明記。既存のモデル呼び出し試験に、表示（評価専用・送る件数・仮名の数・予算・ダイジェスト）と、表示したダイジェスト = 承認 = 偽サーバーが受け取った本文のダイジェスト、送信本文に実パスが無く仮説は実パスに戻ること、を追加。 |
| tests/unit/test_audit_review.py（件数は不変） | 27 | 下記のとおり既存の試験を新しい契約に合わせた。 |

### 既存試験の変更（弱めていない）
- `tests/unit/test_audit_review.py`
  - `_hyp()` の既定のパスを `app/views.py` → `F001.py`（同じファイルの仮名）。偽モデル・偽サーバーが返す仮説は、送った本文に合わせて仮名で書く必要があるため。
    検査の強さは同じ（切り出し外の `app/other.py`・`../app/views.py` は従来どおり捨てる）。
  - `test_output_validation_drops_and_counts_invalid_items`: 実パス `app/views.py` の項目を 1 件追加し、`path_outside_slice` の期待値を 2 → 3（完全一致のまま）。
  - `_approval()` を、送る本文から計画を作って承認する形（`plan_audit` + `AuditApproval.for_plan`）に変更。承認に本文のダイジェストが要るため。
  - `test_run_requires_matching_approval_and_real_model`: 各拒否理由（送信先・予算・最大件数・プロンプト版・mock）を確かめる承認に、形の正しいダイジェストを 1 つ持たせた
    （そうしないと新しい `payload_not_approved` より前の検査を確かめられない）。`payload_not_approved` の確認を 1 つ追加。
  - `test_fake_server_end_to_end`: 承認を計画から作る形に変更。期待値は不変。
- `tests/unit/test_ai_audit_bench.py`
  - 外部査読者の仮説の `path` を仮名 `F001.py` に変更し、実パスの項目を 1 件追加（`dropped_by_reason` に `path_outside_slice: 1` が増える。完全一致のまま）。
  - 盲検パケットの試験に、本文（`user_message`）に実パスが無く仮名があること、最上位の `slice_id` は回答の鍵として実の値であることを追加。
  - モデル呼び出しの試験に `--acknowledge-evaluation-only` を追加（新しい必須の了承）し、上記の確認を追加。

### 検出力確認（ミューテーション。各変更後に関連 3 ファイルを実行し、元に戻した）
| 変更 | 失敗した試験 |
|---|---|
| 送信本文に実の slice_id | 8 件 |
| 送信本文に実のスパンのパス | 8 件 |
| 経路の要約を仮名なしで作る | 5 件 |
| ラベル中の実パスを置き換えない | 1 件 |
| 仮説の実パスも受け付ける（仮名が無ければ実パスとして扱う） | 3 件 |
| 送信時のダイジェスト照合を外す | 1 件 |
| 本文のダイジェストの無い承認を受け付ける | 2 件 |
| 拡張子を無条件に残す | 1 件 |
| スクリプトの了承フラグの確認を外す | 1 件 |
| スクリプトの固定対象の確認を外す | 1 件 |
| スクリプトの承認を従来の形（見積もりだけ）に戻す | 1 件 |

## 実測
- 関連 3 ファイル 58 件: 約 0.6 秒（この環境、偽サーバー込み）。
- 全体: `scripts/check-python.sh -q -rs`: **1612 passed / 16 skipped / 0 failed**、"safety tests: no skips"、231 秒。
  SKIP の内訳: Bandit の固定イメージ未構築 7 件・Opengrep の固定イメージ未構築 8 件・Trivy の DB 取得失敗（この環境のネットワーク）1 件。いずれも safety マーカーではない。
- `uv run ruff check .`・`uv run ruff format --check .`・`uv run mypy`（strict、113 ファイル）: すべて成功。
- ruff 0.17.6、mypy 1.20.2、pytest 9.2.0、CPython 3.13.18、SQLite 3.53.1。

## 依存・ツールの版
- 新たな Python・Node の依存は追加していない（標準ライブラリの `re`・`hashlib`・`pathlib` のみ）。

## 既知の制限
- **コードの本文中のパス文字列は仮名化しない**: 送るのは行番号付きのコード片で、その中の import 文・コメント・文字列にパスやファイル名が書かれていれば、
  既存のマスク（`redact_text`）で伏せられる範囲を除いてそのまま送られる（変更前と同じ）。
- **拡張子・行番号・スパンの数は送る**: 仮名でも、拡張子（短い英数字だけ）・行番号・1 切り出し内のファイルの数と順は分かる。ディレクトリ構造・ファイル名・対象名は送らない。
- **ラベルの置き換えは完全一致だけ**: ラベル中の実パス・slice_id は完全一致の出現だけを仮名にする。ラベル中のパスの一部（ディレクトリ名だけ等）は `redact_text` の範囲でしか伏せない。
  現在の切り出しの作り手（`scripts/codemap_export_slices.py` は固定の語 `entry`・`file-window` と危険な呼び出しの種類、代替切り出しは規則 ID）はラベルにパスを入れない。
- **査読パケットの最上位と索引の slice_id は実の値**: 外部査読者モード（評価専用）では、回答の鍵として `packet-NNNN.json` の最上位と `index.json` に実の slice_id を残している。
  パケットを外部の査読者（別セッションの AI を含む）に渡すと、slice_id に含まれる対象名・パスは渡る。対象は固定の公開ベンチマーク集合だけ。製品の送信本文（`user_message`）には含まれない。
- **過去の報告・仮説との互換**: プロンプト版が v2 になり、仮説の `path` は仮名で書く必要がある。v1 の時点で実パスで書いた `{slice_id: {"hypotheses": [...]}}` 形式の外部仮説ファイルは、
  再採点すると `path_outside_slice` で捨てられる（`docs/evidence/data/al049-*` の記録は別形式で、この採点経路を通らない）。
- **同じ内容の切り出し**: 仮名化により、別のファイルにある同じコード・同じ行範囲の切り出しは同じ本文（同じダイジェスト）になる。承認は本文に対するもので、件数は `max_slices` で制限する。
- **製品からの利用は未設計**: 製品の API・画面から AI 監査を使うには、修正提案の送信（AL-019）と同じ登録・所有確認・ポリシー・`ai_enabled`・人の承認の設計が別途必要。本 Issue では結線していない。
- **実モデルでの確認はしていない**: 仮名にしたことで AI の読み取りが変わるか（例: ファイル名・ディレクトリ名の手がかりが無くなる）は、実モデルで測っていない。

## 再現手順
1. `uv sync` のあと、`uv run pytest tests/unit/test_audit_send_redaction.py tests/unit/test_audit_review.py tests/unit/test_ai_audit_bench.py`
2. 全体: `uv run ruff check . && uv run ruff format --check . && uv run mypy`、`scripts/check-python.sh -q -rs`
3. 先に失敗することの確認: 基準コミット `a46d69a` を別ワークツリーに取り出し、`tests/unit/test_audit_send_redaction.py` だけを置いて実行する（14 failed、うち漏えいの assert 3 件）。
