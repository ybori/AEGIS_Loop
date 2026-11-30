# レッドチーム試験の記録: 管理 API とその周辺

- 実施日: 2026-11-30 / 基準コミット: a5638233c7f0e100752ae3c0cd2448f3c264ddb5
- 範囲: 管理 API（認証・セッション、CSRF/オリジン/Host、状態機械と認可、入力処理、公開判定）と、
  登録パスのすり替え（TOCTOU）。対象リポジトリの内容・差分・AI 出力の敵対性は別試験の範囲。
- 方法: 自分たちの製品に対し、FastAPI TestClient でアプリを同一プロセス起動し（`tests/api_support.make_harness`）、
  合成フィクスチャ（実行時生成の Git リポジトリ）だけで攻撃を試行。コードも読んで仮説を立てた。
  外部ホストへの通信・攻撃コード生成は行っていない。
- 試験: `tests/integration/test_redteam_api.py`（`pytest.mark.safety`、99 件。パラメータ展開込み）

## 結果の要約
- 脆弱→修正: 14 項目（下表）。修正前のコードで 37 件が失敗し、修正後に全件合格することを実測した
  （修正を一時的に戻して同じ試験を実行して確認）。
- 防御できた: 認証・CSRF・Origin・Host・ループバック制限・CORS・登録パス検証などの主要境界は健全。
- critical の境界バイパス（未認証での操作、別オリジンからの変更、main への公開）は見つからなかった。

## 攻撃一覧
| # | 攻撃 | 結果 | 深刻度 |
|---|---|---|---|
| 1 | ログイン総当たりの失敗上限を並列リクエストで回避（60 並列で誤った秘密を送信） | 脆弱→修正（修正前: 上限 10 に対し 13 回照合。修正後: 10 回以下） | Low（秘密は 256bit 乱数で総当たり自体は非現実的） |
| 2 | X-Forwarded-For / X-Real-IP の偽装でロックアウト解除 | 防御できた（失敗は全体で計数、ヘッダーを参照しない。`proxy_headers=False`） | — |
| 3 | ロック中に正しい秘密でログイン | 防御できた（429。窓経過後は成功） | — |
| 4 | セッション固定（攻撃者が決めた Cookie を植え付け） | 防御できた（サーバー生成トークンのみ有効） | — |
| 5 | ログアウト後の盗用 Cookie 再利用 / 期限切れセッション / reset-login 後の旧セッション・旧秘密 | 防御できた（全て 401） | — |
| 6 | 別セッションの CSRF トークンをヘッダーと Cookie に揃えて使用 | 防御できた（セッションへの紐付けで 403） | — |
| 7 | 過長・型違いの秘密、秘密値のエラー応答・監査・ログへの反映 | 防御できた（422、値を返さない・残さない） | — |
| 8 | Origin 欠落・`null`・別ホスト/ポート/スキーム・接尾辞偽装・末尾 `/`・`[::ffff:127.0.0.1]`・`0.0.0.0` で変更操作 | 防御できた（全て 403 bad_origin） | — |
| 9 | text/plain のフォーム POST（単純リクエスト）で CSRF | 防御できた（CSRF ヘッダーなしで 403） | — |
| 10 | CSRF ヘッダーのみ（Cookie なし） | 防御できた（403） | — |
| 11 | DNS リバインディング（Host: 外部名・ポート違い・接尾辞偽装・空・127.0.0.2） | 防御できた（400 bad_host） | — |
| 12 | 非ループバック接続元 + `X-Forwarded-For: 127.0.0.1` | 防御できた（403 non_loopback） | — |
| 13 | CORS で外部オリジンに読み取り許可を出させる | 防御できた（ACAO ヘッダーなし、X-Frame-Options: DENY） | — |
| 14 | 順序違反（送信前の承認、承認前の検証、検証前の公開）・二重公開 | 防御できた（422） | — |
| 15 | 手入力検証 `POST /repairs/{id}/verify` に存在しない run ID を渡す | 脆弱→修正（修正前: 外部キー違反で 500。修正後: 422 run_not_found） | Low |
| 16 | 同エンドポイントで、未実行（queued）の run を「検査成功」と申告して verified にする | 脆弱→修正（修正後: 422 run_not_completed。repair は approved のまま） | **High**（FR11「検査不能を合格にしない」違反、公開の前提を偽装可能） |
| 17 | 同エンドポイントで別プロジェクトの run・承認コミット以外を検査した run を使う | 脆弱→修正（422 run_mismatch） | Medium |
| 18 | 公開時の `head_sha` を承認時 SHA と同じ値で申告し、実 HEAD が動いていても公開 | 脆弱→修正（実リポジトリの HEAD を gitsafe で読み、申告値・承認時 SHA と照合。読めなければ拒否） | **High**（TH10 の SHA 照合が申告値頼みで無効だった） |
| 19 | ポリシー期限切れ後に 下書き・AI 送信・差分承認・手入力検証・公開 を実行 | 脆弱→修正（修正前は全て成功。修正後は 403 policy_expired） | **High**（TH03。AI 送信は外部送信を伴う） |
| 20 | 承認済み repair を再送信して awaiting_approval に巻き戻す（別差分の再承認、AI 予算の再消費） | 脆弱→修正（送信は draft からの 1 回のみ。409 not_draft） | Medium |
| 21 | 上限内の AI 送信を繰り返して予算を超える（予算が累積されない） | 脆弱→修正（ポリシー版作成以降の ModelRun 費用を差し引く。残 0 以下は送信拒否） | Medium（TH12 / A6） |
| 22 | 差分承認の並行二重送信（8 スレッド同時） | 脆弱→修正（修正前: 8 件とも成功し承認行 8 件。修正後: 1 件のみ成功。状態遷移を比較交換で原子化） | Medium |
| 23 | idempotency_key の再利用で、別プロジェクト・別コミットの run を自分の run として返させる | 脆弱→修正（409 idempotency_conflict。同一内容の再送は従来どおり同じ run） | Low |
| 24 | 存在しない ID・UUID 以外の ID・`..%2F` を含むパス | 防御できた（404/422、500 なし） | — |
| 25 | 登録: URL 形式・相対パス・改行/NUL 入り・`/proc/self/cwd`・`/`・`..`・許可ルート内の外向きシンボリックリンク・接頭辞だけ一致する兄弟ディレクトリ | 防御できた（422。realpath と commonpath で判定） | — |
| 26 | 登録後に対象ディレクトリを許可外リポジトリへのシンボリックリンクにすり替え（TOCTOU）→ 検査・再検証・公開で外部を読ませる | 脆弱→修正（使用直前に「保存済み realpath が今も実パスで、.git が実ディレクトリ」を再確認。scan worker は blocked + 監査 `target_path_changed`、verify-run は 403 `target_path_changed`、公開は 422 `invalid_sha`） | Medium（所有確認・許可ルートの回避） |
| 27 | 深い入れ子 JSON（5 万段）・2MB の名前 | 防御できた（400 / 422、値を返さない、DB 無変更） | — |
| 28 | ページングカーソルの改ざん（型違いの JSON） | 脆弱→修正（修正前: `["…", 5]` 等で AttributeError による 500。修正後: 422 invalid_cursor） | Low（fail-closed だが不正入力で 500） |
| 29 | `+09:00` 付きのポリシー期限・リスク受容期限 | 脆弱→修正（修正前: UTC 以外は DB 型で拒否され 500。修正後: UTC に正規化して保存） | Low |
| 30 | スケジュールのタイムゾーンに任意文字列（不明名・`../../etc/passwd`・改行・5000 文字） | 脆弱→修正（修正前は無検証で保存。修正後: IANA 名のみ、64 文字以内） | Low |
| 31 | プロジェクト名に改行・CR・ESC を入れて Markdown レポートの見出し・「指摘なし」行を偽装 | 脆弱→修正（名前は制御・書式文字（双方向上書き含む）・行区切りを拒否。レポートの 1 行項目・表セルも無害化） | Medium（報告の偽装） |
| 32 | 公開ブランチ名の注入（`aegis/x..y`・`.lock`・末尾 `.`・前後空白） | 脆弱→修正（git の ref として不正な名前、前後空白付き＝記録値と実 ref が食い違う名前を拒否） | Low |
| 33 | 公開ブランチ名 `aegis/../main`・`refs/heads/main`・`--force`・`+aegis/x:main`・`aegis/x@{1}`・改行・大文字・`MAIN` | 防御できた（従来から拒否） | — |

## 修正内容（最小変更、既存の検査は弱めていない）
- `routes/session.py`: 失敗枠の確認と予約をロックで排他し、照合前に 1 枠予約（成功時に返却）。
- `repairs.py`:
  - `claim_status`: 送信・承認・検証・公開の状態遷移を `UPDATE … WHERE status IN (…)` の比較交換で原子化。
  - `_check_verification_runs`: 手入力検証の run を実在・同一プロジェクト・元 run は承認コミット・
    「成功」申告側は completed、で照合（失敗の申告は安全側なので受理）。
  - `spent_ai_cost_micros`: ポリシー版作成以降の AI 費用合計。送信時に残予算 = 上限 − 使用済み。
  - `record_publish`: 実 HEAD（引数 `actual_head`）で判定し、申告値と食い違えば sha_mismatch。
  - 送信は draft からのみ。
- `routes/repairs.py`: 各段階で `evaluate()` による再判定（下書き・承認・検証・公開は期限/取消/登録/所有確認、
  AI 送信は操作許可・AI 有効・予算まで）。公開は `registered_root_intact` + `resolve_commit(HEAD)`。
- `registration.py`: `registered_root_intact()` を追加。`scan_worker.py`・`verify_worker.py` の実行前判定に組み込み。
- `runs.py` / `routes/runs.py`: idempotency_key の別対象への再利用を 409。
- `aegis_adapters/model.py`: 残予算 0 以下なら見積もり 0 でも送信しない（`evaluate` の BUDGET_EXHAUSTED と同基準）。
- `aegis_core/publishing.py`: ref 名として不正な名前・前後空白付きを INVALID_BRANCH_NAME。
- `pagination.py`（型検査）、`routes/policy.py`・`review.py`（UTC 正規化）、`routes/schedules.py`（IANA 名検証）、
  `routes/projects.py`（名前の文字種）、`reporting.py`（Markdown の 1 行項目の無害化）。

### 既存試験の変更（弱めていない）
- `tests/integration/test_verify_api.py`・`test_publish_api.py`: フィクスチャの run を DB 上で completed にし、
  公開試験は実在の HEAD を承認対象にした（新しい照合に合わせた前提条件の整備。期待値・アサーションは不変）。

## 試験結果（実測）
- `scripts/check-python.sh`: 737 passed / 1 skipped（Trivy DB 取得がこの環境のネットワーク制限で失敗。safety マーカーではない）、
  `safety tests: no skips`。
- `uv run ruff check .` / `uv run ruff format --check .` / `uv run mypy`: いずれも成功。

## 残リスク・未対応
| 項目 | 理由・扱い |
|---|---|
| 手入力検証 `POST /repairs/{id}/verify` はテスト結果・指紋を利用者の申告で受け取る | run の実在・完了は照合したが、テスト成否や指紋は申告値のまま。正規経路は `verify-run`。旧エンドポイントの廃止は ADR-013 のレビュー事項（AL-038 の既知制限）として残す。廃止を推奨 |
| 承認・手入力検証・公開はポリシーの `apply_repair` / `publish_branch` の許可を要求していない | 期限・取消・登録は判定するようにしたが、操作の許可まで要求すると既存の運用・試験の前提が変わるため、ADR で決めるべき仕様変更として未対応 |
| CSRF Cookie は HttpOnly ではなく、Cookie はポートで分離されない | 同じ PC の別ポート（localhost:任意）のページは CSRF Cookie を読める。変更操作は Origin 許可一覧で拒否されるため悪用経路は確認できなかったが、Origin 検証が唯一の壁になる |
| ログインのロックアウトは全体で 1 つ | 同じ PC 上の攻撃者は誤った秘密を送り続けて正規利用者を締め出せる（可用性）。単一利用者・localhost の設計上受容 |
| パスのすり替え確認と git 実行の間の短い競合時間 | `registered_root_intact` の直後にすり替えられる余地は残る。完全な対策は fd 基準のアクセスが必要。許可ルートへの書き込み権限を持つ同一利用者の攻撃に限られる |
| 要求本文サイズの全体上限なし | 項目ごとの長さ上限はあるが、巨大な本文は解析前にメモリへ読まれる。DoS のみで安全境界の回避には繋がらないため未対応 |
| AI 予算はポリシー版ごと | 新しいポリシー版を作ると予算が再設定される（人間の明示的な操作が必要）。費用は見積もり値で計数 |
| 公開は判定と記録のみ | 実 push の公開アダプターは未実装（AL-022）。実装時は push 直前にも HEAD と ref 名を再検証すること |
