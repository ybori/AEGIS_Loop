# AL-122 検証と能動検査の安全側への寄せ の記録

- 実施日: 2026-12-03 / 優先度: P0 / 要件: FR12 FR18 NFR01 NFR12 / テスト: T03 T11
- 根拠: AL-101 の AI レビュー（ADR-034）の G7-F2（high）・G3-F1・G3-F2・G3-F8・G3-F3・G7-F6・G6-F5・G3-F16
- 設計: ADR-024・ADR-020・ADR-026 の追記（2026-12-03、AL-122）。Issue: [AL-122](../issues/AL-122.md)
- ベース: `b072462` / ブランチ: `claude/al-122-verification-gating`
- 使ったもの: 合成アプリ（`tests/fixtures/vulnlab`、127.0.0.1）、試験の中で起動するループバックのスタブ、送らずに数える代役のラボ、
  `docker` の代役スクリプト。実 Docker はローカルにある固定イメージだけ。外部の宛先・新しい対象は使っていない。

## 何を変えたか（指摘ごと）
| 指摘 | 修正前 | 修正後 |
|---|---|---|
| G7-F2（AL-054 H-1 の残り） | 全送信に応答があり所見が無ければ PASS。全要求に 5xx・404 の修正後も PASS | 対照の要求の応答の種類が修正前と同じで、対象の入口への確認が 5xx・新たな 404 でないときだけ PASS。他は unknown |
| G3-F1 | 境界の判定は `make_ctx` が返した文脈の `boundaries` で行い、測った値を無視する `make_ctx` なら FAILED でも送った | 文脈の `boundaries` を測った値（DYNAMIC_CONTAINER）だけに置き換え、VERIFIED でなければ `boundary_not_verified` で止める |
| G3-F2 | 境界は束（既定 10 件）の前ごとに測る。喪失後に高々 1 束送る | 束の 2 本目以降の各送信の直前にも測る。喪失後の送信は 0 本 |
| G3-F8 | 再検証は境界の測定だけで送った（登録・所有・ポリシー・リース・停止要求・時間上限を見ない） | 各側を `run_active_campaign` で送り、同じ壁を通す。製品の入口 `run_active_reverify` は排他リースを取る |
| G3-F3 | `ephemeral_cleanup` は測らずに合格（"--rm enforced by runner"） | 確認用コンテナの削除を `container inspect` で測る。測れなければ UNVERIFIED、残れば FAILED |
| G7-F6 | `touch`・`id` が無い・出力が無いと「違反なし」 | 肯定の証拠（"Read-only file system"・0 以外の数の uid）が無ければ違反 |
| G6-F5 | ホスト判定の再現テストは仕様があれば常に使い、外部の指摘が verified になりえた | 設定 `accept_host_judged_repro`（既定は無効）の後ろ。無効なら実行せず監査に denied、外部の指摘は unknown |
| G3-F16 | al091 の測定スクリプトは登録・所有を固定の真で渡し、リースを取らない | 固定の一覧とリポジトリ内のファイルで送信のたびに確かめ、対象ごとの排他リースを取る |

### 再検証の PASS 条件（G7-F2）
**（再レビュー後の注）この節は `8bf62f8` までの条件。百の位だけの比較では足りないと分かり、下の「再レビュー（2026-12-03）の指摘への対応」
の条件に置き換えた。**
各側で、入口（path・param）ごとに 1 本、無害な対照の要求（`CONTROL_CLASS`、固定の値 `1`。所見は出さない。攻撃のクラス一覧
`ACTIVE_CLASSES` には入れないので AI の計画からは選べない）を先に送り、送信ごとの状態コードを記録する。`verify_active_fix` は、
従来の条件に加えて次を満たすときだけ PASS にする（満たさなければ unknown。確定的な不合格の理由があれば従来どおり fail）。

1. 対照を両側で同じ入口の集合（対象の入口を含む。重複なし）に送り、全て応答があった。満たさなければ `control_not_comparable`。
2. 入口ごとに、修正後の対照の応答の種類（状態コードの百の位）が修正前と同じ。満たさなければ `candidate_control_mismatch`。
3. 修正後の、対象の入口への確認（`target_key` の spec）が全て応答あり・5xx でない・修正前に無かった 404 でない。
   満たさなければ `candidate_target_error`。2xx・3xx・4xx（404 以外）は「入力を拒んだ・無害に扱った」修正として認める。

## 修正前後の比較（実測）
同じ入力を、ベース（`b072462` を `git archive` で取り出し、`sys.path` の先頭に置いて読み込む）と修正後で実行した。
代役のラボ（送らずに数える）、ループバックのスタブ（全要求に 500）、合成アプリだけを使った。

| シナリオ | 修正前（b072462） | 修正後 |
|---|---|---|
| A: 測った境界は常に FAILED、`make_ctx` は VERIFIED と主張（3 spec） | **3 本**送信 | **0 本** |
| B: 最初の測定の直後に境界を失う（30 spec、束 10） | **10 本**（喪失後 9 本） | **1 本**（喪失後 0 本） |
| C: 修正前は悪用が成立、修正後は全要求に 500 | **pass**（`ok`） | **unknown**（`candidate_control_mismatch`・`candidate_target_error`） |
| D: `ephemeral_cleanup` を測れないランナー（他のプローブは合格） | **verified** | **unverified** |

## 試験
新しい試験（すべて `pytest.mark.safety`）:
- `tests/unit/test_al122_liveness_rules.py`: PASS 条件の純粋な規則（36 件）
- `tests/integration/test_al122_reverify_gate.py`: ループバックのスタブでの PASS 条件と、再検証の壁・リース（22 件）
- `tests/integration/test_al122_netns_status.py`: 検査器の状態コードの記録と拒否（17 件）
- `tests/unit/test_al122_boundary_probes.py`: `ephemeral_cleanup` の実測と、読み取り専用・非 root のプローブ（23 件）
- `tests/integration/test_al122_host_repro_gate.py`: ホスト判定の再現テストの設定（9 件）
- `tests/unit/test_al122_al091_lab_gate.py`: al091 の測定スクリプトの登録とリース（8 件）

既存の試験は、送信ごとの境界測定に合わせて期待値を厳しくした（喪失後 1 束 → 0 本、測定回数）。代役には測った結果・壁の引数・
対照の状態コードを明示的に渡した。AL-073 の試験は設定を明示的に有効にした。一覧は [Issue](../issues/AL-122.md) の「既存の試験の変更」。

結果（2026-12-03、この環境）:
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 625 files already formatted / `uv run mypy`: no issues（126 files）
- 変更したモジュールを読み込む・変更した試験ファイル（Docker を使わないもの 103 ファイル）: 1878 passed・3 failed（`test_components.py` の起動箇所の台帳・`docker run` テンプレートの数、`test_image_pinning.py` の静的プローブのdocker 呼び出し。確認用コンテナに専用のテンプレートを足していたため）→ 既存のテンプレートを共有し台帳に登録する形に直し、boundary_check・components を読み込む試験 16 ファイルを再実行して 450 passed
- 実 Docker: `tests/integration/test_boundary_docker.py`・`test_app_lab_docker.py`・`test_container_timeout_kill_docker.py` で 23 passed
  （214.7 秒。上の直しの後に再実行）。直す前の `test_app_lab_docker.py` 単独は 9 passed（141.8 秒、無人監査の試験は 114.3 秒）。
  `tests/security/test_host_repro_docker.py`・`test_host_repro_spec_hidden_docker.py` を含む 3 ファイルで 24 passed（80.9 秒）

## 既知の制限
- 対照の値だけを受け付け、それ以外をすべて 4xx で拒む修正後は PASS になりうる。修正後の正常系は固定テスト・再現テストに頼る。
- 送信ごとの境界測定で、能動検査の時間は送信数に比例して延びる（測定 1 回あたり約 1.1〜1.5 秒と確認用コンテナ 1 つ）。
  修正前の実 Docker の所要時間は測っていない。
- 送信中の 1 本は取り消さない。測定と送信の間の短い隙間での境界の喪失は検知できない。
- 能動検査は引き続き API・CLI に配線していない。

## 再レビュー（2026-12-03）の指摘への対応
- 根拠: 独立の再レビュー（ADR-034 条件 4、R5）の N1（medium）・N2（low）・N3（low、G3-F16 の残り）。判定は FAIL（N1 が未解決）だった。
- ベース: `8bf62f8`（統合コミット）/ ブランチ: `claude/al-122-rereview-fixes`
- 使ったもの: 合成アプリ（`tests/fixtures/vulnlab`、127.0.0.1）、試験の中で起動するループバックのスタブ、実 Docker はローカルにある固定イメージ
  （`python@sha256:168d3a5d…`・`busybox@sha256:a7dbc319…`）だけ。外部の宛先・新しい対象は使っていない。依存の追加・版の変更は無い
  （`hashlib`・`re`・`secrets` は標準ライブラリ）。
- 設計: ADR-020 の追記（2026-12-03、AL-122 再レビュー）。Issue: [AL-122](../issues/AL-122.md) の同名の節。

### 新しい PASS 条件（`verify_active_fix` の `_liveness_reasons`）
対照の値は再検証ごとに `secrets` で作る 12 桁の数字の列（入口ごとに 2 つ、両側で同じ値、判定の `control_values` に残す）。検査器は対照の
応答の要約（Content-Type の主の型、本文・Location の値を置き換えた sha256、空か、値を返したか）を返す。従来の条件に加え、次を満たさなければ
unknown（確定的な不合格の理由があれば従来どおり fail）。

1. 両側で同じ（入口・値）の組に対照を送り、全て応答と要約があった。入口ごとに値が 2 つ以上、重複なし、対象の入口を含む（`control_not_comparable`）。
2. （入口・値）ごとに、状態コードが完全に一致し、要約の全項目が一致する。open-redirect の入口だけ Location は有無のみ（`candidate_control_mismatch`）。
3. 対象の入口の対照に、入口が動いている手がかり（値を返す、または本文が空でなく 404・410・5xx でもない）がある（`control_not_informative`、新設）。
4. 対象の入口への確認が全て応答あり・5xx でない・修正前に無かった 404・410・転送（open-redirect のクラスを除く）でない（`candidate_target_error`）。

### 修正前後の比較（実測、2026-12-03）
同じプローブ（リポジトリの外の一時のスクリプト。同じ場面は `test_al122_n1_liveness.py` に試験として入れた。ループバックのスタブと合成アプリだけ。試験の壁 GATE を渡した `reverify_active_fix`）を、`8bf62f8` と修正後で
実行した。修正前の側は合成アプリ（`VulnLab`）、spec は XSS・SQLi（下の双子の行は各クラス 1 つ）。

| 修正後の代役 | 修正前（8bf62f8） | 修正後 |
|---|---|---|
| 全要求（対照を含む）に空の 200 | **pass** | unknown（`candidate_control_mismatch`・`control_not_informative`） |
| 全要求に 204 | **pass** | unknown（`candidate_control_mismatch`・`control_not_informative`） |
| 双子から対象の入口を消し、受け皿が 200 の index | **pass** | unknown（`candidate_control_mismatch`） |
| 全要求に素の 404 のページ | unknown | unknown（`candidate_control_mismatch`・`control_not_informative`・`candidate_target_error`） |
| 双子。ただし値 `1` 以外に 200 のエラー本文 | **pass** | unknown（`candidate_control_mismatch`） |
| 双子。ただし値 `1` 以外に 302 /error | **pass** | unknown（`candidate_control_mismatch`・`control_not_informative`・`candidate_target_error`） |
| 双子。ただし値 `1` 以外に 410 | **pass** | unknown（同上） |
| 双子。ただし値 `1` 以外に 400（N2） | **pass** | unknown（`candidate_control_mismatch`） |
| 双子。ただし数字の列以外に 400（入力の検査に相当、既知の制限） | pass | pass |
| 修正後の双子: reflected-xss・sql-injection・open-redirect・path-traversal・command-injection・ssti・xxe | pass（7 件） | pass（7 件） |
| 修正後の双子: ssrf（おとりの無いラボでは送らない） | unknown | unknown |
| 修正後の双子: 全 8 クラスの入口、対象は XSS（fetch の入口の対照が 500 → 400 に変わる） | unknown | unknown |

純粋な規則の端（R5 の `rules_edge.py` の場面）: 修正前の対照・確認が 404（404 のページに反射する XSS）で、修正後が全要求に素の 404 →
修正前は **pass**、修正後は unknown（`test_al122_control_summary_rules.py::test_404_page_baseline_with_route_gone_is_not_pass`、
ループバックでは `test_al122_n1_liveness.py::test_404_page_xss_with_route_gone_is_not_pass`）。エスケープして同じ 404 のページに返す正しい
修正は PASS（`test_404_page_fixed_by_escaping_passes`）。

### 新しい試験が修正前に落ちること（`8bf62f8` の実装に戻して実行）
- `tests/integration/test_al122_n1_liveness.py`: **10 failed・10 passed**（落ちたのは unknown を求める 10 件すべて。全て `pass ['ok']`。
  通ったのは双子・正しい修正の PASS の 10 件）
- `tests/unit/test_al122_control_summary_rules.py`・`tests/unit/test_al122_liveness_rules.py`: 読み込みで ImportError
  （`MIN_CONTROLS_PER_ENTRY`・`ControlObservation` が無い）
- `tests/unit/test_al122_al091_lab_gate.py`: **6 failed・8 passed**（新しいポリシーの 6 件。`_fixed_lab_policy`・`POLICY_WINDOW` が無い、
  `cmd_run` の固定の VALID）

### 結果（2026-12-03、この環境）
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 689 files already formatted / `uv run mypy`: no issues（130 files）
- `uv run pytest tests -q -p no:cacheprovider -rs -k "active or verif or liveness or reverify or campaign or al091" --ignore-glob="*docker*"`:
  **683 passed**・SKIP 0（144.4 秒）
- 上の選び方に掛からない AL-122 の試験と関係する試験（`test_al122_control_summary_rules.py`・`test_al122_netns_status.py`・
  `test_active_reachability.py`・`test_netns_send_gate.py`・`test_al121_withheld_control_files.py`・`test_components.py`・`test_image_pinning.py`・
  `test_verification_texts.py`・`test_explanations.py`・`test_al091_script.py` 、計 15 ファイル）: **339 passed**・SKIP 0（231.1 秒）
- 実 Docker（他の Docker の試験と同時に動いている可能性がある環境。直接関係するものだけ）:
  `tests/integration/test_al122_reverify_docker.py` **2 passed**（89.4 秒）、`tests/integration/test_app_lab_docker.py` **9 passed**（200.1 秒。
  修正前の記録の 141.8 秒より長いが、同時実行の負荷を分けて測っていない）。`test_boundary_docker.py`・`tests/security/test_host_repro*_docker.py`
  は今回の変更（検査器・判定）の経路を通らないので実行していない。

### 残るリスク（再レビュー後）
- low: 対照の値の形（12 桁の数字の列）は公開。数字の列だけを従来どおり処理し、他の入力を 200 のエラー本文・400 で返す修正後は PASS
  （上の表の「数字の列以外に 400」）。許可リストによる入力の検査と同じ。正常系の後退は固定テスト・再現テストに頼る。
- low: 修正前から値を返さない一定の応答の入口で、修正後が全要求に全く同じ応答を返すと区別できない。open-redirect の入口で本文・状態コードが
  同じ転送に置き換えた修正後も同じ。
- 安全側（使える範囲が狭まる）: 無害な値への応答が毎回変わるアプリは、正しい修正でも unknown。
- info: 送った対照の値は判定に残すが、能動検査は製品に配線しておらず、保存・監査への記録は無い。
- この修正そのものの独立した再レビュー（ADR-034 条件 4）は未実施。

## 再々レビュー（2026-12-03）の指摘への対応
- 根拠: 独立の再々レビュー（ADR-034 条件 4。R5 の N1〜N3 の修正の確認）の M1（medium、潜在）・L1・L2・L3（low）・I4（info）。
  判定は FAIL（M1 が未解決）だった。N1・N2・N3 は閉じた。
- ベース: `69a23e6` / ブランチ: `claude/al-122-rereview-fixes`
- 使ったもの: 合成アプリ（`tests/fixtures/vulnlab`、127.0.0.1）、試験とプローブの中で起動するループバックのスタブ、実 Docker はローカルに
  ある固定イメージだけ。送ったのはリポジトリの固定のペイロード（`active_tester._payload`）だけで、新しい攻撃の文字列は足していない。
  外部の宛先は使っていない。依存の追加・版の変更は無い。
- 設計: ADR-020 の追記「再々レビュー（2026-12-03）での追加」（決定 6.〜9. と ADR 案）。Issue: [AL-122](../issues/AL-122.md) の同名の節。

### 変えたこと
| 指摘 | 修正前（`69a23e6`） | 修正後 |
|---|---|---|
| M1 | sql-injection の確認が 4xx・2xx なら「入力を拒んだ・無害に扱った」として PASS | 確認の応答が対象の入口の対照と同じ状態コードの 2xx でなければ `candidate_target_unobservable`（unknown） |
| L2 | 確認の 4xx は 404・410（修正前に無いもの）以外すべて認める | 400・422 だけ認める。他の 4xx は修正前にもあったときだけ。408・423・425・429 と 1xx は認めない（`candidate_target_error`） |
| L3 | XSS の判定は `"text/html" in Content-Type`（大文字・小文字を区別） | 小文字にしてから比べる（`_is_html`）。netns の台本も同じソース |
| L1 | 記述なし | ADR-020 の追記（決定 9.）・TH24 の残余・AL-122 の既知の制限に「PASS は固定のペイロードが固定の判定で成立しなくなったことだけを示す」 |
| I4 | AL-123・AL-054 の記録に「対照の値 `1`」の残余が残る | 置き換わった旨の注を足した（元の文は残す） |

### 修正前後の比較（実測、2026-12-03）
再々レビューのプローブ（`bypass_probe.py`。リポジトリの外の一時のスクリプト）に、正しいパラメータ化の修正・SQL のエラーを 200 に置き換える
修正後・429 以外の 4xx の場面を足して、`69a23e6` と修正後で実行した。修正前の側は合成アプリ（`VulnLab`）。変わった行と、足した行だけを載せる
（他の行は両方で同じ）。

| 修正後の代役 | 修正前（69a23e6） | 修正後 |
|---|---|---|
| M1: 文字列連結の SQL のまま、SQL のエラーを捕まえて `400 bad id`（代役の中で `OperationalError` が起きる） | **pass** | unknown（`candidate_target_unobservable`） |
| 合成アプリの sql-injection の双子（パラメータ化 ＋ `int()` の検査で `400 bad id`） | pass | **unknown**（`candidate_target_unobservable`。安全側、上の行と区別できない） |
| パラメータ化した問い合わせ、`int()` の検査なし（確認に `200 user: []`） | pass | pass |
| 文字列連結の SQL のまま、SQL のエラーを捕まえて `200 user: []`（代役の中で `OperationalError` が起きる） | **pass** | **pass**（残るリスク。上の行と区別できない） |
| 修正していないアプリ ＋ 入口ごとに 2 本までの制限で 429 | **pass** | unknown（`candidate_target_error`） |
| 同じ制限で 408・423・425・401・403 | **pass** | unknown（`candidate_target_error`） |
| 同じ制限で 503 | unknown | unknown |
| 修正していないアプリが Content-Type を `Text/HTML` と綴る | **pass** | **fail**（`repro_still_fails`） |
| sql-injection: 修正していないアプリが固定のペイロードの目印を含む入力を 400 で拒む（L1） | **pass** | unknown（`candidate_target_unobservable`） |
| reflected-xss・path-traversal: 同上（L1） | pass | pass（既知の制限） |
| XSS: `on…=` を取り除くだけ（L1） | pass | pass（既知の制限） |
| 長さの制限で 400（reflected-xss・path-traversal・command-injection、L1） | pass | pass（既知の制限） |
| 合成アプリの双子: reflected-xss・path-traversal・command-injection・open-redirect・ssti・xxe、入口 5 つ（対象は XSS） | pass | pass |
| R5 の場面（空の 200・204・受け皿・302 /error・410・404 のページの XSS） | unknown | unknown |

### 新しい試験が修正前に落ちること（`69a23e6` のまま、新しい試験だけを足して実行）
- `tests/unit/test_al122_target_probe_rules.py`（39 件）と `tests/integration/test_al122_oracle_gaps.py`（22 件）: **46 failed・15 passed**。
  通った 15 件は、修正前から正しく振る舞う場面（パラメータ化した正しい修正の PASS、XSS の確認の 200・400・422 の PASS、修正前にもあった
  401・403 の PASS、悪用が残る sql-injection の fail、503 の unknown、主の型が小文字の `text/html;Charset=UTF-8` の検出（同じプロセスと
  netns の台本）、HTML でない応答を XSS としない、対象が XSS の再検証の PASS）。

### 既存の試験の変更（厳しくする方向だけ）
- `tests/unit/test_al122_liveness_rules.py`: 修正前の確認（302）に無かった 403 を PASS の一覧から外し、unknown の試験に移した（L2）。
- `tests/integration/test_al122_n1_liveness.py`: 合成アプリの sql-injection の双子の期待を PASS から unknown（`candidate_target_unobservable`
  だけ）に改めた（M1）。他の 6 クラスの双子は PASS のまま。
弱めた・飛ばした・消した試験は無い。

### 結果（2026-12-03、この環境）
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 697 files already formatted / `uv run mypy`: no issues（130 files）
- `scripts/check-python.sh -q -rs tests/unit/test_al122*.py tests/integration/test_al122*.py tests/unit/test_verify_active_fix.py
  tests/integration/test_active_reverify.py tests/integration/test_app_lab_docker.py`（実 Docker の `test_al122_reverify_docker.py`・
  `test_app_lab_docker.py` を含む）: **323 passed**・safety の SKIP 0（316.6 秒。うち 61 件が今回の新しい 2 ファイル）。
  実 Docker のラボでも、双子（対象は XSS）は PASS、全要求に空の 200 は unknown のまま。
- `scripts/check-python.sh -q -rs tests -k "active or verif or liveness or reverify or campaign or al091 or explanation or netns or components
  or image_pinning" --ignore-glob="*docker*"`: **841 passed**・safety の SKIP 0（334.1 秒）。
- 全試験（`scripts/check-python.sh` の全体）は実行していない（ADR-034 条件 3 はコーディネータの全体の実行に依存する）。

### 残るリスク（再々レビュー後）
- low（L1）: 能動の再検証の PASS は、固定のペイロードが固定の判定で成立しなくなったことだけを示す。固定のペイロードだけを防ぐ部分的な
  修正は PASS になりうる（上の表の「既知の制限」の行）。
- low（M1 の残り）: SQL のエラーを捕まえて対照と同じ 200 の通常の応答を返す修正後は PASS（上の表）。新しいペイロードは ADR-032 の変更。
- 安全側: sql-injection を 4xx で拒んで直した正しい修正（合成アプリの双子を含む）は unknown。ADR-020 の追記の ADR 案で利用者の判断を待つ。
- この修正そのものの独立した再レビュー（ADR-034 条件 4）は未実施。

## 3 回目の再レビュー（2026-12-03）の指摘への対応
- 根拠: 独立の 3 回目の再レビュー（ADR-034 条件 4。再々レビューの M1・L1・L2・L3・I4 の修正の確認）の N-A（medium、潜在）・N-B・N-C（low）・
  I-1（info）。判定は FAIL（N-A が未解決）だった。L2・L3 は閉じ、L1・I4 は対応済みとされた。
- ベース: `1b1b5c5` / ブランチ: `claude/al-122-rereview-fixes`
- 使ったもの: 合成アプリ（`tests/fixtures/vulnlab`、127.0.0.1）、試験とプローブの中で起動するループバックのスタブ、実 Docker はローカルに
  ある固定イメージだけ。送ったのはリポジトリの固定のペイロード（`active_tester._payload`）だけで、ペイロードとカタログ（ADR-032）は
  変えていない。command-injection の代役はシェルの解釈を Python で模すだけ（シェルは起動しない）。外部の宛先は使っていない。
  依存の追加・版の変更は無い。
- 設計: ADR-020 の追記「3 回目の再レビュー（2026-12-03）での追加」（決定 10.〜12. と ADR 案）。Issue: [AL-122](../issues/AL-122.md) の同名の節。

### 変えたこと
| 指摘 | 修正前（`1b1b5c5`） | 修正後 |
|---|---|---|
| N-A | sql-injection の確認は状態コードだけを対照と比べる（同じ 2xx なら判断する） | 検査器が確認の応答の要約を記録し（netns の結果も形を検査）、対照（2xx、2 つの対照どうしも同じ要約）と全項目で一致しなければ `candidate_target_unobservable` |
| N-B | 規則は sql-injection だけ（「他のクラスの固定のペイロードはエラーを起こさない」） | sql-injection・command-injection・ssti・xxe。誤った理由の記述は訂正（注を足し、元の文は残す） |
| N-C | 回数の制限の 200・400 は PASS | 上の 4 クラスでは unknown。reflected-xss・path-traversal・open-redirect は既知の制限 |
| I-1 | 受入基準「双子（7 クラス）は PASS」に注が無い | sql-injection・xxe の双子が unknown になった旨の注と、判断（ADR 案）へのリンク |

### 修正前後の比較（実測、2026-12-03）
3 回目の再レビューのプローブ（`probe_r3.py`。リポジトリの外の一時のスクリプト。変更していない）を `1b1b5c5` と修正後で実行した。
修正前の側は合成アプリ（`VulnLab`。command-injection の行だけ、同じ模擬のアプリ）。変わった行と、確かめるべき参照の行を載せる
（他の行は両方で同じ）。

| 修正後の代役 | 修正前（1b1b5c5） | 修正後 |
|---|---|---|
| sql-injection: SQL のエラーを捕まえて `200 invalid id`（代役の中で `OperationalError` が起きる） | **pass** | unknown（`candidate_target_unobservable`） |
| 同じく 200 の JSON のエラー | **pass** | unknown（同上） |
| 同じく本文が空の 200 | **pass** | unknown（同上） |
| 同じく 400・204・422（前回の M1） | unknown | unknown |
| 同じく 302 /error・404 | unknown | unknown（`candidate_target_error`・`candidate_target_unobservable`） |
| 同じく `rows = []`（対照と本文まで同じ `200 user: []`） | pass | **pass**（残るリスク。正しい修正と区別できない） |
| 参考: パラメータ化した正しい修正（確認に `200 user: []`） | pass | pass |
| 参考: 合成アプリの sql-injection の双子 | unknown | unknown |
| command-injection: 注入した `echo` の実行後に、stderr があれば 400 | **pass** | unknown（`candidate_target_unobservable`） |
| command-injection: 検査を足していない同じアプリ（基準） | fail（`repro_still_fails`） | fail（`repro_still_fails` に `candidate_target_unobservable` も付く。確定的な不合格が優先） |
| xxe: 外部実体を解決した後、大きさが 64 文字を超えれば 400 | **pass** | unknown（同上） |
| xxe: 外部実体を解決した後、根の要素が `<user>` でなければ 400 | **pass** | unknown（同上） |
| 合成アプリの双子: path-traversal・ssti・command-injection | pass | pass |
| 合成アプリの双子: xxe | pass | **unknown**（`candidate_target_unobservable`。安全側、ADR 案） |
| sql-injection: 修正していないアプリ ＋ 入口ごとに 2 本までの制限で `200 too many requests` | **pass** | unknown（同上） |
| reflected-xss: 同じ制限で 200・400 | pass | **pass**（既知の制限、N-C の残り） |
| reflected-xss: 同じ制限で 429 | unknown | unknown |
| netns の台本と同じプロセスの検査器の送信の記録・所見（3 つの代役） | 一致 | 一致（台本は変えていない部分の比較。要約の一致は下の試験で確かめた） |

退けた案の実測（xxe に状態コードだけの規則を掛けた場合。一時のスクリプトで判定の関数を差し替えて実行）:

| xxe の修正後の代役 | 採った規則（要約の完全一致） | 状態コードだけ（退けた案） |
|---|---|---|
| 合成アプリの双子 | unknown | pass |
| 外部実体を解決した後、根の要素の検査で 400 | unknown | unknown |
| 外部実体を解決した後、根の要素の検査で 200 の `invalid document` | unknown | **pass** |
| 外部実体を解決した後、大きさの検査で 200 の `invalid document` | unknown | **pass** |

### 新しい試験が修正前に落ちること（`1b1b5c5` のまま、新しい試験だけを足して実行）
- `tests/integration/test_al122_target_summary.py`（54 件）: **42 failed・12 passed**。通った 12 件は、修正前から正しく振る舞う場面
  （パラメータ化した正しい修正の PASS 2 件、前回の M1 の代役 5 件の unknown、command-injection の代役の基準の fail、command-injection・
  ssti の双子の PASS、sql-injection の制限の 400 の unknown、攻撃の送信に対照の要約が付いた記録の拒否）。
- `tests/unit/test_al122_target_summary_rules.py`（64 件）: 新しい型 `TargetObservation` が無いので収集で失敗する（1 error）。

### 既存の試験の変更（厳しくする方向、または同じ主張のまま新しい根拠を入力に足しただけ）
- `tests/integration/test_al122_n1_liveness.py`: 合成アプリの xxe の双子の期待を PASS から unknown（`candidate_target_unobservable` だけ）に
  改めた（N-B）。sql-injection は unknown のまま、他の 5 クラスは PASS のまま。
- `tests/unit/test_al122_target_probe_rules.py`: `test_sqli_target_handled_like_the_control_passes` の入力に対照と同じ確認の応答の要約を
  足した（期待は PASS のまま）。要約が無ければ unknown の確かめを足した。
- `tests/integration/test_al122_netns_status.py`: 届いた攻撃の送信の記録に正しい形の確認の応答の要約を足した（状態コード・値・対照の
  要約・許可の拒否が、要約の欠けで先に落ちずに本来の理由で確かめられるように）。修正前に受け入れていた要約の無い記録は、いまは拒否する
  （新しい試験）。
弱めた・飛ばした・消した試験は無い。

### 結果（2026-12-03、この環境）
- `uv run ruff check .`: All checks passed（終了コード 0）/ `uv run ruff format --check .`: 702 files already formatted（0）/
  `uv run mypy`: Success: no issues found in 130 source files（0）
- `scripts/check-python.sh -q -rs tests/*/test_al122*.py tests/unit/test_verify_active_fix.py tests/integration/test_active_reverify.py
  tests/integration/test_app_lab_docker.py`（実 Docker の `test_al122_reverify_docker.py`・`test_app_lab_docker.py` を含む）:
  - 修正前（`1b1b5c5`、新しい試験なし）: **323 passed**・safety の SKIP 0（319.0 秒）
  - 修正後: **441 passed**・safety の SKIP 0（337.2 秒。うち 118 件が今回の新しい 2 ファイル）。実 Docker のラボでも、双子（対象は XSS）は
    PASS、全要求に空の 200 は unknown のまま。
- `scripts/check-python.sh -q -rs tests -k "active or verif or liveness or reverify or campaign or al091 or explanation or netns or components
  or image_pinning" --ignore-glob="*docker*"`: **846 passed**・safety の SKIP 0（334.1 秒）。
- 全試験（`scripts/check-python.sh` の全体）は実行していない（ADR-034 条件 3 はコーディネータの全体の実行に依存する）。

### 残るリスク（3 回目の再レビュー後）
- low（M1・N-A の残り）: 悪用の表示を隠したうえで対照と本文まで同じ応答を返す修正後（`rows = []` の形）は PASS（上の表）。
  新しいペイロードは ADR-032 の変更。
- low（N-C の残り）: reflected-xss・path-traversal・open-redirect で、回数の制限が 200・400 を返す修正後は PASS（上の表）。
- 安全側: xxe の正しい修正（合成アプリの双子を含む）は unknown。ADR-020 の追記の ADR 案で利用者の判断を待つ。command-injection・ssti でも、
  入力を検査して断る正しい修正・確認の値だけをエスケープする正しい修正・2 つの対照の応答が違う入口は unknown。
- この修正そのものの独立した再レビュー（ADR-034 条件 4）は未実施。
