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
