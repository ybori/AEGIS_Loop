# AL-034/035/036 実測: コンテナ隔離の能動検査（ADR-024）

関連: ADR-024, ADR-012, AL-009, FR19/FR20/FR21。実施日 2026-12-01。数値はこの環境での実測。

## 何を作ったか
1. **コンテナ隔離ラボ**（`BoundaryKind.DYNAMIC_CONTAINER`）: 対象アプリを `--network none` で起動し、
   固定検査器を対象の network namespace だけに参加させる。外部・ホスト・メタデータへ到達不可、対象の
   ループバックにだけ到達。境界プローブが全成功したときのみ VERIFIED（AL-009 の方式を能動検査へ拡張）。
2. **固定の能動検査器** `active_tester`: クラスごとに固定ペイロードを送り固定オラクルで判定する DAST-lite。
   対応クラス: reflected-xss, sql-injection（エラーベース）, open-redirect, path-traversal,
   command-injection（反射）, ssti（テンプレート評価: {{191*193}}→36863）, xxe（外部実体でローカル
   ファイル読み出し、隔離網なので file: のみ）, ssrf（ラボ内ループバックのおとりへの被弾で判定）。
   確認できたものだけを返す。AI 出力・任意 URL は使わない。
3. **AI 攻撃計画 → 固定狙い撃ち** `active_plan`（AL-036）: AI は (path, param, class) の候補だけを出す。
   送信も判定も固定検査器。AI の文字列はペイロード・コマンド・宛先にしない。無効候補は捨てる。

## 隔離の実測（実 Docker）
`check_dynamic_container_boundary` が VERIFIED。検査器を対象 netns に入れると、外部(example.com)・
ホスト(host.docker.internal)・メタデータ(169.254.169.254) へ到達不可、対象(127.0.0.1:18080)へ到達可、
非 root。`tests/integration/test_boundary_docker.py::test_real_container_lab_boundary_is_verified`。

## 検出の実測（合成アプリ）
正解を凍結した合成アプリに対し、検査前に正解を見ずに検査器をかけた。

| 的 | 方式 | 送信数 | 再現率 | 安全箇所への誤検出 |
|---|---|---|---|---|
| vulnlab（脆弱 5 / 安全双子 5） | 固定検査器・直接狙い撃ち | 10 | 5/5 | 0 |
| vulnlab | 総当たり（全 path+param × 全クラス, 50 送信） | 50 | 5/5 | 0 |
| realistic（脆弱 3 / 安全 2、名前は脆弱性を示さない） | 総当たり（25 送信） | 25 | 3/3 | 0 |
| realistic | **AI 計画 → 固定検査器**（盲検プランナー 1 体） | 3 | 3/3 | 0 |

- `tests/integration/test_active_tester_vulnlab.py`、`docs/evidence/data/al036-active-plan-realistic.json`。
- 盲検プランナーは realistic.py のソースだけを見て（正解は見せず）、脆弱な 3 箇所を当て、安全な 2 箇所
  （パラメータ化クエリ・基準ディレクトリ内に限定したパス）を正しく除外した。計画は 25 送信を 3 に絞った。

## 肝心の安全性: 誤判定は「仮説」止まり
AI が安全な endpoint に誤ったクラスを提案しても、固定オラクルが確認できなければ**指摘にならない**
（確認済み 0 を実測）。静的 AI レビュー（AL-049）の指摘は当たり率が低いが、能動検査は「実際に悪用が
成立したときだけ確認済み」とする。したがって能動検査の確認済みは誤検出が構造的に低い。

## 制限・残リスク（正直に）
- **コンテナは VM よりカーネル共有の分だけ脱出耐性が弱い**（ADR-024 に明記）。ネットワーク到達は対象のみに固定。
- **合成アプリは小さく易しい**。クラスも黒箱で確度高く判定できる 5 種に限る。SSRF・保存型 XSS・多段の
  認可欠陥など、黒箱オラクルが無いものは対象外（静的 AI レビュー側で拾う）。実アプリでの再現率は未測定。
- AI 計画の精度（どの箇所にどのクラスか）は、realistic での 1 例では完璧だったが、一般には静的 AI
  レビューと同程度に揺れるはず。計画が外しても固定オラクルが真偽を決めるので、誤検出は増えない（見逃しは増えうる）。
- 検査器が送るのは良性のマーカー/単一引用符/相対パス/echo で、破壊的動作はしない。対象は使い捨て。
- Aikido 等の製品との直接比較は、同一の的が無いため未実施。公平な比較には同じ凍結データが要る。

## 再現
```bash
uv run pytest tests/integration/test_boundary_docker.py tests/integration/test_active_tester_vulnlab.py
uv run pytest tests/unit/test_active_plan.py tests/unit/test_boundary_check.py tests/unit/test_safety_policy.py
```

## 追記: 無人キャンペーンと自動停止（AL-037）
固定検査器を `campaign_step` の判定下で連続実行する `run_active_campaign` を実装。毎反復の前に
隔離境界を再確認し、次で即停止する（全理由を列挙）: 隔離境界喪失（VERIFIED でない）・反復/回数/時間
上限・停止要求（キルスイッチ）・ポリシー失効・無人設定が無効。対象ごとの排他リースで二重実行を防ぐ。
`unattended_active_testing`（既定無効）を有効にしたときだけ連続実行でき、隔離境界 VERIFIED・宛先固定・
各上限・停止要求は設定で無効化できない常時強制の壁として残る。実測: 合成アプリで反復上限まで回して
既知脆弱を全件収集・安全双子に誤検出 0、境界を途中で FAILED に落とすと次反復前に即停止
（`tests/integration/test_active_campaign.py`、`tests/unit/test_campaign.py`）。

## 追記: 一本の無人オーケストレーション（AL-037 配線）
`apps/api/active_worker.run_unattended_active_audit` が部品を一本に配線する:
排他リース取得 → 隔離境界の確認 → （AI 計画 `plan_to_specs` or 総当たり `enumerate_specs`）→
連続検査（`run_active_campaign`）→ 確認済み所見を SARIF（`active_findings_to_sarif`、名前空間
`external:active-test`、精度 high・重大度クラス相当・AI 自由文/生ペイロードなし）→ 既存の取り込み
（AL-044 `parse_sarif`）へ。AI 仮説（AL-051、未検証・精度 low）とは別扱い。取り込み後も ADR-020 の
検証ループを経る方針は不変。実測（`tests/integration/test_active_worker_e2e.py`）: 合成アプリで
総当たりが確認済み 5 件を SARIF 化し取り込み往復、安全双子は確認済みにならない。AI 計画は送信を
35→2 に絞り同じ確認済み集合。別キー保持中の対象はリースで開始しない（CAMPAIGN_LEASE_HELD）。

## 追記: 能動検査での修正の再検証（ADR-020 を動的に拡張）
`core.verification.verify_active_fix`（純粋）と `adapters.active_reverify.reverify_active_fix` を追加。
同じ ProbeSpec 群を修正前・修正後の隔離対象に固定検査器で再生し、確認済み所見の集合を比較する。
PASS は次を全て満たすときだけ: 差分が承認済み・同じプローブを再生（ダイジェスト一致）・修正前に対象の
悪用が成立・修正後は成立しない・新たな悪用成立が無い（穴のすり替え防止）。ADR-020 §3 の再現テストと
同じ意味づけで、判定は固定ツールの再生結果だけに依る（AI 出力は使わない）。実測
（`tests/integration/test_active_reverify.py`、`tests/unit/test_verify_active_fix.py`）: 脆弱なままなら
REPRO_STILL_FAILS で FAIL、安全な双子に差し替えると PASS、まだ悪用できないものは
REPRO_DOES_NOT_REPRODUCE で UNKNOWN、新たな悪用が増えれば NEW_FINDINGS で FAIL。

## 追記: 利用者提供の対象イメージを隔離ラボで起動し、netns 内で検査（一気通し）
- `boundary_check.docker_app_lab(image, port, command=…, mounts=…)`: 利用者が用意した対象イメージ
  （自己所有アプリの隔離複製）を `--network none`・非 root・権限なし・読み取り専用ルート・資源上限で起動。
  **ビルドはしない**（任意の Dockerfile・ビルド手順を実行しない）。マウントは読み取り専用のみ、
  イメージ参照・ポート・コンテナ側パスを厳密に検証。終了時に必ず破棄。
- 境界の宛先固定プローブは HTTP 応答コードに依らない TCP 接続（`nc -z`）で、任意のポートに対応。
- `active_netns.run_active_tester_in_netns`: 固定検査器（標準ライブラリのみ）のソースと固定の起動部を、
  対象 netns に参加した使い捨て Python コンテナへ標準入力で渡して実行。インストール・マウント・外部通信
  なし、宛先は対象のループバックに固定。ProbeSpec は repr で文字列リテラルとして埋め込み（注入不可を試験）。
  結果は nonce 付きの 1 行で受け取る。
- 実 Docker での実測（`tests/integration/test_app_lab_docker.py`）: 合成アプリを python イメージで起動した
  代役に対し、境界 VERIFIED（外部・ホスト・メタデータ不可・対象ポートのみ到達）、netns 内の検査器で
  7/7 検出・安全双子に誤検出 0。さらに一本の無人オーケストレーション（毎反復で実境界確認＋netns 内検査器）
  で確認済み 8 クラスを SARIF 化。
- 制限: 対象イメージは非 root・読み取り専用ルートで動く必要がある（書き込みは /tmp の tmpfs のみ）。
  外部 API に依存する対象は、依存先をモック化した複製でなければ動かない（ADR-012 の制約どおり）。

## 追記: SSRF をおとり（カナリア）で検知
応答だけでは確証できない SSRF は、ラボ内ループバックに置いた最小のおとり（`LocalCanary`）で判定する。
ペイロードにおとりの nonce 付き URL を埋め、対象がそれを取得して**おとりが被弾したときだけ**成立とする。
おとりはループバックのみ（外部へは一切出ない）。netns 内検査でも、同じ netns におとりを立てるため
対象から 127.0.0.1 で届く。canary が無ければ SSRF は確証せず飛ばす（確認できないものを指摘にしない）。
合成アプリに `/fetch_vuln`（任意 URL 取得）と `/fetch_safe`（許可ホストのみ）を追加。実測: canary 付きで
`/fetch_vuln` を SSRF として検出、`/fetch_safe` と canary 無しは 0。対応クラスは計 8 種になった。

## 追記: 実アプリ相当での誤検出率（実在 OSS 検査の代役）
実在 OSS アプリの隔離検査はこの環境では回せなかった: Docker Hub はレート制限（HTTP 429 / denied）で、
かつ典型的な脆弱デモアプリ（DVWA・Juice Shop 等）は root・書き込み可・DB を要し、ラボの常時強制の壁
（非 root・読み取り専用ルート・網なし）に反するため起動できない。利用者が自分で用意した prebuilt
イメージなら `docker_app_lab` で検査できる（この経路は実 Docker で実証済み）。
代役として、安全に実装した正常 endpoint を多数含む合成アプリ（`vulnlab/realistic.py`、BENIGN 12 種
＋安全な双子 2 ＋植えた脆弱性 3）で、全 endpoint × 全クラスの総当たり（17 endpoint・136 送信）を測った。
結果: 植えた 3 脆弱性を 3/3 検出、**正常・安全 endpoint 14 箇所への誤検出 0**、過検出 0（検出は 3 件ちょうど）。
`tests/integration/test_realistic_fp.py`。固定オラクルが「実際に悪用が成立した」ものだけを確認するため、
正常な実装（エスケープ・パラメータ化・許可リスト・書式検証・パス限定）には反応しないことを示す。
制限: 合成であり実在アプリの多様さは代表しない。実在アプリでの再現率・Aikido との同一条件比較は引き続き未実施。
