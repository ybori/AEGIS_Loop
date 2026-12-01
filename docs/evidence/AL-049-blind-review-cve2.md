# AL-049 実測: 独立データ（cve2）での AI 盲検査読 対 ルールベース

関連: ADR-021（§K コードの地図・§L AI 査読）、AL-048、AL-049、FR21、NFR01/NFR02。
実施日: 2026-12-01。数値はすべてこの実行の実測（再現手順は末尾）。

## 結論（先に）

- 同じ独立データ（cve2: 実在の公開アドバイザリ 38 件、凍結済みの正解 75 箇所）で、
  **AI の盲検査読はアドバイザリ単位で 13/38（34%）**、**ルールベース（Semgrep/Gitleaks/Trivy の既定構成）は 5/38（13%）**。
  両者の和は 14/38（37%）。
- 「読ませた範囲」に正解が入っていたのは 16/38（ADR-021 §K の切り出し、1 対象あたり約 2,000 行）。
  AI はその範囲に入った 16 件のうち 13 件を当てた。**残りの取りこぼしの大半は「読ませなかった」ことによる**
  （コンテキスト管理＝切り出しの網羅が次の壁、という見立てと一致）。
- 誤検出寄りの量: AI の指摘 131 件のうち正解と一致したのは 26 箇所。残り 105 件は「正解に無い」だけで
  誤りとは限らない（アドバイザリにならなかった実在の弱点を含みうる）が、未検証のまま利用者へ出せる精度ではない。
  信頼度別の一致率: high 5/7、med 17/37、low 4/88。
- したがって AI 査読の出力は ADR-021 のとおり **未検証の仮説** として扱い、再現テスト（AL-045）と
  検証ループ（ADR-020）を通ったものだけを「確認済み」とする設計を維持する。

## 条件

| 項目 | 値 |
|---|---|
| データ | `config/benchmark/` の cve2（正解は検査前に凍結。査読者には一切見せていない） |
| 切り出し | `scripts/codemap_export_slices.py --budget-lines 2000`（優先度順、入口だけの切り出しは除外）→ 1,388 切り出し |
| 範囲の上限 | 正解 75 箇所中 34（45%）、アドバイザリ 38 件中 16 |
| パケット | `scripts/ai_audit_bench.py --export-review-packets`（固定プロンプト aegis-audit-prompt-v1、秘密マスク済み） |
| 分担 | `scripts/blind_review_shards.py shard --n 8`（同じ行の重複を除き 8 分担、各約 16 万文字） |
| 査読者 | この開発セッション（利用者のサブスク内）のサブエージェント 8 体。製品の実行時ではない |
| 査読者の制限 | 読めるのは指示書・SYSTEM.txt・自分の分担ファイルのみ。git・Web・コード実行・他ファイル禁止（[指示書](data/al049-blind-reviewer-task.md)） |
| 採点 | `ai_audit_bench.py --hypotheses-file … --reviewer-label claude-code-session-subagents`、照合は path + クラス + 行差 ±3 |
| 生データ | [査読者の仮説 132 件](data/al049-cve2-blind-hypotheses.json)（範囲外 1 件は採点前に破棄） |

## クラス別（アドバイザリ単位、AI）

| クラス | 件数 | AI 検出 |
|---|---|---|
| deserialization | 3 | 3 |
| sql-injection | 3 | 2 |
| path-traversal | 3 | 2 |
| code-eval | 3 | 1 |
| ssti | 2 | 1 |
| yaml-load | 2 | 1 |
| hardcoded-secret | 2 | 1 |
| insecure-random | 1 | 1 |
| other（LDAP 注入） | 3 | 1 |
| command-injection / jwt-verification / open-redirect / ssrf | 各 3 | 0 |
| xss | 3 | 0（ルール側で 1） |
| xxe | 1 | 0 |

範囲に入っていたのに外した 3 件: diffusers の動的モジュール実行（同じファイルの別の行 210 を指した）、
nicegui のアップロード経路（「パス部分は除去されている」と安全側に判断した）、weblate の SSRF（指摘なし）。
それ以外の未検出は正解箇所が切り出し範囲に入っていなかった（例: pysaml2 の XXE、pyjwt/authlib の
アルゴリズム検証、webob/web2py のリダイレクト、geonode のテンプレート XSS は HTML のため地図の対象外）。

## 制限・注意（正直に）

- **査読者は製品の実行時ではない。** 開発セッションのサブエージェントが同じ固定指示で読んだ結果で、
  製品がモデルを呼んだ費用・時間は測っていない（報告にも external_reviewer と明記される）。
  ローカルモデルや他社モデルで同じ値が出る保証はない。
- 査読者は分担ファイル（重複行をまとめた形）を読んだ。パケット 1 件ずつを独立に読ませる製品の実行形態とは
  文脈の量が違う（同じ対象の他の箇所も見える分、有利に働いた可能性がある）。
- 38 件は小さい。1 件の差が約 2.6 ポイント。
- 正解に無い 105 件の真偽は未判定（トリアージしていない）。
- 秘密マスク（AL-010）の高エントロピー判定が、長い識別子（例: 権限確認の関数名、pylint の抑止コメント、
  path_summary 中のパス）を伏せていた。全 1,388 パケット中 1,046 件に `[REDACTED:high_entropy]` が出現。
  認可系の読み取りに不利。**マスクを緩めるのは安全境界の変更なので本変更では触れず、ADR 案として残す**:
  「AI 送信用に限り、英小文字とアンダースコア・ドットだけからなる識別子形のトークン（数字を含まない）は
  高エントロピー判定から外す。既知の秘密パターンと鍵名による伏せは維持し、T06 の非漏えいテストを追加する」。

## 再現手順

```bash
uv run python scripts/codemap_export_slices.py --set cve2 --workdir WORK --out slices.json --budget-lines 2000
uv run python scripts/ai_audit_bench.py --set cve2 --workdir WORK --out export.json --slices slices.json --max-slices 2000 --export-review-packets packets
uv run python scripts/blind_review_shards.py shard --packets packets --out shards --n 8
# 各査読者に shards/SYSTEM.txt と shard-N.txt と指示書だけを渡し hyp-N.json を書かせる
uv run python scripts/blind_review_shards.py merge --slices slices.json --out hypotheses.json shards/hyp-*.json
uv run python scripts/ai_audit_bench.py --set cve2 --workdir WORK --out score.json --slices slices.json --max-slices 2000 --hypotheses-file hypotheses.json --reviewer-label LABEL
```

分担ファイルの生成は決定的（同じパケットから同じバイト列になることを確認済み）。

## 追記: ファイル単位の第 2 パス（2026-12-01、同日）

最初の実測で「範囲に入れば 16 件中 13 件当たる」＝読ませる範囲が壁と分かったため、範囲を広げた。

**予算を増やすだけでは効かない（AI なしで測定）**: 危険な呼び出しの関数の切り出しは 2,000 行で 16/38、
8,000 行で 17/38、無制限（約 58,000 行）でも 17/38。取りこぼしの多くは署名検証・リダイレクト判定・認可などの
「危険な呼び出しが無い論理の欠陥」で、関数単位の切り出しでは原理的に拾えない。参考の上限: 危険な呼び出しを含む
ファイル丸ごと 28/38（約 229,000 行）、Python 全部 37/38（約 475,000 行）。

**第 2 パス**（`codemap_export_slices.py --file-pass-lines 5000`）: ファイルを「危険な呼び出し数 + パス中の
一般的なセキュリティ語 × 5」で順位づけし、対象ごとに 5,000 行まで丸ごと（AI レビューの上限内の窓に分けて）読ませる。
範囲の上限は 16/38 → 26/38（合計約 102,000 行）。

| 構成 | AI 検出（アドバイザリ） | AI の指摘数 | 正解一致（箇所） |
|---|---|---|---|
| ルールベース（参考） | 5/38 | — | — |
| 関数の切り出しのみ（最初の実測） | 13/38 | 131 | 26 |
| ファイル単位の第 2 パスのみ | 17/38 | 126 | 27 |
| **両方** | **20/38（53%）** | 258 | 37 |
| 両方 + ルール | 21/38 | — | — |

新たに当たったもの: authlib・pyjwt の署名検証（jwt-verification 0→2）、kiwi-tcms のリダイレクト判定、
pyyaml の既定ローダー、langflow・diffusers のコード実行、slippers の属性の未エスケープ。
今回も外したもの: command-injection・ssrf・xxe は 0。範囲の上限 26 件のうち 20 件を当てた。

信頼度別（仮説単位、両パスの合計。同じ箇所を両パスで指した重複を含む）: high 16/22、med 28/78、low 9/158。
**high と med だけに絞れば当たりの割合は実用の検討に入る水準だが、low は大半が外れ**。

### 偏り・制限（追加分）

- **順位づけの語の一覧と、査読者への「論理の欠陥も見よ」という指示は、cve2 の取りこぼしを見た後に書いた**。
  cve2 での伸び（16→26 の上限、13→20 の検出）は楽観的。偏りの少ない確認として、別の独立データ cve（27 件）で
  AI なしの範囲の上限だけ測った: 15/27 → 18/27（+3）。cve での AI 査読は未実施。
- 第 2 パスの査読者 9 体のうち 1 体が、指示に反して Bash の grep を自分の分担ファイルにだけ 1 回使った
  （他のファイル・正解・Web は見ていないと報告）。結果はそのまま含めた。
- 第 2 パスで読ませた量は約 390 万文字（9 分担、各 44〜46 万文字）。最初の実測の約 3 倍。
  利用者のサブスクで回せる量だが、数十万行の対象では対象ごとの予算と優先度づけがそのまま費用になる。
- 生データ: [第 2 パスの仮説 126 件](data/al049-cve2-blind-hypotheses-filepass.json)、
  [第 2 パスの指示書](data/al049-blind-reviewer-task-filepass.md)。

### 再現（追加分）

```bash
uv run python scripts/codemap_export_slices.py --set cve2 --workdir WORK --out slices-fp.json --budget-lines 2000 --file-pass-lines 5000
uv run python scripts/ai_audit_bench.py --set cve2 --workdir WORK --out export.json --slices slices-fp.json --max-slices 5000 --export-review-packets packets-fp
# packets-fp から slice_id に "/file-" を含むものだけを別ディレクトリに写し、index.json も絞る
uv run python scripts/blind_review_shards.py shard --packets packets-file --out shards3 --n 9
uv run python scripts/blind_review_shards.py merge --slices slices-fp.json --out hyp-combined.json shards2/hyp-*.json shards3/hyp-*.json
uv run python scripts/ai_audit_bench.py --set cve2 --workdir WORK --out score.json --slices slices-fp.json --max-slices 5000 --hypotheses-file hyp-combined.json --reviewer-label LABEL
```

## 追記: 別の独立データ cve（27 件）での確認（2026-12-01、同日）

cve2 での伸びが楽観的かを確かめるため、もう一つの独立データ cve（実在アドバイザリ 27 件、正解 73 箇所）で、
同じ構成（関数の切り出し 2,000 行 + ファイル単位の第 2 パス 5,000 行）を同じ方法の盲検査読（9 体、各分担は
cve2 と同じく指示書・SYSTEM.txt・分担ファイルのみ）にかけた。今回は両パスを 1 回の分担にまとめて読ませた。

| | アドバイザリ | 正解箇所の再現率 |
|---|---|---|
| ルールベース | 11/27 | 0.19 |
| **AI 盲検査読** | **13/27** | 0.40 |
| **AI + ルール** | **17/27** | 0.47 |
| 範囲の上限（AI なし） | 18/27 | 0.71（52/73 箇所） |

- **cve では AI 単独はルールを 2 件しか上回らない**（cve2 では 15 件差）。cve はルールが元々強い集合
  （ルール 11/27）で、AI とルールが **別のものを見つける**ため、**和が最も効く**（ルール比 +6）。
- AI はルールが取れない open-redirect・ssrf・xxe・weak-password-hash を各 1 件取り、ルールが取れた
  hardcoded-secret・ssti・insecure-random の一部を落とした。
- 信頼度別（仮説単位）: high 11/27、med 10/71、low 8/102。**cve2（high 16/22）より大幅に悪い**。
  信頼度は集合によって揺れ、high だけでも 4 割程度しか当たらない場合がある。
- AI の指摘 196 件中、正解一致 29 箇所。
- 査読者 1 体（分担 7）は報告上 26 件と述べたが、書かれたファイルは 21 件（ファイルを正とした）。
  同じ査読者は Write に加えて自分の出力ファイルに Edit を使った（他のファイルは読んでいないと報告）。
  範囲外の行を指した 2 件は採点前に破棄。
- 生データ: [cve の仮説 200 件](data/al049-cve-blind-hypotheses.json)、[指示書](data/al049-blind-reviewer-task-cve.md)。

### 二つの独立データを合わせた見立て

| | cve2（38） | cve（27） | 計（65） |
|---|---|---|---|
| ルール | 5 | 11 | 16（25%） |
| AI（両パス） | 20 | 13 | 33（51%） |
| AI + ルール | 21 | 17 | 38（58%） |

- AI 査読は検出を **ルール単独の約 2 倍**に増やし、ルールと **併用すると 58%**。ただし cve2 側は
  順位づけの語・指示を cve2 を見た後に作ったため楽観的で、偏りの少ない cve 側では +2（併用で +6）。
- 指摘の当たり率は低く（AI 指摘 454 件中、正解一致 66 箇所）、信頼度も集合で揺れる。
  **AI の指摘は必ず再現テスト（AL-045）と検証ループ（ADR-020）で確かめる前提**であり、
  未検証のまま利用者に「脆弱性あり」と示す使い方は不可（現行の設計どおり）。

## 追記: 精度を上げる試み（2026-12-01）
この環境でできる範囲で AI 監査の当たり率を上げる実験を行った。結論は「信頼度 low を落とす」のが有効で、
別査読者による 1 パスの敵対的検証は逆効果だった。詳細と数表: [AL-051-precision-tuning.md](AL-051-precision-tuning.md)。
