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
