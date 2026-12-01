# 改善後の最終評価（2026-11-30）: ルール v2・関数をまたぐ推定・Bandit（既定無効）

4 チームの並行作業（A: ルール拡充、B: Bandit とルール集のライセンス、C: 関数・ファイルをまたぐ推定、
D: 実世界の評価データ）を統合した状態で、全データセットを同じ手順で再測定した。
既定構成: Semgrep（固定ルール v2 + ラッパー推定）+ Gitleaks。Bandit は既定無効（ADR-017）。

## データセットと独立性
| データセット | 内容 | 改善に使ったか |
|---|---|---|
| dev | PyGoat / DVGA / vulpy / DVPWA（正解 177） | **使った**（ルール設計に使用） |
| heldout | DSVW / Tiredful / lets-be-bad-guys / skf 11 ラボ（正解 86） | **使った**（チーム A が見逃し一覧で優先クラスを決めた） |
| cve | 実在の脆弱性 27 件（GitHub 審査済み勧告、14 クラス、正解 73 箇所） | **使っていない**（スキャナー実行前に正解を固定、A〜C には非公開） |
| realcode | AEGIS 自身、pythondotorg、djangoproject.com、flask（79.6 KLOC） | **使っていない**（D が全指摘を判定済み） |

## 結果（改善前 = cbd3a51、改善後 = 本日の統合後）

| データセット | 指標 | 改善前 | 改善後 |
|---|---|---|---|
| dev | 適合率 / 再現率（検出可能） | 0.846 / 0.743 | 0.853 / 0.786 |
| heldout（独立でなくなった） | 適合率 / 再現率（検出可能） | 0.976 / 0.565 | 0.864 / 0.725 |
| **cve（独立）** | 勧告単位の再現率 | **10/27 = 0.370** | **11/27 = 0.407** |
| **cve（独立）** | 勧告単位（検出可能 23 件） | 10/23 = 0.435 | 11/23 = 0.478 |
| **cve（独立）** | 箇所単位 | 13/73 = 0.178 | 14/73 = 0.192 |
| cve | 修正コミットで指摘が消えた割合 | 8/10 | 9/12 |
| cve | 未ラベルの指摘（判定していない） | 796 | 910 |
| **realcode（独立）** | 指摘数（KLOC あたり） | 69（0.87） | 76（0.95） |
| **realcode（独立）** | 本物の問題 / 設計上問題なし / 誤検出 | 1 / 63 / 5 | 1 / 67 / 8 |
| **realcode（独立）** | 適合率（問題なしも正とする寛容な値） | 64/69 = 0.928 | 68/76 = 0.895 |

cve のクラス別（改善後）: code-eval 2/2、yaml-load 2/2、insecure-random 2/2、deserialization 1/2、hardcoded-secret 1/2、
path-traversal 1/2（改善で +1）、sql-injection 1/2、ssti 1/2。command-injection・open-redirect・ssrf・xss・xxe・weak-password-hash は 0。

## 読み取れること
- **開発に使ったデータでの改善（dev +0.04、heldout +0.16）は、独立したデータではほとんど再現しなかった**（cve の勧告単位 +0.04、1 件増）。
  ルールの追加は「見たことのある書き方」には効くが、実在の脆弱性の多様さには届いていない。
- 実在の脆弱性の見逃しの主因（D の分析）: 別の書き方（`cloudpickle`/`joblib`、シェルを使わない `Popen` での引数注入、lxml の既定値）、
  変数・関数をまたぐ流れ、オープンリダイレクトの書き方の違い。
- realcode の誤検出は v2 のオープンリダイレクト規則で 6 件増えた（モデル・`reverse()` の URL・`url_has_allowed_host_and_scheme` 済みの値への redirect を
  入力由来と判定）。enum 値の誤検出 3 件は修正で消えた。この 10 件は統合担当（Claude）が判定した（D の凍結判定とは別。下表）。
  ルールの修正はこのデータを見て行うと次の評価が楽観的になるため、今回は行っていない。

### realcode の新しい指摘 10 件の判定（統合担当、事後）
| 箇所 | ルール | 判定 | 理由 |
|---|---|---|---|
| pythondotorg `apps/agreements/orders/views.py:230` | open-redirect | 誤検出 | 保存したモデルへの redirect |
| pythondotorg `apps/agreements/views/contracts.py:44` | open-redirect | 誤検出 | 同上 |
| pythondotorg `apps/agreements/views/signing.py:47` | open-redirect | 誤検出 | `url_has_allowed_host_and_scheme` で確認済み |
| pythondotorg `apps/agreements/views/terms.py:154` | open-redirect | 誤検出 | 保存したモデルへの redirect |
| djangoproject `docs/views.py:132` | open-redirect | 誤検出 | `reverse()` で作った内部 URL にクエリを付けるだけ（宛先ホストは固定） |
| djangoproject `docs/views.py:172` | open-redirect | 誤検出 | 検索したモデルへの redirect |
| pythondotorg `apps/sponsors/templatetags/sponsors.py:25` | html-marked-safe-interpolated | 設計上問題なし | HTML ではなく Pandoc に渡す（コメントで明記） |
| djangoproject `templates/registration/password_reset_email.html:4,10,14` | template-autoescape-block-off | 設計上問題なし | テキストのメール本文 |

## 製品の不具合（評価中に発見し修正）
- Gitleaks: 長いルール名（`huggingface-access-token` 等）が再マスクで高エントロピー扱いになり、検査結果全体が失われていた → 要約を固定文に。
- 再検証: 元の検査に修正対象が無くても verified になり得た → `target_not_in_baseline`。
- スナップショット: 上限で漏れたファイルがあっても成功扱い → partial / 検査未完了。
- hardcoded-secret: enum 値を秘密と判定 → 列挙型を除外。

## 結論
- 独立した実在の脆弱性での再現率は **約 4 割（勧告単位）、箇所単位で約 2 割**。「見逃しの少ない検査」ではない。
- 実コードでの指摘は 1 KLOC あたり約 1 件で、ほとんどは設計上問題のないもの。指摘への対応コストは小さいが、本物の問題の発見も少ない。
- 修正の判定（16/16、攻撃 11 種を防御）と、検査できないものを合格にしない性質は維持されている。
- 次の改善候補: オープンリダイレクト規則の絞り込み（モデル・`reverse()`・確認関数を無害化扱い）、Opengrep による本格的な関数・ファイル間追跡（ADR-018 の次段）、
  実在の脆弱性の書き方に基づくルール（cloudpickle/joblib、lxml の既定値、シェルなし Popen の引数注入）。いずれも効果の測定には新しい独立データが必要。

## 追記: オープンリダイレクト規則の絞り込み（2026-12-01）
モデル（`save()` の戻り値・ORM の取得結果・`get_object_or_404`）、固定の宛先に付けるクエリ（`"?..." % x`、`urlencode`、django-hosts の `reverse`）、
`url_has_allowed_host_and_scheme` / `is_safe_url` で確認した値を無害化として扱うよう変更した。陰性・陽性の合成フィクスチャで回帰テストを追加。

| データセット | 変更前 | 変更後 |
|---|---|---|
| dev | TP 110 / FP 19 | TP 110 / FP 19（変化なし） |
| heldout | TP 51 / FP 8 | TP 51 / FP 8（変化なし） |
| cve（勧告単位） | 11/27 | 11/27（変化なし） |
| realcode（指摘数 / オープンリダイレクトの誤検出） | 76 / 6 | 71 / 1 |

注意: この変更は realcode の誤検出を見て行ったため、realcode での改善は楽観的な値。効果の確認には新しい独立データ（作成中）を使う。
残る 1 件（pythondotorg `apps/agreements/views/terms.py:154`）は独自のクラスメソッドで作ったモデルへの redirect。

## 追記 2: 独立データ（cve2 / realcode2）でのオープンリダイレクト修正の効果（2026-12-01）
cve2 / realcode2（[benchmark-independent2.md](benchmark-independent2.md)）は、オープンリダイレクト修正（d9507a1）より前のコミットで作成・判定された。
修正後の構成で再測定した結果:

| データセット | 修正前（ベースライン） | 修正後 |
|---|---|---|
| realcode2 指摘数 / 誤検出 | 40 / 21（うちオープンリダイレクト 4） | 40 / 21（変化なし） |
| cve2 勧告単位の再現率 | 5/38 | 5/38（変化なし） |

realcode で見えた改善（誤検出 6→1）は、独立データでは再現しなかった。wagtail の 3 件は確認関数を通した後の値だが、
確認の書き方が合成フィクスチャと異なるため無害化として認識されない。realcode を見て行った調整がそのデータ特有の書き方に
合っていたことを示す。cve2 / realcode2 を見て規則を直すと次の評価に使えなくなるため、ここでは直していない。

## 追記 3: 独立データ（cve2 / realcode2）での Opengrep（ADR-019）の効果（2026-12-01）
cve2 / realcode2 は Opengrep の規則設計では参照していない（チーム E は該当ファイルを読んでいない）。

| データセット | Opengrep なし（既定） | Opengrep あり |
|---|---|---|
| cve2 勧告単位の再現率 | 5/38（検出可能 0.227） | 5/38（変化なし） |
| cve2 箇所単位 | 12/75 | 12/75（変化なし） |
| cve2 未ラベルの指摘 | 281 | 283 |
| realcode2 指摘数 | 40 | 48（+8） |

増えた 8 件は統合担当（Claude）が事後判定し、すべて誤検出:
- warehouse `admin/views/prohibited_email_domains.py:65`、`prohibited_user_names.py:76`、`vulnerabilities.py:216`（sql）: SQLAlchemy の ORM で組み立てた問い合わせで、文字列から SQL を作っていない。
- wagtail `admin/views/generic/models.py:501, 1283, 1777`、`admin/views/reports/base.py:36`（redirect）: `request.path` に自前のクエリを付けた自サイト内の移動。
- wagtail `admin/views/generic/workflow.py:157`（redirect）: `reverse()` で作った内部 URL への移動。

**結論**: 関数・ファイルをまたぐ追跡（Opengrep）は、独立データでは検出を増やさず誤検出だけを増やした。既定無効（ADR-019）を維持する。

## 追記 4: AI の盲検査読（AL-049、2026-12-01）

同じ cve2 で、コードの地図（AL-048）の切り出し約 2,000 行／対象を、正解を見られない査読者（開発セッションのサブエージェント 8 体、利用者のサブスク内）に読ませた結果、アドバイザリ単位で **AI 13/38、ルール 5/38、和 14/38**。切り出し範囲に入っていたのは 16/38 で、未検出の大半は「読ませなかった」もの。AI の指摘 131 件中、正解一致は 26 箇所（残りは未判定）。詳細と制限: [AL-049-blind-review-cve2.md](AL-049-blind-review-cve2.md)。

追記 4 の続き（同日）: ファイル単位の第 2 パスを加えると **AI 20/38**（ルールとの和 21/38）。ただし順位づけの語は cve2 の取りこぼしを見た後に作ったため楽観的（別データ cve では範囲の上限が 15→18/27）。

追記 4 の確認（同日）: 偏りの少ない別データ cve（27 件）では AI 13/27、ルール 11/27、**併用 17/27**。2 つの独立データ合計 65 件で、ルール 16（25%）→ AI 33（51%）→ 併用 38（58%）。AI の指摘は当たり率が低く、検証前提。
