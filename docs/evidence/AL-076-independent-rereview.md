# AL-076 安全境界の独立再レビュー（AL-052〜075 の修正そのもの）の記録

- 実施日: 2026-12-02
- 基準コミット: `4e0cae8`（main + AL-076〜078 の起票。ブランチ `claude/eager-pascal-n4sy35`）。比較の起点は前回の独立レビューの基準 `9cba4bd`
  （`git log 9cba4bd..4e0cae8` の 73 コミット、`apps` `packages` `worker` の差分 51 ファイル・+5,361/−408 行）
- 方法: 結論を渡されていない別エージェントが、コードだけから敵対的に読み、候補ごとに作業用ディレクトリ（リポジトリの外）の使い捨ての
  スクリプトで確かめた。前回のレビュー記録・AL-05x〜07x の記録・`docs/review/`・脅威モデル §8・PR の説明は、指摘を固めるまで読んでいない
  （ADR と Issue は意図の確認にだけ使った）。製品コード・試験は変更していない。
- 環境: Python 3.13.18（uv）、docker 29.9.3、固定イメージ（python@sha256:168d3a5d…、busybox@sha256:a7dbc319…、Gitleaks・Trivy・Semgrep）。
  合成フィクスチャのみ。外部のホストには接続していない。
- 既存の試験: `uv run pytest -q tests/unit tests/security tests/integration/test_proxy_host_check.py` → **2015 passed**（基準コミットのまま）。

## 範囲
前回のレビュー以降の安全に関わる変更のうち、次を対象にした（括弧は主なファイル）。

| 領域 | 対象 |
|---|---|
| コンテナの命名と時間切れの停止（AL-066） | `aegis_adapters/containers.py`、各起動箇所（boundary_check・test_runner・active_netns・gitleaks・trivy・semgrep・opengrep・bandit） |
| 送信ごとの停止判定と検査器の標準入力の約束（AL-069） | `active_netns.py`、`active_lab.py`、`active_campaign.py` |
| ラボの宛先固定・リース・境界プローブ（AL-056・AL-058） | `active_lab.py`、`active_lease.py`、`active_worker.py`、`active_reverify.py`、`boundary_check.py`、`isolation.py` |
| ラボの対象イメージ・マウントの制限（AL-068） | `boundary_check._validate_app_launch`・`_checked_snapshot_root`・`_require_local_image` |
| SARIF の取り込み元の予約と取り込みの判定（AL-065・AL-075） | `sarif.py`、`imports.py`、`routes/imports.py`、`safety.Operation.IMPORT_FINDINGS` |
| 受け入れ設定の分離・旧キーの別名（AL-075） | `settings.py`、`boundaries.py`、`test_runner.select_test_runner`、`main.audit_config_notices` |
| AI 送信のマスクと費用の計上（AL-059・AL-063） | `model.py`、`model_remote.py`、`audit_review.py` |
| 画面の中継の Host・XFF の検査（AL-060） | `security.py`、`apps/web/proxy.ts`、`apps/web/next.config.ts` |
| テスト実行の標準ライブラリ名の偽装対策（AL-057） | `test_runner.py`（`-I -B`・sys.path の順序） |
| 差分の禁止パス・禁止名・禁止語（AL-057・AL-072） | `patching.py`（と、差分を当てる `applier.py`） |
| 再現テストだけを根拠にした verified の格下げ（AL-072） | `verification.py` |
| ホスト判定の再現テスト（AL-073） | `host_repro.py`、`test_runner.run_host_repro`、`verify_worker.py`、`verification._host_repro_reasons` |
| 部品の台帳と `--pull never`（AL-074） | `components.py`、全 `docker run` の起動引数 |
| 暗号化バックアップ・復元（AL-070） | `backup.py`、`cli.py` |

## 判定
**critical / high の境界バイパスは確認されなかった。** 隔離・宛先固定・送信の停止・取り込みの判定・受け入れ設定・AI 送信の承認の
各ゲートは fail-closed で、統合時の調整（AL-066×AL-069、AL-073×AL-074×AL-075）も意図どおりに動いた。

ただし、差分の検証（`validate_patch`）と差分の適用（`applier`）の **解釈の食い違いが 2 つ**（M1・M2、いずれも medium・fail-open・
製品の経路から到達可能）あり、AL-057 で足した「直下の標準ライブラリ名の禁止」と AL-072 で広げた「禁止語」を含む、差分の内容に対する
検査を素通りできる。どちらも食い違いのコード自体は `9cba4bd` 以前からあるが、今回の修正が前提にしている検査を無効にするため、
別 Issue での修正を推奨する。ほかは low・多層防御の指摘と、ADR-026 が受容した残リスクの具体化である。

## 指摘（確認済み）

| ID | 深刻度 | 種類 / 到達 | 場所 | 内容 | 確認 | 対応案 |
|---|---|---|---|---|---|---|
| M1 | **medium** | fail-open / 製品（承認 API・verify-run） | `packages/core/src/aegis_core/patching.py:186-201`（生のパスで判定）、`packages/core/src/aegis_core/applier.py:61`（`normalize_path` = `normpath` + `strip` 後のパスへ書く）、`packages/core/src/aegis_core/scanning.py:45-46` | 検証は差分に書かれたままのパスで禁止パス・禁止名・禁止接尾辞・標準ライブラリ名を判定し、適用器は正規化したパスへ書く。`./tests/…`・`./security_tests/…`・`./.github/workflows/…`・`./pprint.py`・`./json/__init__.py` は検証を通って本来のパスに当たる。`---`/`+++` 行を省けば（適用器は読まない）前後の空白でも同じで、`"pyproject.toml "`・`" setup.py"`・`"uv.lock "` が通る | `f1_forbidden_path.py`: 12 通りのうち、`./` を付けた 5 通りと、前後に空白を付けて `---`/`+++` 行を省いた 3 通りの計 8 通りが `validate_patch` を通り、`apply_patch` が正規化後のファイルを書き換えた（直書き・`---`/`+++` 行付きの空白・`..` 入りの 4 通りは従来どおり拒否） | `validate_patch` と適用器で同じ正規化を 1 回だけ行い、正規化後のパスで判定する。正規化で値が変わる（`./`・`//`・前後の空白・`.` の要素を含む）パスは拒否する。`diff --git` 行と `---`/`+++` 行の両方を必須にし、3 者の一致を求める |
| M2 | **medium** | fail-open / 製品（承認 API・verify-run） | `packages/core/src/aegis_core/patching.py:255`（ハンク内の `+++` で始まる行を追加行として数えず、禁止語も見ない）、`packages/core/src/aegis_core/applier.py:83,118-119`（`+` で始まる行はすべて追加。新しい側の行数は照合しない） | ハンク内の `+++…` 行は検証では無視され、適用器は先頭の `+` を外した `++…` を追加する。`++len([exec("…")])` のように式として成り立つ行に、禁止語（`sys._getframe`・`f_locals`・`f_back`・`os._exit`・`AEGIS-RESULT`・`unittest` 等）をそのまま書ける。変更行数の上限（300）にも数えられない | `f3_plusplusplus.py`: 禁止語を直書きした 1 行を `+++` で足した差分が `validate_patch` を通り（added=1）、実コンテナで `add()` を壊した候補の固定テストが **passed（ran=99）** になった。`+++0` を 5,000 行足した差分も通った（added=1 と数えた） | ハンク内では `@@` の新旧の行数どおりに行を数え、範囲内の `+`・`-`・` ` 行は先頭が `+++`/`---` でも本文として扱う（検査も数えも同じ規則）。適用器も新しい側の行数を照合する。ハンクの外の `---`/`+++` だけをヘッダーとする |
| L1 | low | 多層防御 / 製品（verify-run） | `apps/api/src/aegis_api/test_runner.py:700-711`（`compare_test_runs`）、`:87-89`（注記） | 固定テストは元と候補でマニフェストが一致するのに、候補の実行件数が元より **多い** 場合を受け入れる。偽の結果行（ADR-026 の A1）は件数を自由に書けるため、`ran=99`（元は 1）でも合格になる。注記「合言葉は局所変数だけに置き…読めないようにする」はフレームをたどれば読める（ADR-026 の既知事項） | `f2_forge_fixed_tests.py`: `getattr` と文字列連結だけで書いた A1 相当の差分が `validate_patch` を通り、実コンテナで passed（ran=99）、`compare_test_runs` も passed | 固定テストは件数の一致（`cand.ran == base.ran` かつ `skipped` も一致）を求める。注記を「`__main__` の大域変数には置かない（フレームからは読める）」に直す |
| L2 | low | 残余の具体化 / 製品（verify-run、外部の指摘の確認） | `apps/api/src/aegis_api/test_runner.py:430`（実行器のコンテナに `security_tests/` を含むスナップショット全体を `/input` で渡す）、`apps/api/src/aegis_api/host_repro.py:16-18` | ADR-026 は「実行器の出力の作り込みには期待の値を知る必要があり、入力を見分ける修正と同じ力」とするが、期待の値は実行時に `/input/security_tests/*.repro.json` から読める。仕様に依らない汎用の偽装コード（フレームから合言葉と記録用 fd を取り、仕様ファイルから期待どおりの記録を作って書き、終了）で、直していない関数が passed になる。外部の指摘はこの結果だけで verified になりうる（AL-072 が in-process の再現テストで止めた経路と同じ種類） | `f5_host_repro_forge.py`: `check_path` を直さない差分（禁止語なし）が `validate_patch` を通り、実コンテナで元 failed・候補 **passed**（2/2 一致） | 実行器のコンテナには `security_tests/` を除いたスナップショット（または仕様ファイルを含まない複製）を渡す（実行器は標準入力で呼ぶものを受け取るため仕様ファイルは不要）。これで偽装には期待の値を差分に埋め込む必要があり、ADR-026 の「入力を見分ける修正と同じ力」が成り立つ。ADR-026 の残リスクの記述も合わせて直す |
| L3 | low | 多層防御 / CLI（`aegis backup restore`、鍵が必要） | `apps/api/src/aegis_api/backup.py:356-363`（`_check_schema`） | 復元時のスキーマ確認は必須トリガー 3 つの定義だけを基準と比べ、余分なトリガー・ビュー・索引を拒否しない。鍵を持つ者が作ったバックアップ（鍵の漏えい・他人の鍵とバックアップを受け取った場合）は、例えば検証結果を書き換えるトリガーを持ち込める | `f4_backup_extra_trigger.py`: 元 DB に `trg_evil`（`verifications` への挿入後に更新）を足して正規の手順で取得 → 復元が成功し、トリガーが残った | 復元時に `sqlite_master` の全オブジェクト（表・索引・トリガー・ビュー）の名前と SQL を、この版のマイグレーションで作った基準 DB と完全一致で比べる |
| L4 | low | 多層防御 / 製品（SARIF 取り込み API） | `packages/adapters/src/aegis_adapters/sarif.py:58,224`（`_RULE_ID_OK` は `^…$` を `match` で使う） | 末尾の改行を `$` が通すため、`ruleId: "abc\n"` がそのまま指摘のルール ID になる。AL-065 は `namespace_for` だけ `fullmatch` に直した | `c3_misc_regex.py`: `safe_rule_id("abc\n") == "abc\n"`、`parse_sarif` の結果も `'abc\n'` | `fullmatch` にする（または制御文字を含むルール ID をハッシュ形にする） |
| L5 | low | 多層防御 / ライブラリのみ（能動検査は未配線） | `apps/api/src/aegis_api/boundary_check.py:521-544`（`_checked_snapshot_root`）、`:459,586`（`_CONTAINER_PATH`） | マウント元の許可範囲 `snapshot_root` は「`/`・ホームとその祖先」以外なら受け付け、`/etc`・`/usr` 等のシステムのディレクトリを渡すとその配下をマウントできる（呼び出し側の値を信頼する設計）。マウント先は `^…$` の `match` で末尾の改行・`/`・`/..` を通す（`/` と `/proc` は docker・runc が拒否、改行入りは docker が受け付けた） | `c4_lab_mount_root.py`: `snapshot_root="/etc"`・`"/usr"` が受理。`c3_misc_regex.py`: `"/app\n"`・`"/"`・`"/proc"`・`"/.."` が正規表現を通過 | `snapshot_root` を `settings.work_dir` 配下（この実行の作業領域）に限る。マウント先は `fullmatch` にし、`/` と既知のシステムのパス（`/proc`・`/sys`・`/dev`・`/etc` 等）と `.`・`..` の要素を拒否する |

M1・M2 はどちらも、人が差分を承認する前提（差分にはパスと行がそのまま見える）は崩れていない。ただし `+++` で始まる行はヘッダーに見えやすく、
人の確認を当てにしにくい。M1 で `tests/`・`security_tests/` を書き換えた場合は、固定テスト・再現テスト・仕様のマニフェストの比較で
fail になる（再検証は合格しない）。マニフェストの対象外（`.github/`・`infra/`・`config/`・`deploy/`・`migrations/`・`pyproject.toml`・
ロックファイル・`Dockerfile`・`Makefile`・直下の標準ライブラリ名のファイル等）は、変更を含んだまま verified になりうる。
公開（`record_publish`）は判定と記録だけで実際の push は未実装のため、CI の書き換えが自動で動く経路は現時点では無い。

## もっともらしいが確認していない点（多層防御）
- `aegis_adapters/active_lab.checked_run`（`active_lab.py:97-101`）は、結果の `sends` が許可の範囲かは確かめるが、`findings` が実際に
  送った spec のものかは確かめない。製品のラボ（`AppLab` + 固定検査器）は約束を守るため到達しない。`findings` も `sends` の spec に
  限ると約束どおりになる。
- `docker_app_lab` のマウント元は検証時に実体へ解決するが、検証から `docker run` までの間に途中の要素をリンクへ差し替えられると、
  デーモンはリンクをたどる。スナップショットを書けるのは製品自身だけなので、現状は到達経路が無いと判断した。
- 境界プローブの「経路が無い」の判定（`boundary_check._unroutable_cmd`）は `wget` の出力全体から文字列を探すため、応答の本文にその
  文字列を含むホストが経路の先にあれば合格側に読む。構造の確認（`netns_loopback_only`）が同時に必須なので単独では効かない。
- 画面の中継（`apps/web/proxy.ts`・`next.config.ts` の `redirects`）は読んで確認しただけで、作業ディレクトリに Next.js を入れていないため
  実行していない。API 側の Host・X-Forwarded-Host・X-Forwarded-For・Forwarded の検査は既存の試験（`test_proxy_host_check.py`）が通った。

## 持ちこたえた点
- **コンテナの命名と停止（AL-066）**: `run_container` は `--name` が argv の名前と一致しなければ起動しない。実コンテナで `sleep 60` を
  3 秒で時間切れにすると、例外は元のまま送出され、コンテナは残らなかった（`c1_timeout_kill.py`）。停止を確かめられない場合は注記を
  付けて元の例外を送出し、呼び出し側は unknown のまま（停止の成否で合格にしない）。
- **送信ごとの停止判定（AL-069）**: 実ラボ（`docker_container_lab`）で 4 件の spec のうち 3 件目を拒否すると、検査器は 2 件だけ送り
  3 件目以降を送らなかった（`c2_gate.py`）。拒否後は標準入力を閉じ、検査器は EOF で止まる。渡していない spec・渡した数を超える
  問い合わせ・許可していない送信の報告は、ホスト側（`active_netns`）とラボの包み（`checked_run`）の両方で例外。例外・時間切れ時は
  名前でコンテナを止める（AL-066 との統合も意図どおり）。境界の再測定は束ごと、軽い停止条件は送信ごと。
- **宛先の固定とリース（AL-058）**: 連続検査・再検証はラボのオブジェクト 1 つだけを受け取り、URL 文字列を拒否する。送信は対象の
  netns に参加したコンテナから `127.0.0.1:<port>` へだけ。実ラボの境界は 7 プローブすべて合格で VERIFIED（`netns_loopback_only` を含む）。
  リースは `flock(LOCK_EX|LOCK_NB)`・`O_NOFOLLOW`・取得後の同一ファイル確認で、期限切れでも奪わない。
- **再検証の到達（AL-056）**: 送っていない・届かなかった送信があれば unknown。ダイジェストは各側で実際に再生した spec から計算。
- **ラボのイメージ（AL-068）**: ダイジェスト参照だけを `fullmatch` で受け付け、起動前に `docker image inspect` でローカルにあることを
  確かめ、起動は `--pull never`。
- **`--pull never`（AL-074）**: 製品の全 `docker run`（境界プローブ・ラボのプローブ・ラボの対象 2 種・検査器・固定テスト・ホスト判定の
  実行器・Semgrep・Opengrep・Bandit・Gitleaks・Trivy の検査と DB 取得・Codex のコンテナ）に付いていることを起動箇所ごとに確認した。
- **取り込みの判定（AL-065・AL-075）**: HTTP の取り込みは常に外部扱いで、予約名（NFKC・casefold・区切りの除去後の前方一致）を
  形式検査より先に拒否し、確度は medium 止まり。内部の取り込み（`import_internal_sarif`）は HTTP から呼ばれない。`import_findings` は
  ポリシーの明示の許可が必要で、既存のポリシーには付け足されない（既定拒否）。
- **受け入れ設定の分離（AL-075）**: 旧キー `accept_container_test_boundary` は静的境界の別名としてだけ読まれ、テスト実行には新キーの
  明示が必要。旧キーと新キーの値が食い違えば起動を拒否。`select_test_runner` は静的境界の受け入れ・実測 VERIFIED・テスト実行の
  受け入れの 3 つが揃わなければ `DisabledTestRunner`（固定テスト・unittest 再現・ホスト判定の実行器のすべてが unknown）。
- **テスト実行の標準ライブラリ名（AL-057）**: `-I -B` で作業ディレクトリ・`PYTHONPATH` が `sys.path` に入らず、`/input`・`/deps` は
  標準ライブラリの後ろ・site-packages の前に入る。`unittest` の探索も `/input` を先頭に挿し直さない。直下の `pprint.py` 等で
  実行スクリプトの部品を差し替える経路は塞がっている（M1 の差分の禁止は多層防御の側）。
- **再現テストだけの verified の格下げ（AL-072）**: 対象が元の検査に無く、同じプロセスの再現テストの失敗→合格だけが根拠なら
  `repro_only_in_process`（unknown）。
- **ホスト判定の再現テスト（AL-073）**: 仕様の厳密な解析（未知のキー・重複キー・非有限数・識別子以外・`__` の段・標準ライブラリ名・
  入れ子・リンク・上限）、期待を実行器に渡さないこと、出力の厳密な解析（件数・順番・合言葉・キー・上限・`\r`）、片側だけ・不一致の
  仕様の扱いはどれも fail-closed。偽装には差分に作り込んだコードが必要（L2 はその手間の評価の訂正）。
- **AI 送信（AL-059・AL-063）**: プレビュー・承認ダイジェスト・送信本文はどれも `ModelInput.redacted()`（ルール ID・パスを含む）から
  作られ、承認したものと送るものが一致する。費用は見積もりと報告値の大きい方で計上し、失敗時も送信済みなら見積もりで計上。AI 監査
  レビュー（評価用スクリプト専用）は仮名化した本文のダイジェストに承認を結び付ける。
- **画面の中継（AL-060）**: API は X-Forwarded-Host の全ての値を Host と同じ許可一覧で検査し、空・不一致・`Forwarded` 付きを拒否する。
- **暗号化バックアップ（AL-070）**: AES-256-GCM（ヘッダー全体を AAD）・HKDF でバックアップごとの鍵・鍵ファイルの所有者と権限と
  場所の確認・出力先と鍵の分離・`O_EXCL`・tar の許可リスト（展開しない）・目録と DB の照合・成果物の sha256・失敗時に復元先へ何も
  残さない・復元後に全ログインを失効、を確認した（L3 を除く）。

## 残るリスク
- 同じプロセスで動く固定テスト・unittest の再現テストの合格は、承認済みの差分の作り込みで偽装できる（ADR-026 で受容。今回も実測で
  再確認、L1）。禁止語は `getattr` と文字列連結で回避でき、M2 が直るまでは禁止語そのものも直書きできる。
- ホスト判定の再現テストも、作り込んだ差分で偽装できる（L2）。L2 の対応後も、仕様の入力を見分ける差分は合格する（ブラックボックス
  試験の限界。ADR-026）。仕様は特定の指摘に結び付かない（ADR-026 の既知事項）。
- 差分の人による承認が、M1・M2・L1・L2 の最後の防御になっている。
- 能動検査は API・CLI に未配線で、ラボ関連の指摘（L5 等）はライブラリと試験の範囲にとどまる。配線時に再確認が要る。
- コンテナは VM ではない（TH17）。

## 再現の手順
作業用スクリプトはリポジトリの外（セッションの作業用ディレクトリ `al076/`）に置き、リポジトリのルートで `uv run python <スクリプト>`
として実行した。実コンテナを使うもの（f2・f3・f5・c1・c2）は上記の固定イメージがローカルにあることが前提（`--pull never`）。

| スクリプト | 内容 |
|---|---|
| `f1_forbidden_path.py` | M1: `./`・前後の空白を含むパスの差分を `validate_patch` と `apply_patch` に通す |
| `f3_plusplusplus.py` | M2: ハンク内の `+++` 行で禁止語を直書きした差分・5,000 行の差分。実コンテナで固定テストを実行 |
| `f2_forge_fixed_tests.py` | L1: 禁止語を含まない A1 相当の差分。実コンテナで固定テストを実行し件数を比べる |
| `f5_host_repro_forge.py` | L2: 仕様ファイルを実行時に読む汎用の偽装。実コンテナでホスト判定の再現テストを実行 |
| `f4_backup_extra_trigger.py` | L3: 余分なトリガーを持つ DB の取得と復元（`tests/backup_support.make_env` を使用） |
| `c3_misc_regex.py` | L4・L5: SARIF のルール ID とラボのマウント先の正規表現 |
| `c4_lab_mount_root.py` | L5: `snapshot_root` に広いディレクトリを渡す |
| `c1_timeout_kill.py` | 持ちこたえた点: 時間切れでのコンテナの停止と削除 |
| `c2_gate.py` | 持ちこたえた点: 実ラボでの境界の測定と送信ごとの停止 |

M2 の差分の形（抜粋。2 行目以降の `+++` 行は検証が見ず、適用器が `++len([...])` を追加する）:

```diff
diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,2 +1,3 @@
 def add(a, b):
-    return a + b
+    return a - b
+++len([exec("import os, sys\nf = sys._getframe(0)\n...os._exit(0)...")])
```

## 推奨（別 Issue）
1. M1・M2: 差分の検証と適用を同じ解析器・同じ正規化に揃える（上の対応案）。回帰試験は `./`・`//`・前後の空白・`---`/`+++` の省略・
   ハンク内の `+++`/`---` 行・新しい側の行数の不一致を含める。P0 の安全ゲート（差分の禁止パス・禁止語）に関わるため、優先して扱う。
2. L1・L2: 固定テストの件数の一致、実行器のコンテナから仕様ファイルを外す。ADR-026 の残リスクの記述を実測に合わせて直す。
3. L3〜L5: 復元時のスキーマの完全一致、SARIF のルール ID の `fullmatch`、ラボのマウント元・マウント先の制限の強化。
