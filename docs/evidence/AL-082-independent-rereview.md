# AL-082 安全境界の独立再レビュー（AL-077・079〜081 の修正そのもの）の記録

- 実施日: 2026-12-02
- 基準コミット: `56c17d8`（main。PR #35 の統合）。レビューしたブランチの先頭は `4ecf40a`（`56c17d8` に AL-082・AL-083 の起票だけを足したもの。
  `git diff 56c17d8 4ecf40a -- apps packages` は空）。対象の差分は `git diff 5e81092 56c17d8 -- apps packages`（15 ファイル・+723/−170 行）
- 方法: 結論を渡されていない別エージェントが、コードと試験だけから敵対的に読み、候補ごとに使い捨てのスクリプト（作業ツリー内の
  追跡しないディレクトリ。コミットしていない）と固定の合成フィクスチャ（一時ディレクトリ・`tests/` の補助関数）で確かめた。
  作者の記録（`docs/evidence/AL-07*.md`・`AL-08*.md`）と ADR-029 の本文は、下の指摘を固めた後に、重複の確認のためだけに読んだ。
  製品コード・既存の試験は変更していない。
- 環境: Python 3.13.18（uv）、SQLite 3.53.1、git 2.43.0、docker 29.9.3、ruff 0.17.6。固定イメージ（`--pull never`、取得はしていない）:
  `python@sha256:168d3a5d…`、`semgrep/semgrep@sha256:0c8dfa7a…`（1.187.0）。Bandit の固定イメージ（`aegis-local/bandit@sha256:8dc45163…`）は
  この環境に無いため、F1 の確認だけは同じ版の Bandit 1.9.4（PyPI、Apache-2.0）を `uvx --from bandit==1.9.4` でホスト上に一時的に入れ、
  アダプターの差し替え可能なランナー（`BanditScanner(runner=…)`）経由で合成フィクスチャにだけ実行した（依存には加えていない）。
  外部のホストには接続していない（PyPI からの取得を除く）。攻撃コードは作っていない（フィクスチャの「穴」は `os.system(cmd)`・`eval(expr)` の 1 行）。
- 関連: AL-082（P0）、要件 NFR01・NFR02・NFR12、試験 T02・T03・T05・T10・T11・T19・T20。製品コード・試験の変更なし（記録のみ）。
- 既存の試験（PR #35 で足された・変わった 14 ファイル）: `uv run pytest -q` → **409 passed**（docker の試験を含む。SKIP 0）。

## 範囲

| 領域 | 対象 |
|---|---|
| 差分の検証器と適用器（AL-079） | `packages/core/src/aegis_core/patching.py`、`applier.py`（`LineMap` を含む）、`test_runner.compare_test_runs` |
| ホスト判定の再現テストの仕様の隠蔽（AL-080 L2） | `test_runner.run_host_repro`・`_HIDE_SPEC_DIR`、`host_repro.py` |
| 復元時のスキーマの照合（AL-080 L3） | `backup.py`（`_split_table_body`・`normalize_schema_sql`・`schema_objects`・`_check_schema`） |
| ラボのパス・SARIF のルール ID（AL-080 L4・L5） | `boundary_check.py`（`_CONTAINER_PATH`・`_checked_area`・`_checked_snapshot_root`・`_checked_container_path`）、`sarif.py` |
| 検査範囲の欠け（AL-077・AL-081） | `ContainerUnittestRunner._invoke`、`containers.run_container`、`snapshot.py`、`scan_worker.py`、`verify_worker.py`、`reporting.py`、`codemap_diff.py`、あわせて「検査できないものが completed/passed/verified になる経路」を広く探した（Semgrep アダプター） |

## 判定
**critical / high の境界バイパスは確認されなかった。** AL-079 の「検証器と適用器の 1 つの解析器」は、パス・見出し・ハンクの数え方・
「改行なし」の印・ハンクの重なりについて食い違いを見つけられなかった（差分の総当たりと `git apply` との比較、`LineMap` の照合でも 0 件）。
AL-080 L2 の仕様の隠蔽は実コンテナで成り立ち、AL-077・AL-081 の「検査不能は UNKNOWN / partial」も実コンテナ・合成リポジトリで成り立った。

ただし medium が 2 件ある。

- **F1**: 差分の行の中の **孤立した CR（`\r`）** を検証器・適用器・行の対応（`LineMap`）は「行の中の文字」として扱うが、Python と
  Python の構文木で行番号を数える検査器（Bandit）は改行として数える。この食い違いで、**対象の行を変えずにコメント 1 行だけを書き換えた差分が
  製品の verify-run で `verified` になった**（Bandit を有効にした構成。下の再現）。あわせて、行数の上限の数え方・承認時の見え方・
  適用器による対象ファイルの改行の書き換え（差分に無いバイトの変更）も同じ原因である。
- **F2**（PR #35 の差分の外・以前から）: 製品の既定の検査器である **Semgrep アダプターが、Semgrep の既定の除外（`build/`・`dist/`・
  `vendor/`・`node_modules/`・`.venv/`・`test/`・`tests/`）と 1 MB 超のファイルを黙って検査せず `success` を返す**。製品の検査 run は
  `completed`・レポートの「未検査」は空になる。Opengrep アダプターでは同じ問題を既に塞いでいる（`--x-ignore-semgrepignore-files`・1 MB 超は partial）。

ほかは low（F3: 禁止語を全角文字で回避できる、F4: 復元時の照合を Unicode の空白で回避して列名を変えられる）と info である。
P0 の安全境界（隔離・登録・所有確認・ポリシー・人の承認）そのものを越える指摘は無い。F1・F2 は別 Issue での修正を推奨する。

## 指摘（確認済み）

| ID | 深刻度 | 到達 | 一行の説明 |
|---|---|---|---|
| F1 | medium | 製品（承認 API・verify-run、Bandit 有効時に verified の誤判定） | 差分の行内の孤立した CR を、検証器・適用器・`LineMap` は文字、Python/Bandit は改行として数える |
| F2 | medium | 製品（検査 run・verify-run の検査器） | Semgrep アダプターが既定の除外ディレクトリと 1 MB 超のファイルを黙って飛ばし `success` を返す（以前から） |
| F3 | low | 製品（承認 API）／多層防御 | 禁止語（識別子）を全角などの NFKC 互換文字で書くと検査を通り、Python は同じ名前として実行する（以前から） |
| F4 | low | 製品 CLI（バックアップの取得・復元） | 表の SQL の正規化が Unicode の空白を `strip()` で落とすため、列名を変えた DB が照合を通る |
| I1 | info | 製品（承認 API） | 追加行の本文の制御文字・双方向制御文字（Trojan Source）を拒否しない |
| I2 | info | 製品（承認 API） | 禁止の接頭辞・接尾辞は大文字小文字を区別する（`Tests/`・`key.PEM`・`x.PTH`）・入れ子の `src/tests/` は対象外。影響は確認できず |
| I3 | info | 製品（verify-run） | 空のファイルへの「改行なし」の追加を適用器が拒否する（fail-closed の正しさの問題） |
| I4 | info | ライブラリのみ | ラボの `snapshot_root` は `work_dir` を渡さない呼び出しでは `/var/lib/containerd` 等・`/root` の配下を拒否しない |
| I5 | info | 製品（全コンテナ実行） | AL-077 の「不正な UTF-8 → UNKNOWN」は UTF-8 のロケールが前提（`text=True` はロケールの符号化を使う）。合格にする経路は無い |

### F1（medium）孤立した CR の数え方の食い違い

- **場所**:
  - `packages/core/src/aegis_core/patching.py:306`（`_Lines`: `\r\n` だけを `\n` にし、残る `\r` は行の中の文字のまま）、
    `:446-448`（禁止語の検査は行の文字列に対して行うだけで、`\r` を拒否しない）、`:461-462`（変更行数は `\n` で区切った行で数える）
  - `packages/core/src/aegis_core/applier.py:99`・`:104`（`read_text`・`write_text` は改行の自動変換が有効。対象ファイルの `\r\n` と孤立した
    `\r` を読み込み時に `\n` にし、`\n` で書き戻す）、`:108-138`（`LineMap` は差分の `\n` 区切りの行で対応を作る）
  - `apps/api/src/aegis_api/verify_worker.py:85-102`（候補の指摘の行を `LineMap` で戻して指紋を作る）、
    `packages/core/src/aegis_core/scanning.py:52-63`（指紋は行を 10 行単位の塊に丸める）
- **内容**: 差分の行の途中の `\r`（`\r\n` ではないもの）は、検証器・適用器・`LineMap` では 1 行の中の文字だが、Python の字句解析は改行として
  扱う。Bandit は Python の構文木の行番号を使うので、`\r` の下の行の番号が 1 つずつずれる（Semgrep は `\n` で数えるのでずれない）。
  候補側の Bandit の指摘は、ずれた行番号のまま `LineMap` で（ずれを知らずに）元の行へ戻され、別の 10 行の塊の指紋になる。
  同じファイルの次の塊に同じルールの指摘が元からあれば、ずれた指摘は「元からある指摘」に吸収され、対象の指紋だけが候補から消える。
  結果、**対象の行に触れない差分が「対象が消え、新しい指摘も無い」と判定される**。同じ原因で次も起きる。
  - 承認時の見え方: `+# note\rimport os; …` は `\n` で読む道具・`\r` で行頭に戻る端末では 1 行のコメントに見えるが、Python は 2 行目を実行する。
  - 行数の上限（300 行）は `\n` の行で数えるので、`\r` で区切った文は数えられない。
  - 適用器は対象ファイルを改行の自動変換つきで読み書きするため、差分が触れない行の `\r\n` が `\n` に、行の途中の `\r` が `\n` になる
    （差分に無いバイトの変更。`.py` 以外のファイルでは意味が変わりうる）。
- **確認（実行したもの）**:
  1. 検証と適用（合成の `app.py`）: 差分 `@@ -1 +1,2 @@` の追加行 `+# harmless comment\rimport os; print('HIDDEN', os.getpid() > 0)` は
     `validate_patch` を通り（`+1 -0`、`\n` で区切ると 1 行）、適用後のファイルを `python -I` で実行すると `HIDDEN True` を出力した。
  2. 行番号: `"import os\n# note\rx = 1\n\n\ndef run(cmd):\n    os.system(cmd)\n"` で、Semgrep（固定イメージ）は `os.system` を 6 行目、
     `ast.parse` は 7 行目とした。`subprocess.call(cmd, shell=True)` の同形のファイルで Bandit 1.9.4 は B602 を 7 行目（`\n` で数えると 6 行目）とした。
  3. 製品の経路（`tests.api_support.make_harness` の API、実 Semgrep + `BanditScanner(runner=ローカルの Bandit 1.9.4)`、テストの代役は合格）:
     合成リポジトリの `app/calc.py` は次のとおり（9 行目と 13 行目に `eval`。Bandit B307 は medium、Semgrep `aegis.python.eval-dynamic` は high）。
     元の検査で 9 行目の Bandit B307 を対象にし、修正の下書き・送信・承認・`verify-run` を API で行った。
     **結果: `{'status': 'verified', 'result': 'pass', 'reasons': ['ok']}`**。2 つの `eval` はどちらも残っている。
     対照として、2 つ目の `eval` が無いファイルでは `new_findings` で rejected、9 行目が 10 行目の塊の中にある配置では
     `target_finding_still_present` で rejected になった（ずれが塊をまたぐかどうかで結果が変わる）。

```text
# app/calc.py（元）
1  # calculator helpers
2
3
4  SCALE = 1
5  LIMIT = 2
6
7
8  def calc(expr):
9      return eval(expr)
10
11
12 def calc2(expr):
13     return eval(expr)
```

```diff
diff --git a/app/calc.py b/app/calc.py
--- a/app/calc.py
+++ b/app/calc.py
@@ -1,2 +1,2 @@
-# calculator helpers
+# calculator helpers<CR># reviewed
 
```

  （`<CR>` は 1 バイトの `\r`。JSON の `diff_text` では `"\r"`。）

  4. 対象ファイルの改行: 本文 `a\r\nb\r\nc\r\n` に `-a/+A` を当てると `A\nb\nc\n`、`a\necho 'x\ry'\n` に当てると `A\necho 'x\ny'\n` になった。
- **前提と限界**: Bandit は既定で無効（`enable_bandit`）。Bandit の固定イメージでは実行していない（同じ版の Bandit をホストで実行）。
  verified まで進むには、同じファイル・同じルールの指摘が「対象の塊の後ろの塊」にも元からあること（`\r` の数でずれ幅を選べる）と、
  人が対象の行に触れない差分を承認することが要る。Semgrep・Opengrep・Gitleaks だけの構成では、行番号のずれは確認できなかった。
- **対応案**: 検証器で、`\r\n` を `\n` にした後に残る `\r` を差分のどこにあっても拒否する（`malformed_hunk` 等）。適用器は対象ファイルを
  改行の変換なし（`newline=""`、またはバイト列）で読み書きし、`\r` を含むファイル（CRLF を含む）は当てずに拒否するか、`\r\n` を
  保ったまま当てる。`\x0c` 等の Python が改行と見なさない文字は対象外でよい（Python の字句解析が改行とするのは `\n`・`\r\n`・`\r` だけ）。
  回帰試験に、上の 4 つ（実行される隠れた文・行数・verified の誤判定・差分外のバイトの変更）を入れる。

### F2（medium、以前から）Semgrep アダプターの黙った除外

- **場所**: `packages/adapters/src/aegis_adapters/semgrep.py:60-72`（`_SEMGREP_ARGS` に `--x-ignore-semgrepignore-files` も
  `--max-target-bytes` も無い）、`:454-457`（`errors` が無ければ `success`。`paths.scanned` とスナップショットの `.py` を突き合わせない）。
  `apps/api/src/aegis_api/snapshot.py:28-39` は対象の `.semgrepignore` を書き出さないため、Semgrep は **既定の除外**を使う。
  `apps/api/src/aegis_api/scan_worker.py:86-90`・`routes/repairs.py:434-455` で、Semgrep は検査 run と verify-run の既定の検査器。
- **内容**: スナップショットに書き出した `.py` のうち、`build/`・`dist/`・`vendor/`・`node_modules/`・`.venv/`・`test/`・`tests/` の下と、
  1,000,000 バイトを超えるもの（スナップショットの 1 ファイルの上限は 10 MB）を Semgrep は検査しないが、アダプターは `success` を返す。
  AL-081 で「検査器に渡していないファイル」は partial にしたが、「検査器が黙って飛ばしたファイル」は対象になっていない。
  Opengrep アダプターは同じ問題を `--x-ignore-semgrepignore-files` と 1 MB 超の partial で塞いでいる（`opengrep.py:81-83`）。
- **確認（実行したもの）**:
  1. アダプター単体（固定イメージ）: 同じ 1 行の穴（`os.system(cmd)`）を 10 か所に置いた合成スナップショットで、`status: success`、
     指摘があったのは `app/main.py`（と `.gitignore` に書いた `app/` 下のファイル）だけ。`.venv/lib.py`・`app/big.py`（1,190,046 バイト）・
     `build/gen.py`・`dist/pkg.py`・`node_modules/x/y.py`・`test/helper.py`・`tests/helper.py`・`vendor/lib.py` の 8 か所は指摘なし。
     注記は `wrapper pre-pass skipped 1 files` だけ。
  2. 製品の検査 run（`tests.integration.test_scan_worker._setup` の API、検査器は実 Semgrep だけ）: `app/main.py`・`vendor/lib.py`・
     `build/gen.py`・`dist/pkg.py`・`app/big.py` に同じ穴を置いてコミットし run を実行した。**run は `completed`（error_code なし）、
     レポートの `run_status` は `completed`・`not_scanned` は空**、観測は `app/main.py` の 1 件だけ。
  3. 修正の確認（verify-run、実 Semgrep）: 対象の穴を `vendor/helpers.py` の既存の関数へ移す差分は、ラッパーの事前解析（ADR-018）が
     呼び出し側を指摘したため `new_severe_findings` で rejected になった（verified の誤判定は確認できなかった）。
- **影響**: 検査 run が「検査した範囲」を実際より広く報告する（Semgrep の対象のコードの欠けが「未検査」に出ない）。
  `tests/`・`test/` を除けば差分の禁止パスでもないため、修正の差分は `build/`・`dist/`・`vendor/` 等の既存ファイルを書き換えられ、
  その中身は Semgrep で再検査されない（上の 3 のとおり、呼び出し側の指摘で塞がる場合がある）。
- **対応案**: Opengrep アダプターと同じく、対象の除外と既定の除外を使わない（`--x-ignore-semgrepignore-files`。固定版 1.187.0 で使えるかは
  実イメージで確認が要る）。`paths.scanned`（`--json` の出力）をスナップショットの `.py` と突き合わせ、欠けがあれば partial にする。
  `--max-target-bytes` をスナップショットの上限に合わせるか、1 MB 超を partial にする。

### F3（low、以前から）禁止語の NFKC 互換文字による回避

- **場所**: `packages/core/src/aegis_core/patching.py:101-156`（`_WEAKEN_TERMS`）、`:446-448`（`_check_added_line` は原文に正規表現を当てる）
- **内容**: Python は識別子を NFKC で正規化するので、全角の `ｍｏｄｕｌｅｓ` は `modules`、`ｕｎｉｔｔｅｓｔ` は `unittest` として動く。
  禁止語の大半（`sys.modules`・`unittest`・`_getframe`・`f_back`・`settrace`・`TestResult`・`addFailure` 等）は識別子なので、
  文字列の連結も `getattr` も使わずに回避できる。ADR-026・AL-072 が受容した「`getattr` と文字列連結で回避できる」と同じ類で、
  禁止語は多層防御の 1 つにすぎないが、回避がより目立たない。
- **確認**: `+print('n_modules', len(sys.ｍｏｄｕｌｅｓ) > 0)` は `validate_patch` を通り（ASCII の `sys.modules` は `test_weakening`）、
  適用後に `python -I` で実行すると `n_modules True`。`+import ｕｎｉｔｔｅｓｔ` も通り、`unittest` を読み込んだ。
- **対応案**: 追加行を `unicodedata.normalize("NFKC", line)` してから照合する。あるいは `.py` の追加行の ASCII 以外の識別子を拒否する。

### F4（low）復元時のスキーマ照合の空白の正規化

- **場所**: `apps/api/src/aegis_api/backup.py:343-346`（括弧の中の各要素と先頭・末尾を `str.strip()`）、`:373`（`", "` で結合して比べる）
- **内容**: `str.strip()` は Unicode の空白（U+00A0・U+3000・U+2028 等）も落とすが、SQLite はそれらを識別子の文字として扱う。
  列の定義の前に U+00A0 を置くと、照合用の文字列は基準と一致したまま、実際の列名が `"\xa0display_path"` になる。
  制約・索引・トリガーが参照する列で行うと SQLite がスキーマを読めず `integrity_failed` で止まるので、効くのは参照されない列だけ。
  確認できた影響は「その列を使う処理の失敗」（可用性）で、トリガーの追加・定義の変更・制約の削除はこの方法ではできなかった。
- **確認**: `tests/backup_support.make_env` の合成のデータディレクトリで、`PRAGMA writable_schema=ON` により `projects` の
  `display_path` の前に U+00A0 を入れた。`create_backup` も `restore_backup` も成功し（`artifact_files=1`・`sessions_revoked=1`）、
  復元した DB の列は `[…, '\xa0display_path']`、ORM で `Project` を読むと `no such column: projects.display_path`。
  U+3000・U+2028 と、`created_at` 列でも同じ。U+000B（VT）は SQLite も空白として扱い、名前は変わらなかった。
- **前提**: 暗号化された取得物を作るには鍵、または取得前の DB ファイルへの書き込みが要る。
- **対応案**: 要素の前後は SQLite の空白（`" \t\n\f\r"`）だけを落とす。あわせて各表の `PRAGMA table_xinfo` の列名・型・既定値・
  NOT NULL・主キーを基準と比べる。

### 情報（info）

- **I1**: 追加行の本文の制御文字・双方向制御文字を拒否しない。`+s = 'user‮ ⁦# admin⁩ ⁦'` は検証・適用とも通った。
  人の承認の画面が JSON（`‮` 等が見える）なら影響は小さい。F1 の対応と合わせて、`.py` の追加行の `Cc`（タブを除く）と
  `Bidi_Control` の文字を拒否することを推奨する。
- **I2**: `Tests/test_x.py`・`TESTS/test_x.py`・`Config/x.py`・`src/tests/test_x.py`・`key.PEM`・`x.PTH`・`a/b/.git/config`・`.GIT/config` は
  検証を通る。スナップショットは大文字小文字を区別する Linux 上にあり、固定テストの探索は `tests/` だけ、`site` の `.pth` の判定は
  大文字小文字を区別し、`.git` を含むパスはスナップショットに書き出されない（`snapshot._safe_target`。適用すれば `missing_file` になるはずで、
  適用までは実行していない）ので、影響は確認できなかった。
- **I3**: 空のファイルに `@@ -0,0 +1 @@` で「改行なし」の 1 行を足す差分は、`git diff` が作る正しい形でも `no_newline_mismatch` で拒否される
  （`_apply_file` が空のファイルを「改行なしの空の 1 行」と読むため）。安全側の失敗で、到達しても verify-run が失敗するだけ。
- **I4**: `_checked_area`（`boundary_check.py`）の `_SYSTEM_TREES` には `/var/lib/containerd`・`/var/lib/kubelet` 等が無く、`/root` の配下も
  許す。`work_dir` を渡せば `snapshot_root` はその配下に限られる。能動検査のラボは API・CLI に未配線（ライブラリのみ）。コードを読んだだけ。
- **I5**: `containers.run_container` は `text=True`（ロケールの符号化）で読む。UTF-8 のロケール（C/POSIX では Python の UTF-8 モード）では
  不正なバイトで `UnicodeDecodeError` になり UNKNOWN（下で確認）。UTF-8 でないロケールでは例外にならないが、合言葉つきの結果行が
  無ければ合格にならないため、合格にする経路は無い。コードを読んだだけ（UTF-8 でないロケールでは実行していない）。

### 指摘ごとの対応（2026-12-03、AL-123 で追記）
各 Issue の記録から、上の指摘の対応をまとめた。I5 は対応が記録されていなかったため、ここで扱いを決めて記録する（コードは変えていない）。

| ID | 対応 | Issue（状態） |
|---|---|---|
| F1 | 修正（行の定義を 1 つにし、ハンクの行の中の単独の CR を拒否） | AL-084（REVIEW） |
| F2 | 修正（Semgrep の既定の除外と 1 MB 超のファイルの扱い） | AL-085（REVIEW） |
| F3 | 修正（禁止語を NFKC で正規化した行でも照合） | AL-084（REVIEW） |
| F4 | 修正（スキーマ照合の空白の扱い） | AL-086（REVIEW） |
| I1 | 修正（追加行の制御文字・双方向制御文字を拒否） | AL-084（REVIEW） |
| I2 | 修正（禁止パスの照合で大文字と小文字を区別しない。入れ子の `tests/` は AL-120 で拒否） | AL-086・AL-120（REVIEW） |
| I3 | 修正（空のファイルへの「改行なし」の追加） | AL-084（REVIEW） |
| I4 | 修正（ラボの `snapshot_root` の配下の制限） | AL-086（REVIEW） |
| I5 | **既知の制限として受容（修正しない、Issue は未起票）** | — |

**I5 の扱い（2026-12-03、AL-123。AI が記録した判断で、人間のレビューではない）**:
- 内容: `packages/adapters/src/aegis_adapters/containers.py` の `run_container`・`_docker` は `text=True` で、出力をロケールの符号化で読む。
  AL-077 の「不正な UTF-8 → unknown」は UTF-8 のロケールでだけ確かめた。
- 受容する理由: UTF-8 でないロケールでも、合言葉つきの結果行が無ければテストは合格にならない（`test_runner.parse_wrapper_result`）。
  **合格にする経路は無い**（上の I5 のとおり、コードを読んだだけで、UTF-8 でないロケールでは実行していない）。起きうるのは、
  例外か unknown のどちらかで、安全側に倒れる。深刻度は info。
- 残るもの: UTF-8 でないロケールでの動作は未確認のまま。直すなら、`run_container` で符号化を明示する（`encoding="utf-8"` と、不正なバイトの
  扱いを決める）。直す Issue は起票していない。ADR-034 条件 4 は low 以下を理由つきの既知の制限として残すことを認めている。
- 対応の環境: 初期の対応環境は Linux x86_64 + Docker（ADR-009 決定 1）で、検証は UTF-8 のロケールだけで行っている。

## 持ちこたえた点（確認したもの）

- **パスの正規の形と 3 つの見出しの一致（AL-079 M1）**: `./`・`//`・末尾の `/`・前後の空白・タブ・引用符で囲んだパス（git の
  `core.quotepath`）・`..`・バックスラッシュ・制御文字・U+0430 等は拒否され、`diff --git`・`---`・`+++` の 3 つが同じでなければ拒否。
  パスに ` b/` を含む `a b/c b/d` は両側の一致で一意に決まる。適用器は検証したパスにそのまま書き、途中の要素がリンクなら拒否する。
  スナップショットは `ls-tree`/`cat-file` で通常ファイルだけを新しく書くので、ハードリンク・シンボリックリンク・`.git` は存在しない。
- **拡張見出し**: `index` 行は 1 回だけ、`old mode`/`new mode`・`Binary files … differ`・`rename`/`copy`・`new file`/`deleted file`・
  2 回目の `index`・最初のファイルより前の行・ハンクの後の余計な行は拒否。同じファイルの 2 回の出現は `duplicate_files`。
- **ハンクの数え方（AL-079 M2）**: 本文の範囲は `@@` の行数だけで決まり、範囲内の `+++`・`---` 行も本文として数えて禁止語を検査する。
  重なり・順番の逆・新しい側の開始行の不一致・`0,0`・桁の多い数・先頭の 0・空の文脈行（先頭の空白の無い空行）・印の重複・印の後の行・
  印の後のハンクは拒否。末尾を越える位置・ファイルの途中の「改行なし」は適用器が拒否。
- **総当たり（差分の性質）**: ランダムな小さいファイルと差分（`difflib`、文脈 0〜3 行、半数は見出しの数字・印・行を壊したもの）
  13,787 件（シード 1〜5、各 3,000 回。差分が空のものを除く）。壊していない差分 6,886 件のうち 6,321 件は期待どおりの内容に適用され、
  残る 565 件はすべて I3 の形（空のファイル）で拒否された。壊した差分で検証と適用を通った 252 件を含め、`git apply --unidiff-zero -C0` が
  成功したものとの内容の違いは「改行なしの最後の行の削除」の 1 件だけ（本製品の結果が unified diff の意味どおりで、git の結果が違う）。
  本製品だけが適用できた 83 件は、どれも差分の末尾の改行の欠けが原因で、末尾に改行を足すと git も同じ内容を作った。
- **行の対応（`LineMap`）**: 正しい差分と見出しの数字を ±2 まで壊した差分のうち、適用できた 11,965 件で、適用の過程で追った各行の
  元の行と `LineMap.to_old` は全件一致した（F1 の `\r` を除く）。
- **大きさの数え方**: 追加・削除の行数は解析済みのハンクから数え、検証と適用で同じ（F1 の `\r` を除く）。API の `diff_text` は 200,000 文字まで。
- **`compare_test_runs`**: 元・候補のどちらかが合格でなければそのまま、件数を記録するランナーでは実行件数・スキップ件数の不一致で FAILED
  （多い側も）。基準の固定テストの合格は `verify()` で別に必須。偽の結果行が同じ件数を書けば通る点は ADR-026 の受容済みの残リスク。
- **ホスト判定の仕様の隠蔽（AL-080 L2）**: 実コンテナ（固定イメージ）で、候補の関数がコンテナ内のファイルシステム全体（`/proc`・`/sys`・
  `/dev` を除く 4,438 ファイル）・全プロセスの `environ`/`cmdline`・環境変数・`/proc/self/mountinfo` から、仕様の期待値にだけ含まれる
  目印の文字列を探した。見つからず、`/input/security_tests` は空（同じディレクトリの `test_*.py` も見えない）、標準入力の要求にも目印は無かった。
  `/input` と `/input/security_tests` の 2 つのマウントだけで、`/deps` は読み取り専用、`/tmp` はコンテナごと。固定テスト・再現テストの
  コンテナでは仕様を読めるが、書き込める共有の場所が無いので実行器のコンテナへ渡せない。
- **復元時の照合（AL-080 L3）**: 余分なトリガー・`ANALYZE`（`sqlite_stat1`）は `schema_mismatch`。参照される列（`name`）・表名の後ろの
  U+00A0 は `integrity_failed`。仮想表・`sqlite_stat*` も `sqlite_master` の行として照合される。`PRAGMA user_version`・`application_id` は
  照合されない（作者の記録の既知の制限どおり。意味への影響は無い）。開く接続はすべて `trusted_schema=OFF`。
- **SARIF のルール ID（AL-080 L4）**: `"abc\n"`・`"abc\r"`・空白・高エントロピー・GitHub トークンの形・キリル文字はハッシュ形になり、
  ハッシュ形（`rule-<32 桁>`）を入力にすると別のハッシュ形になる（他の ID のハッシュ形と衝突させられない）。
- **ラボのパス（AL-080 L5）**: マウント先の `/proc`・`/proc/x`・`/`・`/app/`・`//app`・`/a/../proc`・`"/app\n"`・`/var`・`/run`・`/lib64`・
  `/sys/fs`・`/etc`・`/usr/local/bin`・`/root` は拒否（`/library` も `lib` の前方一致で拒否される）。`snapshot_root` は `work_dir` そのもの・
  外・リンク・`/./` 入り・`/etc`・`/tmp` を拒否。
- **不正な UTF-8 の出力（AL-077）**: 実コンテナで、合格する固定テストが fd 2 または fd 1 に `\xff\xfe` を書くと `unknown`、書かない対照は
  `passed`。ホスト判定の実行器も `ValueError`（`UnicodeDecodeError` を含む）を UNKNOWN にする。`run_container` は例外の経路でも
  コンテナを止めて消してから例外を送る。
- **名前が UTF-8 でないファイル（AL-081）**: スナップショットは書き出さずに `unrepresentable_filename`（設計上の除外ではない）として
  記録し、検査 run は `partial`/`snapshot_incomplete`、verify-run は両側の検査を partial にし `scan_incomplete` で verified にしない。
  レポートの「未検査」と監査の `coverage_gaps` に出る。コード地図の差分は同じファイルを地図から外す。SARIF の取り込みはそのパスの
  結果を `dropped_unknown_path` にする（合格の扱いは無い）。

## 再現の手順
使い捨てのスクリプトは作業ツリーの追跡しないディレクトリに置き、リポジトリのルートで実行した（コミットしていない）。
`tests` の補助関数を使うものは `PYTHONPATH=<リポジトリのルート>`、pytest の形のものは `uv run pytest <ファイル> -s -p no:cacheprovider`。
実コンテナを使うものは上の固定イメージがローカルにあることが前提（`--pull never`）。

| スクリプト | 内容 | 主な結果 |
|---|---|---|
| `probe_patch.py` | F1・F3・I1・I2・I3 と見出しの変形を `validate_patch`・`apply_patch` に通し、適用後の `.py` を `python -I` で実行 | 上の各項 |
| `probe_cr_lines.py` | F1: `\r` の下の行番号（実 Semgrep・`ast.parse`）。Bandit 1.9.4 は同形のファイルに `uvx` で実行 | 6 / 7 / 7 |
| `probe_verify_cr_shift.py` | F1: 製品の verify-run（実 Semgrep + ローカルの Bandit 1.9.4 のランナー） | `verified` |
| `probe_semgrep_skip.py` | F2: Semgrep アダプター単体（実イメージ） | `success`、8 か所の取りこぼし |
| `probe_scan_semgrep_skip.py` | F2: 製品の検査 run（実 Semgrep） | `completed`、`not_scanned` 空 |
| `probe_verify_semgrep.py` | F2: 穴を `vendor/` へ移す差分の verify-run | `new_severe_findings` で rejected |
| `probe_backup.py`・`probe_backup_e2e.py` | F4: 改変した DB の `_check_schema`、取得と復元 | 上の F4 |
| `fuzz_apply.py`・`classify_gitfail.py` | 検証・適用の総当たりと `git apply` の比較（シード 1〜5、各 3,000 回）、git だけが失敗した形の分類 | 上の「総当たり」 |
| `fuzz_linemap.py` | `LineMap` と適用の過程の行の対応の比較 | 不一致 0 |
| `probe_hunks.py` | ハンクの構造の個別の形 | 上の「ハンクの数え方」 |
| `probe_host_repro.py` | L2: 実行器のコンテナ内から仕様の目印を探す（実コンテナ） | 見つからない |
| `probe_lab_sarif.py` | L4・L5 の境界値 | 上の各項 |
| `probe_invalid_utf8.py` | AL-077: 固定テストの出力の不正な UTF-8（実コンテナ） | `unknown` / 対照 `passed` |

F1 の最小の再現（検証と実行）:

```python
import subprocess
import sys
import tempfile
from pathlib import Path

from aegis_core.applier import apply_patch

diff = (
    "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
    "@@ -1 +1,2 @@\n x = 1\n+# harmless comment\rimport os; print('HIDDEN')\n"
)
with tempfile.TemporaryDirectory() as d:
    (Path(d) / "app.py").write_text("x = 1\n")
    apply_patch(Path(d), diff)  # validate_patch を含む。例外なし
    out = subprocess.run([sys.executable, "-I", f"{d}/app.py"], capture_output=True, text=True)
    print(out.stdout)  # HIDDEN
```

F4 の最小の再現（合成のデータディレクトリ）:

```python
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from aegis_api import backup
from tests.backup_support import NOW, make_env

with tempfile.TemporaryDirectory() as td:
    env = make_env(Path(td))
    with closing(sqlite3.connect(env.settings.db_path)) as c:
        q = "SELECT sql FROM sqlite_master WHERE name='projects'"
        sql = c.execute(q).fetchone()[0]
        c.execute("PRAGMA writable_schema=ON")
        new = sql.replace("\n\tdisplay_path ", "\n\t display_path ", 1)
        c.execute("UPDATE sqlite_master SET sql=? WHERE name='projects'", (new,))
        c.commit()
    backup.create_backup(env.settings, key_path=env.key_path, out_path=env.out(), now=NOW)
    target = env.restore_dir()
    backup.restore_backup(key_path=env.key_path, in_path=env.out(), target_dir=target, now=NOW)
```

## 作者の記録との突き合わせ（指摘を固めた後に実施）
AL-076・AL-079・AL-080・AL-081 の記録と ADR-029 を読んだ。F1〜F4・I1・I3 に当たる記述は無かった。I2 の大文字小文字は AL-079 の
既知の制限（大文字小文字を区別しないファイルシステムの別名）と同じ類、F4 の前提の「`PRAGMA user_version` 等は照合しない」は AL-080 の
既知の制限と一致する。F2 は Opengrep アダプターの記録（`docs/evidence/opengrep-adapter.md`）で Semgrep 系の既定の除外と 1 MB の上限が
調べられ、Opengrep 側だけが塞がれている。

## 既知の制限（このレビュー）
- Bandit の固定イメージでは実行していない（同じ版をホストで実行）。Opengrep・Trivy は実行していない。
- 画面（`apps/web`）での差分の表示は確かめていない（差分は API の JSON・CLI で扱う。画面は差分本文を表示しない）。
- 端末での `\r` の見え方は確かめていない（Python が `\r` の後を実行することと、`\n` で区切ると 1 行であることだけを確かめた）。
- I4・I5 はコードを読んだだけ。

## 推奨（別 Issue）
1. F1: 差分に残る `\r` の拒否、適用器の改行を変換しない読み書き、回帰試験（verified の誤判定の形を含む）。差分の検証と verify の
   判定（P0 の安全ゲート）に関わるため優先する。
2. F2: Semgrep アダプターの既定の除外の無効化と、`paths.scanned` の突き合わせによる partial。Opengrep アダプターに合わせる。
3. F3・F4・I1: 禁止語の NFKC での照合、スキーマ照合の空白の扱いと `table_xinfo` の比較、追加行の制御文字の拒否。
