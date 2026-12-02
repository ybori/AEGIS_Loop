# AL-077 プロセス内テスト実行器の不正な UTF-8 出力で検証が止まる問題 の記録

- 実施日: 2026-12-02 / 優先度: P1 / 要件: FR11 NFR01 / テスト: T11 / 依存: AL-038, AL-045
- 判断: 2026-12-02 利用者「推奨で進めて」（[docs/issues/AL-077.md](../issues/AL-077.md)）
- ベース: `claude/eager-pascal-n4sy35`（`4e0cae8`）/ ブランチ: `claude/al-077-invalid-utf8`。自動コミット・PR 公開はしていない（コミットは依頼に従ってローカルのみ、push なし）。
- 関連: AL-066（時間切れ・例外時のコンテナ停止）、AL-057（実行スクリプトのすり替え対策）、AL-073（ホスト判定の再現テスト）

## 1. 欠陥
`ContainerUnittestRunner._invoke`（固定テスト `run` と再現テスト `run_repro` が使う）は、コンテナを
`aegis_adapters.containers.run_container` で起動する。これは `subprocess.run(..., capture_output=True, text=True)` で、
docker クライアントの標準出力・標準エラーを**ロケールの符号化方式（この環境では UTF-8 モードで UTF-8）で厳密に**文字列へ変換する。
対象のテストが標準出力・標準エラーに UTF-8 として不正なバイト（例 `\xff\xfe`）を書くと、変換の段階で `UnicodeDecodeError` が上がる。
`_invoke` は `TimeoutExpired` と `OSError` しか捕まえていなかったため、例外が verify-run の API まで上がり、500（未処理の例外）で止まっていた。

- 偽の合格にはならない（判定まで進まない）。fail-closed ではあるが、「検査不能 = unknown」として記録されず、修正の状態も更新されない。
- AL-066 のコンテナ停止は、修正前からこの経路でも走っていた: `run_container` は `BaseException` で停止処理
  （`kill` → `rm -f` → `container inspect` で「No such container」の確認）を行ってから例外を再送出する。
  修正前の実コンテナ試験の後にも `docker ps -a --filter name=aegis-` は空だった（§3.2）。

## 2. 経路の点検（同じ種類の問題）
コンテナ（またはホストのプロセス）の出力を文字へ変換する経路を製品コードから探した（`run_container`・`text=True`・`.decode(` を grep）。

| 経路 | 出力を書くもの | 変換 | 修正前の結果 | 修正後 |
|---|---|---|---|---|
| `test_runner.ContainerUnittestRunner._invoke`（固定テスト・再現テスト） | **対象のテスト**（標準出力・標準エラーとも対象が書ける） | `text=True`（厳密） | `UnicodeDecodeError` が API まで上がり verify-run が 500 | **UNKNOWN**（`None` → `run` / `run_repro` とも UNKNOWN、件数を記録しない） |
| `test_runner.ContainerUnittestRunner.run_host_repro`（AL-073 の実行器） | 固定の実行器（記録は ASCII のみ）。対象の `print`・fd 1 は標準エラーへ向く。対象が複製した記録用の fd を探して書くこともありうる | `text=True`（厳密） | `ValueError`（`UnicodeDecodeError` の親）を捕まえ UNKNOWN（`container_error`）。既存の試験 `test_host_repro_judge.py` も `UnicodeDecodeError` → `container_error` を確かめていた | 変更なし（実コンテナ・代役で UNKNOWN と停止処理を追加で確認） |
| `active_netns.run_active_probes_in_netns`（netns 検査器） | 固定の検査器。応答本文は検査器の中で `decode("utf-8", "replace")` され、結果は `json.dumps`（`ensure_ascii` 既定）で ASCII | バイトで読み、行ごとに `decode("utf-8", "replace")` | 例外にならない | 変更なし。置換文字で結果行を偽装できないことを試験で固定（§2.1） |
| スキャナー（`semgrep` / `bandit` / `opengrep` / `gitleaks` / `trivy`、ラッパー推定・コードの地図は `semgrep.DockerRunner`） | 第三者の検査器（対象のコードは実行しない） | `run_container`（`text=True`、厳密） | 仮に不正なバイトが出れば `scan()` から例外 → `scan_worker._scan_all` と `verify_worker._scan_side` が `except Exception` で `ERROR`（`scanner_exception`）にする（合格にしない） | 変更なし（共通の `run_container` の契約は §4 の試験で固定） |
| ラッパー推定・コードの地図の解析器（AEGIS の固定コード） | 固定コード。`json.dump` の `ensure_ascii` 既定で ASCII | 同上 | 不正なバイトは出ない | 変更なし |
| 境界プローブ（`boundary_check._probe`・`DockerLabRunner.probe`）・ラボの対象起動 | 固定の busybox コマンド（目印の `echo`、`wget` の出力は `grep -q` へ）。対象アプリの応答はプローブの標準出力に出ない（利用者イメージのラボの待ち合わせは `nc -z`） | `text=True` | 対象からは届かない | 変更なし（AL-078 の作業範囲と重なるため触らない） |
| `test_deps.UvInstaller`（依存導入） | ホストの uv（対象のコードは実行しない）。requirements.txt は事前に厳密な UTF-8 として検証 | `text=True` | 例外は `prepare` の `except Exception` で `dependency_installer_exception`（unknown） | 変更なし |

対象のコードが出力を直接書ける経路は `_invoke`（と `run_host_repro`）だけで、修正が必要だったのは `_invoke` の 1 か所。

参考（実測・限定的）: 固定版の Semgrep と Gitleaks のコンテナを、不正なバイトを含むファイル・UTF-8 として不正なファイル名・不正なバイトを
含む秘密情報風の行を置いた合成スナップショットに対して `scan()` で直接実行した。どちらも例外にならず `success` を返した
（出力は文字として読めた）。不正なファイル名のファイルについて Semgrep は指摘を出さず、`errors` も 0 件だった（同じ内容を正しい名前で置くと
指摘が出る）。これは出力の変換とは別の「検査範囲の欠け」の疑いで、本 Issue では扱わない（§6）。

### 2.1 置換文字で結果行を偽装できるか
`_invoke` では置換（`errors="replace"`）を**使わない**。出力の一部でも文字として読めなければ全体を UNKNOWN にする。
理由: 置換して読み進めると、正しい結果行が別の行にある場合に合格へ進むことになり、受入基準（「不正な UTF-8 を出力しても unknown」）と
合わず、また「読めない出力の一部を捨てて判定する」ことになるため。標準エラー（unittest の出力の行き先）だけが不正な場合も UNKNOWN にする（保守側）。

置換を使っている netns 検査器について、置換で結果行が作られないことを次のように確かめた。
- Python の UTF-8 の復号は、不正な列を U+FFFD に置き換えたあと、問題のバイトから復号を再開する（最大部分の置換）。そのため
  **ASCII のバイト（0x00–0x7F）は置換で飲み込まれず、置換で作られもしない**。0x80–0xFF の単独バイトと途中で切れた多バイト列
  （`\xe3\x81`・`\xf0\x9f\x98`・`\xed\xa0`・`\xf4\x90`）の直後に ASCII 128 文字のそれぞれを置いた全組み合わせで、ASCII 文字がそのまま残り、
  その前が U+FFFD だけになることを試験で確かめた（`test_replacement_never_consumes_or_creates_ascii`）。
- 目印・合言葉は ASCII（`AEGIS_ACTIVE_RESULT_<16 進 16 桁>`）で行頭一致。不正なバイトが目印の前に付けば行頭が U+FFFD になり結果として読まない
  （`no result from tester`）。JSON の中に入れば読めない結果（`unreadable tester result`）。どちらも `NetnsTesterError`（所見なしとは扱わない）。
  別の行の不正なバイトは結果に影響しない（対照）。

## 3. 変更
### 3.1 製品コード（`apps/api/src/aegis_api/test_runner.py`）
```python
        except (subprocess.TimeoutExpired, OSError):
            return None  # 停止の成否に依らず検査不能（停止の失敗はログに残る）
        except UnicodeDecodeError:
            # AL-077: ... 合言葉付きの結果を確かめられないので検査不能（置換して読み進めることはしない）。
            # コンテナの停止・削除の確認は run_container が例外の経路で済ませている（AL-066）。
            return None
```
- 捕まえるのは `UnicodeDecodeError` だけ（`run_container` が argv の誤りで送出する `ValueError` は従来どおり上げる）。
- `None` は既存の「最後まで実行された証拠がない」と同じ扱い: `run` は UNKNOWN、`run_repro` は `repro_outcome(None)` で UNKNOWN。
  `stats` / `repro_stats` に件数を記録しない（元と候補の件数比較に使われない）。
- `run_host_repro` は既に `ValueError` を捕まえて `container_error` にしていた。コメントに AL-077 を加えただけで動作は変えていない。
- モジュールの説明に AL-077 の方針（読めない出力は UNKNOWN、置換して読み進めない）を 1 段落加えた。
- `run_container`（共通部品）は変更していない（全経路の契約・AL-066 の停止処理をそのまま保つ）。

### 3.2 修正前後の比較（この環境、docker 29.9.3）
新しい試験 49 件を、製品コード（`test_runner.py`）だけをベースに戻して実行した: **26 failed / 23 passed**。

| 試験 | 修正前 | 修正後 |
|---|---|---|
| `tests/unit/test_invalid_utf8_output.py`（28 件） | 12 failed / 16 passed | 28 passed |
| `tests/integration/test_verify_worker_invalid_utf8.py`（6 件） | 5 failed / 1 passed | 6 passed |
| `tests/security/test_invalid_utf8_docker.py`（15 件、実コンテナ） | 9 failed / 6 passed | 15 passed |

修正前の失敗はすべて `UnicodeDecodeError`（`subprocess.py` の `_translate_newlines`）。API の試験では
`ERROR aegis.api ... unhandled error ... type=UnicodeDecodeError` が記録されていた。修正前に合格していたのは、対照（不正なバイトなし）・
ホスト判定の経路（元から UNKNOWN）・netns 検査器の置換の性質・`run_container` の契約の試験。
修正前の実行の後、`docker ps -a --filter name=aegis-` は空だった（AL-066 の停止処理は修正前から走っていた）。

## 4. 試験
| ファイル | 件数 | マーカー | 内容 |
|---|---|---|---|
| `tests/invalid_utf8_support.py`（新規、試験用の部品） | — | — | docker の代役（呼び出しを記録するシェル）と、不正なバイトの書き方（固定の printf）。外部接続・対象コードの実行なし |
| `tests/unit/test_invalid_utf8_output.py` | 28 | safety | 代役が合言葉付きの正しい結果行（全件合格）に加えて不正なバイトを書く 6 通り（前の行・後の行・同じ行の頭・途中で切れた多バイト文字・結果行の中・標準エラーだけ）× 固定テスト / 再現テスト → UNKNOWN・例外なし・件数を記録しない・AL-066 の停止処理（同じ名前で `kill` → `rm -f` → `inspect`）だけが呼ばれる。対照 3 通り × 2（不正なバイトなしの合格・失敗、正しい UTF-8 の日本語）→ PASSED / FAILED、停止処理を呼ばない。`run_container` は従来どおり `UnicodeDecodeError` を送出し、その前に停止処理を済ませる。ホスト判定の実行器: 不正なバイト 3 通り → UNKNOWN（`container_error`）と停止処理、対照 → FAILED。置換の性質（§2.1）と netns 検査器の偽装不能 3 通り・対照 1 件 |
| `tests/integration/test_verify_worker_invalid_utf8.py` | 6 | safety | 製品のテスト実行器（代役の docker）で verify-run（API）を通す。不正なバイト 4 通り → 200・`unknown`・`verified` にならない・理由 `baseline_tests_not_passed` / `candidate_tests_not_passed`・元と候補の 2 回とも停止処理・作業ディレクトリ削除。再現テストの出力が不正 → `unknown`・監査 `repair.repro_tests` が `error`（元・候補とも unknown）。対照: 同じ代役で不正なバイトが無ければ `pass`（`verified`） |
| `tests/security/test_invalid_utf8_docker.py` | 15 | なし（Docker 必須。既存の実コンテナ試験と同じ扱い） | 固定イメージ（`python@sha256:168d3a5d…`）の実コンテナで、合成のテストが fd 1 へ `\xff\xfe`・`sys.stdout.buffer` へ改行なしの `\xff`・途中で切れた多バイト文字・fd 2 へ `\xff\xfe` を書いて合格する 4 通り × 固定テスト / 再現テスト → UNKNOWN（エラーでも合格でもない）。対照: 正しい UTF-8 の日本語を書く同じテスト → PASSED。ホスト判定: 対象の関数が fd 1 / fd 2 に不正なバイト → UNKNOWN（`container_error`）、対照 → FAILED。verify-run（API）を実コンテナのテスト実行器で通す: 不正なバイト → 200・`unknown`、対照 → `pass`。すべての試験で、起動したコンテナ（名前を記録）が `docker container inspect` で「No such container」 |

既存の試験は 1 件も変更していない。

## 5. 全体の結果
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 501 files already formatted / `uv run mypy`: Success: no issues found in 120 source files
- `scripts/check-python.sh -q -rs`: §5.1
- 版: Python 3.13.18、ruff 0.17.6、mypy 1.20.2、docker 29.9.3。依存の追加なし。

### 5.1 check-python.sh
- **2819 passed / 16 skipped**、"safety tests: no skips"（494.93 秒。別の作業の全体実行と同じ docker デーモン・CPU を共有した状態）。
  新しい試験 49 件（代役 28 件・API 6 件・実コンテナ 15 件）を含む。
- skip の内訳: Bandit のイメージ未構築 7 件、Opengrep のイメージ未構築 8 件、Trivy の DB 取得失敗 1 件（この環境のプロキシ。
  TLS 検証は無効化していない）。いずれも safety マーカーではなく、AL-066 の記録と同じ。

## 6. 既知の制限・残課題
- **出力の符号化方式はロケールに従う**（`text=True`）。この環境と CI は UTF-8（C ロケールでも Python の UTF-8 モードが有効になることを確認:
  `LANG=C LC_ALL=C` で `getpreferredencoding` = `utf-8`、`sys.flags.utf8_mode` = 1）。UTF-8 以外のロケール（例 EUC-JP）を明示した環境では
  変換の結果が変わり、本書の試験の前提（不正な UTF-8 → UNKNOWN）が成り立たない可能性がある。その場合も合言葉は ASCII のため偽装はできない。
  `run_container` に `encoding="utf-8"` を明示する変更は全経路に及ぶため、本 Issue では行っていない（測定もしていない）。
- **標準エラーだけが不正な場合も UNKNOWN**（保守側）。対象のテストが標準エラーに任意のバイトを書く（ログ・バイナリの出力など）正当なプロジェクトでは、
  テストが合格していても検証は unknown になる。標準出力と標準エラーを別々に扱う変更は、共通部品の契約変更を伴うため行っていない。
- 不正な出力の理由は結果に残らない（`run` / `run_repro` は UNKNOWN だけで、時間切れ・起動失敗・偽装と区別しない。既存の扱いと同じ）。
  ホスト判定の経路は `container_error`（起動の失敗と同じ固定語）。
- スキャナーの出力が不正な UTF-8 になる入力は見つけていない（§2 の限定的な実測のみ）。仮に起きても `scanner_exception` で ERROR（合格にしない）。
- 別件の疑い（本 Issue の範囲外、未起票）: UTF-8 として不正なファイル名のファイルを Semgrep が黙って読み飛ばし、`success`・`errors` 0 件になった
  （§2 の参考）。スナップショットの書き出し（`snapshot.export_snapshot`）は Git のパスを `surrogateescape` で扱い、このようなファイル名を
  そのまま書き出して `coverage_gaps` も空になることを実測した（合成の Git リポジトリ 1 件: `files ['bad\udcffname.py'] skipped [] gaps []`、
  書き出し先のファイル名は `b'bad\xffname.py'`）。黙った検査範囲の欠け（coverage gap）として扱うべきかの確認が要る。
