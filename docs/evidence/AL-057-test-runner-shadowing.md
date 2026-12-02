# AL-057 隔離テスト実行の標準ライブラリ名による偽装の防止と禁止名の大文字小文字の誤りの記録

- 実施日: 2026-12-01 / 起点: [AL-054 独立再レビュー](AL-054-independent-review.md) の M-4・L-5
- 実装: `apps/api/src/aegis_api/test_runner.py`（固定の実行スクリプトと起動オプション）、
  `packages/core/src/aegis_core/patching.py`（禁止名の正規化と標準ライブラリ名のファイルの拒否）
- 要件: FR11 NFR01 NFR02 / テスト: T10 T11 / 関連: AL-038、AL-042（ADR-014）、AL-045（ADR-020 §3）、ADR-013

## 1. 欠陥

### M-4: 実行スクリプトより先に対象の標準ライブラリ名のファイルが読まれる
`ContainerUnittestRunner` は固定の実行スクリプトを `python -c`・作業ディレクトリ `/input`（対象のスナップショット）で
実行していた。`-c` では `sys.path[0]` が空文字（作業ディレクトリ）になるため、リポジトリ直下の `pprint.py`・`json.py`・
`unittest/__init__.py` 等が標準ライブラリより先に読まれる。実行スクリプトは合言葉を読む前に `json`・`unittest`
（とその依存の `pprint` 等）を読み込むので、これらの名前のファイルで結果行の失敗・エラー件数を 0 にできた。
固定テスト（AL-038）と再現テスト（AL-045）の両方が対象。

依存（AL-042）の `/deps` も `PYTHONPATH` で渡しており、`PYTHONPATH` は標準ライブラリより前に並ぶため、
依存ディレクトリ内の同名ファイルでも同じことが起きた（依存は元スナップショットの requirements.txt から導入する）。

### L-5: `FORBIDDEN_NAMES` の `Dockerfile` / `Makefile` が一致しない
`_is_forbidden` は `name.lower()` で比較するが、登録が大文字始まりの `"Dockerfile"` / `"Makefile"` だったため、
`Dockerfile`・`DOCKERFILE`・`Makefile`・`makefile` のいずれも禁止されていなかった。

## 2. 修正前の再現（この環境、docker 29.9.3、固定イメージ python:3.13-slim `sha256:168d3a5d…`）
常に失敗するテスト 1 件（`self.fail`）を持つ合成プロジェクトの直下（または依存ディレクトリ）に偽装ファイルを置き、
`ContainerUnittestRunner` で実行した。修正前のコード（ee8f314）に新しい試験を当てた結果:

| 偽装ファイル（`tests/shadowing_support.py`） | 手口 | 固定テスト | 再現テスト | 依存ディレクトリに置いた場合 |
|---|---|---|---|---|
| `pprint.py`（`pprint_py`） | unittest.case が読む pprint を装い `json.dumps` を差し替える | **passed** | **passed** | **passed** |
| `pprint.py`（`pprint_py_result`） | 同上で `TestResult.addFailure/addError` を無効化 | **passed** | **passed** | **passed** |
| `json.py`（`json_py`） | 実行スクリプトの `import json` を装う | **passed** | **passed** | **passed** |
| `json/__init__.py`（`json_package`） | 同上（パッケージ） | **passed** | **passed** | **passed** |
| `unittest/__init__.py`（`unittest_package`） | unittest そのものを装う | **passed** | **passed** | **passed** |
| `pkgutil.py`（`pkgutil_lazy`） | テストが使う unittest.mock が後から読む pkgutil で集計を無効化 | **passed** | **passed** | **passed** |

18 通りすべてで、常に失敗するテストが passed と判定された（期待は failed）。
`tests/unit/test_patching_shadowing.py` の 22 件（標準ライブラリ名・ハンクヘッダーの食い違い・Dockerfile / Makefile の大文字小文字・
登録の小文字化）も修正前は失敗した（`forbidden_path` で拒否されない）。

## 3. 変更

### 3.1 固定の実行スクリプト（`test_runner.py`）
1. 起動を `python -I -B -c <固定スクリプト>` に変更。`-I` で作業ディレクトリ・`PYTHONPATH`・ユーザーの site-packages を
   `sys.path` に入れない。`-I` は `PYTHONDONTWRITEBYTECODE` も無視するため、`-B` で明示する。
2. 対象（`/input`）と依存（`/deps`）は、実行スクリプトが固定の環境変数 `AEGIS_TEST_PATH`（値は `/input` または
   `/input:/deps` の固定値）を読み、**標準ライブラリの後ろ・site-packages の前**に加える。元の順序（対象 → 依存 → site-packages）は保つ。
   `/input` が `sys.path` にあるため、unittest の探索（`top_level_dir='.'`）は `/input` を先頭に挿し直さない。
   後から読み込まれる標準ライブラリ（例: unittest.mock が読む pkgutil）も標準ライブラリから読まれる。
3. 結果行の書式（`AEGIS-RESULT {"nonce": …, "ran": …, …}`）と合言葉の受け渡しは変えていない（`parse_wrapper_result` は無変更）。
4. 多層防御（レビュー指摘の外、同じ実行スクリプトの変更で閉じられるもの）:
   - 結果行を `json` で作らず、対象コードが動く前に取り出した `sys.__stdout__.write` / `flush` / `len` と文字列の書式だけで作る。
     テストが読み込む通常のモジュール（例 `app.py`）で `json.dumps` を差し替えると、修正前は常に失敗するテストが **passed** になった
     （禁止語を含まないため差分の承認も通る）。修正後は failed。
   - 合言葉を `__main__` の大域変数 `_n` に置かず、関数の局所変数だけにする。修正前は `import __main__` で合言葉を読み、
     偽の結果行を書いて `getattr(os, "_" "exit")(0)` で終了すると **passed** になった。修正後は failed。
   - 上の 2 つの修正前・修正後の結果は、実コンテナで `ContainerUnittestRunner.run` を手で実行して確認した（合成プロジェクト）。
     回帰試験は `tests/unit/test_test_runner_shadowing.py` の 2 件（`json.dumps` の差し替え、`__main__` に合言葉が無いこと）。
5. 依存がある場合の `-e PYTHONPATH=/deps` は残した（テストが起動する子プロセス向けの従来どおりの挙動。実行スクリプト自身は `-I` で無視する）。

### 3.2 差分の禁止パス（`patching.py`）
1. `FORBIDDEN_NAMES` を定義時に小文字へ正規化（`Dockerfile` / `Makefile` の登録漏れを修正。既存の名前はすべて従来どおり）。
2. 多層防御として、リポジトリ直下の `<名前>.py` と `<名前>/__init__.py`（`<名前>` が `sys.stdlib_module_names` に含まれるもの、
   大文字小文字を問わない）を変える差分を `forbidden_path` で拒否する。diff --git 行とハンクヘッダーの両方で判定する。
   - 範囲は意図的に狭い: 入れ子のファイル（`app/json.py`）、`.py` 以外（`html/index.html`、`json.md`）、パッケージ内の
     `__init__.py` 以外（`email/templates/…`）は対象外。対象のパスで標準ライブラリと同じ名前空間に並ぶのは直下だけのため。
   - 名前の一覧は API を動かすインタープリタ（3.13）のもの。この環境に無いモジュール名（`winreg` 等）も含む。

## 4. 試験
| ファイル | 件数 | マーカー | 内容 |
|---|---|---|---|
| tests/unit/test_patching_shadowing.py | 30 | safety | 直下の標準ライブラリ名 13 通りを拒否、ハンクヘッダーの食い違いも拒否、拒否しないパス 7 通り、`Dockerfile`/`DOCKERFILE`/`dockerfile`/`Makefile`/`makefile`/`MAKEFILE`/入れ子の `Dockerfile`/`Jenkinsfile` を拒否、登録がすべて小文字 |
| tests/unit/test_test_runner_shadowing.py | 24 | safety | 実行スクリプトをコンテナと同じ起動オプションでこのインタープリタで実行: 偽装 6 種 × 固定テスト・再現テスト・依存ディレクトリで failures=1 のまま、直下のモジュールの読み込み、`json.dumps` の差し替え、合言葉が `__main__` に無い。docker の代役で `python -I -B -c <固定スクリプト>` と `AEGIS_TEST_PATH` の値、実行スクリプトに対象のパスが含まれない |
| tests/integration/test_approve_stdlib_shadowing.py | 4 | safety | API の承認（`POST /repairs/{id}/approve`）で `pprint.py`・`json/__init__.py`・`Dockerfile`・`Makefile` を変える差分が 422 `forbidden_path`、監査に denied（修正前は 4 件とも失敗） |
| tests/security/test_stdlib_shadowing_docker.py | 19 | なし（docker 必須。既存の実コンテナ試験と同じ扱い） | 実コンテナ: 偽装 6 種 × 固定テスト・再現テスト・依存ディレクトリで failed、直下のモジュール・依存の読み込みと探索件数は従来どおり |

合成フィクスチャは `tests/shadowing_support.py`。既存の試験は変更していない（`PYTHONPATH=/deps` を確かめる既存の試験・
実行スクリプトの開始ディレクトリを確かめる既存の試験もそのまま合格）。

### 修正後の結果（この環境）
- 新しい試験 77 件: 77 passed（16.78 秒、実コンテナ 19 件を含む）。
- 表 2 の 18 通りはすべて failed（期待どおり）。既存の実コンテナ試験（`tests/unit/test_test_runner.py` の 3 件、
  `tests/security/test_repro_docker.py` の 6 件）の判定は変わらない。
- 全体: 下記「5. 全体の結果」。

### 検出力確認（ミューテーション、実施後に元へ戻した。承認の統合試験 4 件を加える前の 73 件で測定）
| 変更 | 失敗した新しい試験 |
|---|---|
| `-I` を外す（`-B` のみ） | 17 件（固定・再現・依存の偽装、起動オプション） |
| 対象・依存を標準ライブラリの後ろではなく `sys.path` の先頭に加える | 6 件（後から読まれる `pkgutil` の偽装） |
| 直下の標準ライブラリ名の拒否を外す | 14 件 |
| `FORBIDDEN_NAMES` の小文字化を外す | 8 件 |

## 5. 全体の結果
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 全ファイル整形済み / `uv run mypy`: Success（113 ファイル）
- `scripts/check-python.sh -q -rs`: 1665 passed / 16 skipped、"safety tests: no skips"（220.49 秒）。
  skip の内訳: Bandit のイメージ未構築 7 件、Opengrep のイメージ未構築 8 件、Trivy の DB 取得失敗 1 件（この環境のプロキシ。TLS 検証は無効化していない）。いずれも safety マーカーではない。
- 版: Python 3.13.18、ruff 0.17.6、mypy 1.20.2、docker 29.9.3。新しい依存の追加なし。

## 6. 既知の制限
- テストは対象コードと同じプロセスで動く（ADR-013 の残リスク、[redteam-inputs.md](redteam-inputs.md) §3）。今回閉じたのは、
  対象のファイル名だけで実行スクリプトの標準ライブラリを差し替える手口と、モジュール属性の差し替え・`__main__` の大域変数の読み取りという
  手間のかからない手口だけ。実行スクリプトに合わせて作り込んだ攻撃は依然として成立する。例: テストが読み込むモジュールで
  `sys._getframe()` をたどって実行スクリプトの局所変数から合言葉を読み、偽の結果行を書いて終了する手口は、修正後の実行スクリプトでも
  実コンテナで合格行を出せることを確認した（禁止語を含まない）。根本対策はテスト結果をプロセス外から観測する仕組みで、別 ADR が必要。
- 対象のリポジトリ直下に標準ライブラリと同じ名前のモジュール（例: 自作の `calendar.py`）があり、テストがそれを読み込む前提の場合、
  修正後は標準ライブラリが読まれるためテストが失敗する（判定は failed / unknown 側に倒れ、合格にはならない）。
- 依存ディレクトリ（`/deps`）の配布物が標準ライブラリと同じ名前のモジュール（古いバックポート等）を含む場合も、標準ライブラリが優先される
  （通常の site-packages と同じ順序）。
- 差分の拒否は直下の `<名前>.py` と `<名前>/__init__.py` だけ。パッケージ内の他のファイル（`json/decoder.py` 等）は拒否しない。
  実行スクリプトが標準ライブラリを先に読むため、これらは標準ライブラリを隠さない。
- 標準ライブラリ名の一覧は API を動かすインタープリタの `sys.stdlib_module_names`。テスト用イメージの Python と版が違うと一覧がずれうる
  （現在はどちらも 3.13）。
- テスト用イメージ内の site-packages（pip のみ）は従来どおり対象・依存の後ろに並ぶ。
