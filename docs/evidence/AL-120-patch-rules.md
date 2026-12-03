# AL-120 差分の規則（禁止パスの網羅・方針の変更での承認の失効・単独 CR とエンコーディング宣言）の記録

- 実施日: 2026-12-03 / 起点: AL-101（ADR-034 の AI レビュー）の G5-F1・G5-F2・G5-F3（medium）と G7-F1（medium、G5-F2 と同じ欠陥）
- 実装: `packages/core/src/aegis_core/patching.py`（禁止パス）、`packages/core/src/aegis_core/source_encoding.py`（宣言の判定の行の区切り）、
  `apps/api/src/aegis_api/repairs.py`（`require_patch_approval`・承認の期限）、`apps/api/src/aegis_api/verify_worker.py`・
  `apps/api/src/aegis_api/routes/repairs.py`（呼び出し）
- 要件: FR10 FR11 / テスト: T10 T11 / 関連: AL-020、AL-038、AL-057、AL-084、AL-086、AL-098、ADR-013、02-design §4
- 環境: Python 3.13.18、pytest 9.2.0（`uv run`。依存の追加・変更なし）

## 1. 欠陥（レビューの指摘を、このブランチのコードで確かめた）

### G5-F1: 禁止パスの漏れ
`_is_forbidden` は直下の前方一致（`tests/`・`.github/`・`ci/` 等）、決まった名前（`Dockerfile`・`requirements.txt`・`conftest.py` 等。
入れ子でも名前で一致）、後方一致（`.lock`・`.env` 等）だけだった。レビューの探り（`p1_paths.py`）をこのブランチで実行し、
`.travis.yml`・`bitbucket-pipelines.yml`・`.drone.yml`・`appveyor.yml`・`.cirrus.yml`・`.woodpecker.yml`・`.gitea/workflows/ci.yml`・
`.forgejo/workflows/ci.yml`・`buildspec.yml`・`cloudbuild.yaml`・`.gitlab-ci.yaml`・`azure-pipelines.yaml`・`.semaphore/`・`.tekton/`・
`Containerfile`・`Dockerfile.dev`・`app.Dockerfile`・`compose.yaml`・`docker-compose.override.yml`・`.envrc`・`.env.local`・
`requirements-dev.txt`・`requirements/base.txt`・`app/tests/test_x.py`・`app/test_x.py` 等が `validate_patch` を通ることを確かめた。
入れ子のテストは固定テストのマニフェスト（直下の `tests/` だけ）にも入らないので、禁止語を使わずに assert を弱める変更
（`assertEqual(x, 3)` → `assertEqual(x, x)`）が承認を通った。

### G5-F3: 承認が失効しない
`Approval.policy_digest`・`expires_at` は書くだけで、どこも読んでいなかった（`expires_at` は書いてもいなかった）。verify-run と公開は
その時点の最新のポリシーで判定するだけで、承認したときのポリシーと比べない。02-design §4「承認は対象コミット、差分ハッシュ、
ポリシーバージョンに紐付ける。変更で承認失効。」に反する。

### G5-F2 / G7-F1: 単独の CR の後ろの宣言
`declares_utf8`・`non_utf8_python_source` は `tokenize.detect_encoding` に `\n` だけで区切った行（`BytesIO.readline`・
`file.readline`）を渡していた。Python の字句解析は単独の `\r` も行の終わりとする（`compile` で確認。§3）。
`b"\r# -*- coding: raw_unicode_escape -*-\n…"` は tokenize には 1 つの空行（`blank_re` が `\r` に一致）に見えて宣言を見落とし、
Python は 2 行目の宣言に従う。レビューの探り（`cr_cookie.py`・`snap_cr_cookie.py`）をこのブランチで実行し、修正前は
`declares_utf8=True`・欠けなし、`export_snapshot` の欠けは対照の `app/ctl.py` だけだった。修正後は 3 形とも欠けになり、
`app/run.py` も欠けとして記録される。

差分の検証は行の中の `\r`（と `\x0b`・`\x0c` 等）を AL-084 から拒否しており、同じ欠陥は無い（`line_break_in_line`。試験で確認）。
適用器は対象のファイルの単独の `\r` を `lone_cr_in_file` で拒否していた。修正後は同じ `declares_utf8` で先に `non_utf8_encoding` で拒否する。

## 2. 変更

### 2.1 禁止パス（`patching.py`）
「テスト・CI の定義・コンテナの定義は木のどこにあっても禁止」を規則にした。従来の規則（直下の前方一致・名前・後方一致・
標準ライブラリ名）は変えず、次を加えた。比較はすべて小文字にした値で行い、登録も小文字（試験で確認）。

| 規則 | 内容 |
|---|---|
| `FORBIDDEN_DIR_NAMES`（パスの途中の要素） | `tests`・`test`・`security_tests`・`.git`・`.github`・`.gitea`・`.forgejo`・`.gitlab`・`.circleci`・`.buildkite`・`.azure-pipelines`・`.woodpecker`・`.semaphore`・`.tekton`・`.devcontainer`・`.vscode`（tasks の自動実行）・`requirements` |
| `FORBIDDEN_YAML_STEMS`（`.yml`・`.yaml` のどちらも） | `.travis`・`bitbucket-pipelines`・`.drone`・`appveyor`・`.appveyor`・`.cirrus`・`.woodpecker`・`buildspec`・`cloudbuild`・`.gitlab-ci`・`azure-pipelines`・`.pre-commit-config`・`compose`・`docker-compose` |
| `_FORBIDDEN_NAME_SHAPES`（名前全体） | `dockerfile[.*]`・`containerfile[.*]`・`*.dockerfile`・`*.containerfile`・`[docker-]compose[.-]*.y[a]ml`・`.env.*`・`requirements*.txt`・`constraints*.txt`・`test_*.py`・`test.py`・`tests.py`・`*_test.py`・`*_tests.py` |
| `FORBIDDEN_NAMES` に追加 | `.envrc`・`.npmrc`・`.pypirc`・`pip.conf`・`pipfile`・`noxfile.py`・`gnumakefile`・`.coveragerc`・`.dockerignore`・`.python-version`・`.gitattributes`・`.gitmodules`・`pnpm-lock.yaml`・`go.sum` |

修正の正規の流れ（回帰テストを足す等）への影響: 差分は MVP では既存のファイルの変更だけを受け付け（新規のファイルの追加は
`add_delete_not_allowed`）、直下の `tests/` は AL-020 から禁止している。修正の差分でテストを足す・変える経路はもともと無いので、
テストのファイルを木のどこでも禁止しても正規の流れは壊れない（FR10 の「テスト候補」は差分に含めない。修正の確認は固定テストと
再現テスト（`security_tests/`、利用者が用意する）で行う）。

### 2.2 承認の失効（`repairs.require_patch_approval`）
- 承認（`kind=patch` の最新）を読み、次のどれかなら監査（`repair.verify` か `repair.publish`）に denied と理由を残して
  `RepairError("approval_stale")` を上げる。API は 409。
  - `approval_missing`: 承認が無い、または承認した差分のダイジェストが repair の差分と違う
  - `approval_policy_changed`: 承認時のポリシーのダイジェストが今のポリシーと違う（内容が変わった新しい版）
  - `approval_expired`: 承認の期限が過ぎた
- 呼ぶ場所: verify-run（`run_repair_verification`。ポリシーの判定の後・差分を読んで書き出し・適用する前）、公開（`record_publish`。
  状態の確認の後・公開の判定の前）、手入力の確認（試験専用の `/verify`。approved の repair のとき）。
- 承認時に、承認の期限を承認時のポリシーの期限にする（`approve_patch(expires_at=…)`。承認はポリシーより長く生きない）。
- repair の状態は変えない（失効した承認を承認し直す経路は作っていない。§5）。

### 2.3 宣言の判定の行（`source_encoding.py`）
- `_head_lines`: ファイル（またはバイト列）の先頭 2 行を、Python の字句解析と同じく `\r\n`・単独の `\r`・`\n` で区切る。
  64 KiB ずつ読み、行の長さで打ち切らない（打ち切ると長い 1 行目の後ろの宣言を見落とす）。単位の末尾の `\r` は次の単位を読んでから
  `\r\n` か単独の `\r` かを決める。
- `declares_utf8`: その 2 行を `tokenize.detect_encoding` に渡す（効いている宣言の判定。適用器も使う）。
- `non_utf8_python_source`（書き出しの欠けの判定）: `declares_utf8` が偽か、先頭 2 行のどちらかが utf-8 以外の名前の宣言の形の行
  （BOM は除いて `COOKIE_PATTERN` に一致）なら欠け。1 行目がコードなら Python は 2 行目の宣言を使わないが、字句解析の実装の違いに
  判定を預けない（安全側）。

## 3. 試験

修正前のコード（このブランチの元 `b072462`）に新しい試験を当てると 140 件中 91 件が失敗した（`git stash` で実装だけを戻して実行）。
合格した 49 件は前提の確認（Python が宣言に従うこと）・対照・以前から拒否していた形。修正後は 140 件すべて合格。

| ファイル | 件数 | マーカー | 内容 |
|---|---|---|---|
| tests/unit/test_patching_forbidden_tree.py | 86 | safety | G5-F1 の各パス（CI 22・コンテナ 16・環境と依存 20・入れ子のテスト 13）を `forbidden_path`、禁止語なしの入れ子のテストの弱体化、本物の修正に混ぜた CI の変更、普通のソース 12 通りは受け付ける、登録が小文字 |
| tests/unit/test_source_encoding_line_breaks.py | 45 | safety | 固定のバイト列 9 形（`\r`・` \r`・`\f\r`・`#!…\r`・`\r` で終わる宣言・`\r\n`・フォームフィードの後ろ・フォームフィードの行の後ろ・`\r` だけの改行）を Python が宣言に従うこと（`compile`、実行しない）、`declares_utf8` が偽、欠けになること。BOM と宣言 4 形、1 行目がコードの 2 行目の宣言 3 形は欠け。欠けにしない 7 形。長い 1 行目（200 KB）・読み込みの単位の境目の `\r\n`。差分の検証と適用器が通さないこと |
| tests/integration/test_encoding_cookie_line_breaks.py | 1 | safety | `export_snapshot`（検査と再検証の共通の経路）で G7-F1 の再現を含む 6 ファイルが `non_utf8_encoding`、対照 3 ファイルは欠けにならず、中身は変えずに書き出す |
| tests/integration/test_approval_invalidation.py | 8 | safety | verify-run: ポリシーの変更・期限切れ・承認なし・別の差分の承認で 409 `approval_stale`、状態 approved のまま・確認の記録なし・作業ディレクトリなし・監査に denied と理由。同じ内容のポリシーの保存し直しでは verified（対照）。公開: ポリシーの変更で 409・公開の承認なし・監査に denied、変わらなければ公開できる（対照）。手入力の確認（試験専用）: ポリシーの変更で 409 |

実行したもの（このワークツリー、2026-12-03）:
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 623 files already formatted / `uv run mypy`: no issues (126 files)
- 新しい 4 ファイル: 140 passed
- 変えたモジュールを使う試験（`patching`・`source_encoding`・`applier`・`repairs`・`verify_worker`・`snapshot`・修正の API を使う
  integration・unit・security の 54 ファイル。Docker を使うものを除く）: 1722 passed（禁止パスの一覧に名前を足した後、禁止パスの
  試験 8 ファイルを再実行して 582 passed）
- Docker を使う `tests/integration/test_al099_gaps_docker.py`（書き出しの欠けと実際の検査器）: 10 passed（SKIP なし）。
  全体の試験は実行していない（他の作業と機械を共有するため。調整役が実行する）

## 4. 期待が誤っていると考える既存の試験（変更していない）
- `tests/unit/test_patching_forbidden_case.py::test_ordinary_mixed_case_paths_are_still_accepted[Testing/helpers.py]`（AL-086）:
  `Testing/helpers.py` を普通のパスとして受け付けることを求める。テストの階層を木のどこでも禁止する規則では、`testing/` も
  テストの階層として禁止するのが筋だと考える（G5-F1 の探りは `testing/test_x.py` を挙げた）。ただし既存の試験の期待を変える
  ことになるため変えず、`testing` をディレクトリの禁止の名前から外した。`testing/` の中のテストのファイルは名前の形
  （`test_*.py` 等）で拒否する（`testing/test_x.py` は拒否）。期待を変えるかはレビューで判断してほしい。
- そのほかに期待が誤っている既存の試験は見つけていない。`tests/unit/test_source_encoding.py` の
  `b"x = 1\n# coding: latin-1\n"` を utf-8 とする期待は、`declares_utf8`（効いている宣言）については Python と一致するので正しい。
  欠けの判定（`non_utf8_python_source`）はこの形も欠けにするが、その関数を直接確かめる既存の試験は無い。

## 5. 既知の制限
- 禁止パスは拒否の一覧（deny-list）のまま。一覧に無い自動実行・ビルドの設定（`MANIFEST.in`・`codecov.yml`・
  `.pre-commit-hooks.yaml`・`setup.py` 以外のビルドスクリプト等）は受け付ける。許可の一覧（ソースの拡張子だけ）への切り替えは
  別の判断（ADR）が要る。
- 大文字小文字の比較は `.lower()` のまま（`ſ`・`K` 等。G5-F4、low は範囲外）。入れ子の標準ライブラリ名（`json/decoder.py`）は AL-057 の
  範囲の外のまま。
- 失効した承認の repair は approved・verified のまま止まる（承認し直すには修正案を作り直す）。
- ポリシーのダイジェストは内容から作り、版の番号を含めない。同じ内容で保存し直した新しい版では承認は失効しない。
- 宣言の無い単独の `\r` を含む Python のファイル（G5 Q1）は欠けにしない。Semgrep の行の扱いは未確認。
- 長い 1 行目は全体を読む（従来の `readline` と同じく行の長さに上限を設けない）。
