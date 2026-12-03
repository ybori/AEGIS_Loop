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
- （§6 で更新）禁止パスは許可の一覧（拡張子）と拒否の一覧の両方で判定する。残りは §6.4。
- 拒否の規則は `.lower()` の形に加えて NFKC・casefold・末尾の点と空白を取り除いた形でも比べる（§6）。見た目の似た別の文字
  （`ᴛ`・`é`）は畳み込まない。入れ子の標準ライブラリ名（`json/decoder.py`）は AL-057 の範囲の外のまま。
- 失効した承認の repair は approved・verified のまま止まる（承認し直すには修正案を作り直す）。
- ポリシーのダイジェストは内容から作り、版の番号を含めない。同じ内容で保存し直した新しい版では承認は失効しない。
- 宣言の無い単独の `\r` を含む Python のファイル（G5 Q1）は欠けにしない。Semgrep の行の扱いは未確認。
- 長い 1 行目は全体を読む（従来の `readline` と同じく行の長さに上限を設けない）。

## 6. 再レビュー（2026-12-03、R4）の指摘への対応（R4-N1 medium・R4-N3 low・R4-N4 low）
- 実施日: 2026-12-03 / ブランチ: `claude/al-120-rereview-fixes`（元: 統合のコミット `8bf62f8`）
- 実装: `packages/core/src/aegis_core/patching.py`（`ALLOWED_SOURCE_EXTENSIONS`・`_FORBIDDEN_SOURCE_NAME_SHAPES`・
  `_FORBIDDEN_DIR_SHAPES`・`_DOC_DIR_NAMES`・`FORBIDDEN_NAMES` への追加、`_fold`・`_outside_allow_list`・`_is_denied`・
  `_outside_allowed_kinds`・`_check_allowed_kinds`、`validate_patch`・`parse_patch` からの呼び出し）
- 試験: `tests/unit/test_patching_forbidden_allowlist.py`（新規、`safety`）。既存の試験は変えていない。依存の追加・変更なし。

### 6.1 欠陥（再レビューの探りを 8bf62f8 で再実行）
再レビューの探り `p1_paths.py`（300 通りの別々のパス、既存のファイルの 1 行の変更）を 8bf62f8 で実行すると、**154 件を受け付けた**。
R4-N1 が挙げた `Jenkinsfile.groovy`・`jenkins/Jenkinsfile.release`・`.jenkins/pipeline.groovy`・`.gitlab-ci/x.yml`・`gitlab-ci.yml`・
`action.yml`・`action.yaml`・`sub/action.yml`・`.husky/pre-commit`・`.githooks/pre-commit`・`Dockerfile-dev`・`Dockerfile_dev`・
`docker-bake.hcl`・`podman-compose.yml`・`dev-requirements.txt`・`requirements.in`・`requirements-dev.in`・`go.mod`（`go.sum` は拒否）・
`Gemfile`・`Cargo.toml`・`composer.json`・`environment.yml` と、R4-N4 の `MANIFEST.in`・`codecov.yml`・`mypy.ini`・`.flake8`・`ruff.toml`・
`.flaskenv`・`.env-dev`・`BSDmakefile`・`build.mk`・`.semgrep/rules.yml`・`.bandit`・`ſecurity_tests/x.py`・`app/tests./x.py`・`.travis.yml.` 等を含む。

### 6.2 変更（規則の設計）
拒否の一覧に名前を足す方式では同じ種類が残る（R4-N1）。そこで「差分で変えてよいファイルの種類」を許可の一覧にし、従来の拒否の規則と
**両方**を満たすものだけを受け付ける（従来の規則は 1 つも外していない）。

| 規則 | 内容 |
|---|---|
| 許可の一覧 `ALLOWED_SOURCE_EXTENSIONS` | 名前の最後の拡張子（小文字・畳み込み後の両方）が `py`・`pyi`・`html`・`htm`・`jinja`・`jinja2`・`md`・`txt` のどれか。拡張子の無い名前・`.` で始まる要素（隠しファイル・隠しディレクトリ）・畳み込みで空になる要素は拒否 |
| `_FORBIDDEN_SOURCE_NAME_SHAPES`（一覧の中の拡張子でも拒否する名前） | `test_*.py[i]`・`test[s].py[i]`・`*_test[s].py[i]`・`tests_*.py[i]`・`*_spec.py[i]`・`conftest.py[i]`・`*.conf.py`・`*requirements*.txt`・`*constraints*.txt`・`reqs*.txt`・`test*.txt`（pytest の doctest の既定）・`runtime.txt`・`cmakelists.txt` |
| `_FORBIDDEN_DIR_SHAPES`（途中の要素） | `[*_/-]test[s][_/-*]`（`unit_tests`・`integration-test`・`my_test_utils` 等）・`__test[s]__`・`spec[s]`・`testcase[s]`・`testsuite[s]`・`fixtures`・`jenkins`・`githooks`・`git-hooks`・`*requirements*`・`*constraints*`・`req[s]`。`testing` は含めない（R4-N3、§4） |
| `FORBIDDEN_NAMES` に追加 | `fabfile.py`・`dodo.py`・`pavement.py`・`hatch_build.py`・`agents.md`・`claude.md`・`claude.local.md`・`gemini.md` |
| `docs/conf.py` | `doc`・`docs` の直下の `conf.py`（Sphinx の構築で実行される） |
| 畳み込み `_fold`（R4-N4） | 拒否の規則・許可の一覧を、要素ごとに NFKC・casefold し末尾の `.`・空白を取り除いた形にも当てる |

- 拒否の規則は従来どおり解析のときに見て `forbidden_path` を返す。許可の一覧は解析と内容の検査の後の最後の関門
  （`_check_allowed_kinds`）で見て、`validate_patch` と `parse_patch` の両方で呼ぶ。後に置いたのは、既存の
  `test_patch_encoding_cookie.py::test_any_file_type_is_covered`（`bin/tool`・`app/gui.pyw` に宣言を足す差分が `encoding_declaration`
  で拒否されること）を変えずに満たすため（拒否されることはどちらの順でも同じ）。
- `txt` は既存の試験が普通のファイルとして求める（`lib/core.txt`・`app/m.txt`・`email/templates/welcome.txt`）ため一覧に入れ、
  依存の一覧・doctest の名前の形を拒否した。
- 許可の一覧の候補を決めるため、実装の途中で「従来の拒否の規則は通り、許可の一覧だけで拒否されるパス」を記録する一時的な計測を入れ、
  Docker を使わない試験（unit・integration・security・contract。Docker の試験ファイルを除く）を実行した。記録されたのは
  `lib/core.txt`（126 回）・`app/m.txt`（6）・`e.txt`（3）・`email/templates/welcome.txt`（1）・`bin/tool`（1）だけで、これに合わせて
  `txt` と関門の位置を決めた（計測は取り除いた）。

### 6.3 試験と結果
| ファイル | 件数 | マーカー | 内容 |
|---|---|---|---|
| tests/unit/test_patching_forbidden_allowlist.py | 1431 | safety | R4-N1 の 32 パス・R4-N4 の 24 パス・探りで受け付けていた 125 パス・探りで拒否していた 142 パス（拒否のままであること）、大文字・swapcase・title の変形（543）・3 通りの入れ子（147）・区切りと家族の変形（`Dockerfile`/`Containerfile`/`Jenkinsfile`/`Makefile`/`Gemfile` × `.`/`-`/`_`、`requirements`/`constraints` × 前後の語 × `txt`/`in`、フックの置き場 × フックの名前、`action.y*ml` × 階層、`.gitlab-ci*`。298）、環境・ビルド・静的検査の設定 47、一覧の中の拡張子で規約で実行・収集される名前 35、本物の修正に混ぜた CI の定義、`parse_patch` も拒否すること、普通のソース 32 通りは受け付けること、一覧に設定・スクリプトの拡張子が無いこと |

**修正前（8bf62f8 の `patching.py` に戻して実行。`git show 8bf62f8:packages/core/src/aegis_core/patching.py` で置き換え）**:
`1185 failed, 246 passed`。内訳（失敗）: R4-N1 32・R4-N4 24・探りで受け付けていた 125・大文字小文字の変形 533・入れ子 147・
区切りと家族の変形 250・設定 34・規約の名前 34・混ぜた CI 1・`parse_patch` 4・一覧の定数 1。合格した 246 件は、探りで以前から拒否していた
142・普通のソース 32・以前から拒否していた形の変形（大文字小文字 10・家族 48・設定 13・規約の名前 1）。

**修正後**: `1431 passed`。探り `p1_paths.py`: 修正前 ACCEPT 154 / reject 146 → 修正後 ACCEPT 28 / reject 272。修正後に受け付ける 28 件は、
対照の普通のソース 6 件（`app/views.py`・`src/pkg/mod.py`・`app/x.py`・`README.md`・`docs/index.md`・`app/templates/index.html`）と、§6.4 の残り
（`testing/` の中の 5 件、`app/check_test_.py`・`app/test-x.py`・`app/testx.py`・`app/doctest_x.txt`・`app/__main__.py`、入れ子の標準ライブラリ名と
直下のサードパーティの名前 9 件、見た目の似た別の文字 3 件）。

再現の手順（このワークツリーで）:
```
uv run pytest tests/unit/test_patching_forbidden_allowlist.py -q -p no:cacheprovider
# 修正前: 実装だけを 8bf62f8 に戻して同じ試験を実行し、元に戻す
git show 8bf62f8:packages/core/src/aegis_core/patching.py > packages/core/src/aegis_core/patching.py
uv run pytest tests/unit/test_patching_forbidden_allowlist.py -q -p no:cacheprovider   # 1185 failed, 246 passed
git checkout packages/core/src/aegis_core/patching.py
# 探り（再レビューの p1_paths.py。リポジトリの外のファイル）
uv run python <scratchpad>/p0rereview/R4/p1_paths.py | grep -c ACCEPT                    # 修正前 154 / 修正後 28
```

実行したもの（このワークツリー、2026-12-03）:
- `uv run ruff check .`: All checks passed / `uv run ruff format --check .`: 687 files already formatted / `uv run mypy`: no issues (130 files)
- `uv run pytest tests/unit tests/integration -q -p no:cacheprovider -k "patch or repair or forbidden or approval or encoding"`: 2663 passed
- 禁止パスと差分の試験（`test_patching_forbidden_allowlist.py`・`test_patching_forbidden_case.py`・`test_patching_forbidden_tree.py`・
  `test_patch_encoding_cookie.py`・`test_patch_line_breaks.py`・`test_patch_line_endings_property.py`・`test_patching_shadowing.py`）: 2044 passed
- Docker を使わない試験（unit・integration・security・contract。`tests/integration/*docker*.py`・`test_external_finding_e2e.py`・
  `test_test_deps_container.py` と名前に docker を含む試験を除く）: 6629 passed（SKIP なし）
- Docker を使う試験・全体の試験は実行していない（他の作業と機械を共有するため。調整役が実行する）

### 6.4 残り（既知の制限）
- （R4-N1 の残り、low）許可の一覧の拡張子（`.py`・`.txt`・`.md`・`.html`）で、名前に規約の無いファイルを外の設定が実行・読み込む場合は
  パスで見分けられない（CI が呼ぶ `scripts/deploy.py`、`requirements.txt` の `-r other.txt` が読む任意の名前の依存の一覧、
  `pytest.ini` の `python_files` で決めたテストの名前 `check_*.py`・`testx.py`）。役割が外の設定で決まる種類で、どれも既存のファイルの
  変更だけ（追加は拒否）、`.py` は検査器の対象、人の承認の差分に見え、公開アダプターは未実装。R4-N1 が挙げた種類（拡張子の無いもの・
  設定の拡張子の CI・フック・コンテナ・依存の定義）は閉じた。
- （R4-N3、low）`testing/` の中のテストの名前でないファイル（`testing/helpers.py`・`testing/fixtures.py`）は受け付ける。AL-086 の試験
  `Testing/helpers.py` の期待（§4）を変えないため。期待を厳しくする向きに変えるかはレビューで判断してほしい。
- （info）見た目の似た別の文字（`app/ᴛests/`・`app/tésts/`・`app/testś/`）は畳み込んでも `tests` にならず、どのファイルシステムでも別の
  名前。直下以外の標準ライブラリ名（`json/decoder.py`）・直下のサードパーティの名前（`six.py`・`pytest.py`・`pip/__init__.py`）は
  AL-057 の範囲の外のまま。
- （機能の制限）設定のファイル（yaml・json・toml・ini 等）と拡張子の無いスクリプトの指摘は差分で直せない（`forbidden_path`。安全側）。
- 許可の一覧の外のファイルの差分は、内容の検査に先に当たればその理由で拒否される（拒否は同じ）。

