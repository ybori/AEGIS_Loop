# AL-042 依存を導入した隔離テスト環境の記録

- 実施日: 2026-11-30 / 設計: ADR-014（提案・レビュー待ち）
- 実装: `apps/api/src/aegis_api/test_deps.py`（requirements 解析・uv 導入器・導入結果の検査）、
  `apps/api/src/aegis_api/test_runner.py`（`DependencyUnittestRunner` / `PreparedDependencyRunner` / `prepare_test_runner`、
  `ContainerUnittestRunner.deps_dir`、`select_test_runner(install_dependencies=...)`）、
  `apps/api/src/aegis_api/verify_worker.py`（元スナップショットで 1 回だけ準備・監査記録）、
  `apps/api/src/aegis_api/settings.py`（`accept_test_dependency_install`、既定 false）、`routes/repairs.py`（設定の受け渡し）

## 方法（FR11, NFR01, T11）
1. 依存導入ランナーは、静的コンテナ境界 VERIFIED・`accept_container_test_boundary=true`・
   `accept_test_dependency_install=true` がすべて揃うときだけ選ばれる。それ以外は AL-038 と同じ挙動。
2. 再検証ワーカーは、元（base）スナップショットの `requirements.txt` を自前の厳密な解析器で読み、
   名前・extras・バージョン指定・環境マーカー以外（オプション行・URL/VCS/パス/直接参照・行継続・変数展開）を拒否する。
3. 正規化した要件だけを `uv pip install --no-config --no-sources --no-python-downloads --only-binary :all:
   --python-version 3.13 --python-platform x86_64-manylinux_2_28 --default-index https://pypi.org/simple
   --link-mode copy --target <作業領域>/deps` で導入する。作業ディレクトリは対象の外、環境変数は PATH・プロキシ・CA 設定のみ。
4. 導入結果を検査（通常ファイルのみ、500 MB / 50,000 ファイル上限）し、権限を 755/644 に揃え、
   (相対パス, sha256) のダイジェストを記録する。監査 `repair.test_dependencies` にダイジェストとパッケージ一覧を残す。
5. 元・候補それぞれの実行直前にダイジェストを再計算し、一致すれば `/deps` に読み取り専用でマウントして
   `PYTHONPATH=/deps` で従来どおり `python -m unittest` を実行する（隔離設定は AL-038 から変更なし）。
6. 解析拒否・導入失敗・時間超過・容量超過・ダイジェスト不一致は両側 unknown。監査に理由コードを残す。作業領域は成否にかかわらず削除。

## 試験（すべて合成フィクスチャ）
| ファイル | 件数 | 内容 |
|---|---|---|
| tests/unit/test_test_deps.py（safety） | 80 | 受け付ける形 11 種の正規化、拒否 39 種（`-e` `-r` `-c` `-i` `--index-url` `--extra-index-url` `--trusted-host` `-f` `--hash` `--pre`、`git+`/`hg+`/`svn+`、http(s)/file URL、`name @ url`、相対・絶対パス、`$`/`%` 変数、行継続、不正マーカー等）、1 行でも拒否なら全体拒否、サイズ・件数上限、BOM/CRLF、非 UTF-8・シンボリックリンクの requirements を拒否、uv コマンドの固定（取得先固定・wheel のみ・設定無視）、偽の uv で「正規化済み要件だけが渡る」「`UV_INDEX_URL` 等の取得先指定・秘密の環境変数が渡らない」「作業ディレクトリが対象の外」、uv の失敗・不在・時間超過、ダイジェストの安定性と改変検出、シンボリックリンク・容量・件数上限、権限の正規化、準備前の実行は unknown、失敗 6 種が unknown（拒否時は導入器を呼ばない）、元・候補で同じ依存を読み取り専用で 1 回だけ導入、隔離設定の維持、導入後の改変で unknown、requirements 無しは導入せず実行、従来ランナーは `/deps` を持たない、境界×受け入れ×依存受け入れの選択表、設定の既定値と型検査 |
| tests/integration/test_verify_worker_deps.py（safety） | 5 | ワーカーが元スナップショットで 1 回だけ準備し両側に使う、依存つきで verified・監査 success・作業領域削除、要件拒否 2 種と導入失敗で unknown・テスト未実行・監査 error |
| tests/integration/test_test_deps_container.py（docker と PyPI 到達が必要、無ければ SKIP。safety ではない） | 1 | 実 PyPI から `six==1.17.0` の wheel を導入し、固定イメージの隔離コンテナで `import six` する合成テストが passed。同じテストは依存なしでは failed |

既存試験は変更していない。

## 実測
- `scripts/check-python.sh`: 612 passed / 1 skipped（Trivy の DB 取得がこの環境のプロキシで失敗。safety マーカーではない）、safety SKIP なし。
  ruff 0.17.6（check / format --check）、mypy 1.20.2 strict 成功、pytest 9.2.0。
- 実コンテナ試験（six 導入 + 依存なし/ありの 2 回実行）: 1.95 秒。
- 参考（手動、この環境のプロキシ経由）: `Flask==3.1.3` と `PyYAML==6.0.3` の導入で 8 パッケージ
  （blinker 1.9.0, click 8.5.1, flask 3.1.3, itsdangerous 2.2.0, jinja2 3.1.6, markupsafe 3.0.4, pyyaml 6.0.3, werkzeug 3.1.9）、
  221 ファイル・5,083,242 バイト、1.84 秒。PyGoat 本体での再検証はまだ行っていない（下記）。

## 依存・ツールの版
- uv 0.11.32（導入器。ホストの既存ツールを使用し、新たな Python 依存は追加していない）
- テストイメージ: `python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`（python:3.13-slim、AL-038 と同じ）
- Docker 29.9.3、試験用 wheel: six 1.17.0（MIT、PyPI）

## 再現手順
1. `config.toml` に `accept_container_test_boundary = true` と `accept_test_dependency_install = true` を設定（境界実測が VERIFIED であること）。
2. 対象リポジトリ直下に `requirements.txt`（名前・バージョン指定・マーカーのみ）と `tests/` の unittest を置く。
3. 修正を承認し `POST /api/v1/repairs/{id}/verify-run`。監査 `repair.test_dependencies` にダイジェストとパッケージ一覧が残る。
4. 試験: `uv run pytest tests/unit/test_test_deps.py tests/integration/test_verify_worker_deps.py tests/integration/test_test_deps_container.py`

## 既知制限
- **サプライチェーン:** PyPI のパッケージは第三者が公開したもので、推移的依存も含めて導入される。
  バージョン未固定の要件は導入時点の最新版になる（導入結果はダイジェストと一覧で監査に残す）。
- **wheel にも悪意あるコードは含まれ得る。** 導入時には実行しないが、テスト実行時に隔離コンテナ内で実行される
  （ネットワークなし・読み取り専用・非 root・資源上限。ただしコンテナは VM ではない: TH17）。既定無効・利用者の明示受け入れが前提。
- sdist しかないパッケージ、ハッシュ付き要件（`--hash`）、`-r` での分割、pyproject.toml / lockfile の依存、
  `requirements.txt` 以外のファイル名は未対応（いずれも unknown か、依存なしで実行）。
- `.pth` に依存するパッケージ（名前空間パッケージの一部等）は `PYTHONPATH` では有効にならない。
- 容量上限は導入後に検査する（ダウンロード中の上限ではない）。導入器のキャッシュは作業領域内で、導入後に削除する。
- 取得先は PyPI 固定。社内インデックスは使えない（対象に選ばせないため。運用者設定での追加は今後の検討）。
- 実行は同期（API リクエスト内）で、導入時間が加わる。
- PyGoat での再検証は未実施（PyGoat の依存は sdist のみのものを含み得るほか、`tests/` 配下の unittest が無いため、本変更だけでは verified にならない見込み。実測していない）。
